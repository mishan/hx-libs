//! The `hldel` command (`crates/hl-delegation/docs/design-v1.md` §8). A
//! command takes all of its arguments before it touches a file.

mod args;
mod stdio;

use std::ffi::OsString;
use std::panic;
use std::process::{self, ExitCode};

use hl_delegation::grant::Grant;
use hl_delegation::request::{Request, REQUEST_MAX_BYTES};
use hl_delegation::scope::Action;
use hl_identity::{AgentKey, Fingerprint, IdentityKey};

use crate::config::Config;
use crate::db::{self, Fence, Revocation};
use crate::time::utc;
use crate::{decide, files, hex, read_payload, read_request, system_clock};
use crate::{Answer, During, Error};
use args::Args;
use stdio::{complain, visible};

const HELP: &str = "\
Decides whether an agent's request is allowed, and allows it once.

hldel keygen-agent PATH
hldel grant --identity-key FILE --agent HEX --aud ID... --scope S...
            [--days 1-7] --out FILE
hldel request --agent-key FILE --grant-file FILE --aud ID --action A
              --payload FILE
hldel init --config FILE --db FILE [--until TIME]
hldel verify --config FILE --db FILE --payload FILE --action A < request
hldel revoke --db FILE (--grant-hash HEX | --key FP)... [--note TEXT]
hldel revoked --db FILE
hldel fence --db FILE [--until TIME]

An option marked ... may be given again, with one value each time. TIME is
UTC, such as 2027-01-31T00:00:00Z. Exits 0 when done and 2 when not; verify
exits 1 for a request it refused.
";

const DONE: u8 = 0;
const REFUSED: u8 = 1;
const FAILED: u8 = 2;

/// What to print, and the status to exit with once it is printed.
type Said = (Vec<u8>, u8);
type Command = fn(&Args) -> Result<Said, Error>;

pub fn main() -> ExitCode {
    panic::set_hook(Box::new(|info| {
        complain(info);
        process::exit(FAILED.into());
    }));
    ExitCode::from(run().unwrap_or_else(|e| {
        complain(e);
        FAILED
    }))
}

fn run() -> Result<u8, Error> {
    // First, so that nothing is done whose answer has nowhere to go.
    let out = stdio::stdout()?;
    let (said, status) = answer(std::env::args_os().skip(1).collect())?;
    stdio::say(out, &said)?;
    Ok(status)
}

fn answer(words: Vec<OsString>) -> Result<Said, Error> {
    if let [help] | [_, help] = &words[..] {
        if help == "--help" {
            return done(HELP);
        }
    }
    let mut words = words.into_iter();
    let name = words.next().unwrap_or_default();
    let (takes_file, options, command): (_, _, Command) = match name.to_str() {
        Some("keygen-agent") => (true, "", keygen_agent),
        Some("grant") => {
            let options = "--identity-key --agent --aud... --scope... --days --out";
            (false, options, grant)
        }
        Some("request") => {
            let options = "--agent-key --grant-file --aud --action --payload";
            (false, options, request)
        }
        Some("init") => (false, "--config --db --until", init),
        Some("verify") => (false, "--config --db --payload --action", verify),
        Some("revoke") => (false, "--db --grant-hash... --key... --note", revoke),
        Some("revoked") => (false, "--db", revoked),
        Some("fence") => (false, "--db --until", fence),
        _ => return Err(Error::new("no such command: see hldel --help")),
    };
    command(&Args::parse(words, takes_file, options)?)
}

fn done(said: impl Into<Vec<u8>>) -> Result<Said, Error> {
    Ok((said.into(), DONE))
}

fn action(args: &Args) -> Result<Action, Error> {
    Action::parse(args.text("--action")?).during("--action")
}

fn keygen_agent(args: &Args) -> Result<Said, Error> {
    let path = args.file()?;
    let key = AgentKey::generate();
    let public = key.public();
    let seed = hex(&*key.seed()) + "\n";
    files::write_new(path, seed.as_bytes(), 0o600)?;
    let (public, fingerprint) = (hex(&public), Fingerprint::of(&public));
    done(format!("public={public}\nfingerprint={fingerprint}\n"))
}

fn grant(args: &Args) -> Result<Said, Error> {
    let (key, out) = (args.path("--identity-key")?, args.path("--out")?);
    let agent = args::hex("--agent", args.text("--agent")?.as_ref())?;
    let (aud, scopes) = (args.texts("--aud")?, args.texts("--scope")?);
    let days = match args.text_if_given("--days")?.unwrap_or("7").as_bytes() {
        [n @ b'1'..=b'7'] => u64::from(n - b'0'),
        _ => return Err(Error::new("--days is not 1 to 7")),
    };
    let key = IdentityKey::from_seed(&files::read_key(key)?);
    let now = system_clock()?;
    let grant = Grant::sign(&key, &agent, &aud, &scopes, now, now + days * 86400);
    let grant = grant.map_err(Error::new)?;
    files::write_new(out, grant.bytes(), 0o666)?;
    let (name, expires) = (hex(&grant.name()), utc(grant.exp()));
    done(format!("grant={name}\nexpires={expires}\n"))
}

fn request(args: &Args) -> Result<Said, Error> {
    let (key, grant) = (args.path("--agent-key")?, args.path("--grant-file")?);
    let (aud, action) = (args.text("--aud")?, action(args)?);
    let payload = args.path("--payload")?;
    let key = AgentKey::from_seed(&files::read_key(key)?);
    let bytes = files::read(files::open(grant)?, grant, REQUEST_MAX_BYTES as u64)?;
    // The verifier's to judge, but another file named here by mistake, such
    // as a key, would be sent to it.
    Grant::parse(&bytes).during(grant.display())?;
    let payload = read_payload(payload)?;
    let mut id = [0; 16];
    getrandom::getrandom(&mut id).during("a random id")?;
    let request = Request::sign(&key, aud, &action, &payload, system_clock()?, id, &bytes);
    done(request.map_err(Error::new)?.bytes())
}

fn init(args: &Args) -> Result<Said, Error> {
    let (config, db) = (args.path("--config")?, args.path("--db")?);
    let until = args.until()?;
    fenced(db::init(db, &Config::load(config)?, until, system_clock)?)
}

fn fence(args: &Args) -> Result<Said, Error> {
    let (db, until) = (args.path("--db")?, args.until()?);
    fenced(db::fence(db, until, system_clock)?)
}

fn fenced(fence: Fence) -> Result<Said, Error> {
    let (clock, mark) = (utc(fence.now), utc(fence.mark));
    let audience = fence.audience;
    done(format!("audience={audience}\nclock={clock}\nmark={mark}\n"))
}

fn verify(args: &Args) -> Result<Said, Error> {
    let (config, db) = (args.path("--config")?, args.path("--db")?);
    let (payload, action) = (args.path("--payload")?, action(args)?);
    let config = Config::load(config)?;
    let payload = read_payload(payload)?;
    let request = read_request(stdio::stdin()?)?;
    match decide(&config, db, &request, &payload, &action, system_clock)? {
        Answer::Allowed { allowed, body } => done(format!(
            "allowed principal={} agent={} grant={} body={} action={}\n",
            Fingerprint::of(allowed.principal()),
            Fingerprint::of(allowed.agent()),
            hex(allowed.grant_hash()),
            hex(&body),
            allowed.action(),
        )),
        Answer::Refused { word, refused } => {
            complain(&refused.why);
            let said = format!("refused step={} reason={word}\n", refused.step);
            Ok((said.into(), REFUSED))
        }
    }
}

fn revoke(args: &Args) -> Result<Said, Error> {
    let db = args.path("--db")?;
    let note = args.text_if_given("--note")?;
    let given = args.all(&["--grant-hash", "--key"]);
    let what = given.into_iter().map(|(name, value)| {
        if name == "--grant-hash" {
            return Ok(Revocation::Grant(args::hex(name, value)?));
        }
        let key = Fingerprint::parse(args::text(name, value)?);
        let key = key.ok_or_else(|| Error(format!("{name} is not a fingerprint")))?;
        Ok(Revocation::Key(key))
    });
    let what = what.collect::<Result<Vec<_>, Error>>()?;
    if what.is_empty() {
        return Err(Error::new("--grant-hash or --key is missing"));
    }
    let (audience, new) = db::revoke(db, &what, note, system_clock)?;
    let mut said = format!("audience={audience}\n");
    for (what, new) in what.iter().zip(new) {
        if let Revocation::Grant(hash) = what {
            let hash = hex(hash);
            complain(format!("grant {hash} was not checked against any grant"));
        }
        let new = if new { "new" } else { "already revoked" };
        said += &format!("{} {new}\n", named(what));
    }
    done(said)
}

fn revoked(args: &Args) -> Result<Said, Error> {
    let (_, entries) = db::revocations(args.path("--db")?)?;
    let line = |e: &db::Entry| {
        let note = e.note.as_ref().map(|n| format!(" note={}", visible(n)));
        let (what, at) = (named(&e.what), utc(e.at));
        format!("{what} at={at}{}\n", note.unwrap_or_default())
    };
    done(entries.iter().map(line).collect::<String>())
}

fn named(what: &Revocation) -> String {
    match what {
        Revocation::Grant(hash) => format!("grant={}", hex(hash)),
        Revocation::Key(fingerprint) => format!("key={fingerprint}"),
    }
}
