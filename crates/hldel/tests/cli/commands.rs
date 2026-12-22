use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::process::Command;

use hl_delegation::grant::Grant;
use hl_identity::{AgentKey, Fingerprint};

use crate::support::*;
use crate::world::*;

/// The issuer's key is a person's identity, which `hlid` makes.
#[test]
fn from_a_new_key_to_an_allow_and_its_revocation() {
    let world = World(Dir::new());
    let at = world.at();
    write_key(&at.join("id.key"), 1);
    write_config(&at.join("config"), config_text());
    fs::write(at.join("payload"), PAYLOAD).unwrap();

    let key = did(at, "keygen-agent agent.key");
    let (public, agent) = (key.value("public"), key.value("fingerprint"));
    let terms = format!("--agent {public} --aud {}", audience());
    let granted = did(at, &format!("{GRANT} {terms} --out grant"));
    let grant = granted.value("grant");
    assert_eq!(
        did(at, "init --config config --db db").value("audience"),
        audience()
    );

    let request = || did(at, &format!("{REQUEST} {}", audience())).out;
    let early = world.ask(&request());
    assert_eq!(early.text(), "refused step=10 reason=mark\n");
    assert!(!early.err.is_empty());
    wait_out_the_mark(&world.0);

    let first = request();
    let principal = issuer().fingerprint();
    // `printf payload | sha256sum`
    let body = "239f59ed55e737c77147cf55ad0c1b030b6d7ee748a7426952f9b852d5a935e5";
    let allowed = format!(
        "allowed principal={principal} agent={agent} grant={grant} body={body} action={ACTION}\n"
    );
    assert_eq!(world.ask(&first).text(), allowed);
    assert_eq!(world.ask(&first).text(), "refused step=10 reason=replay\n");

    let revoke = format!("revoke --db db --grant-hash {grant} --note");
    let mut revoke: Vec<_> = revoke.split(' ').collect();
    revoke.push("lost key=laptop");
    let ran = run_words(at, &revoke);
    let new = format!("audience={}\ngrant={grant} new\n", audience());
    assert_eq!(ran.text(), new);
    assert!(ran.err.contains("not checked"), "{}", ran.err);
    let told = world.ask(&request());
    assert_eq!(told.text(), "refused step=9 reason=grant-revoked\n");

    let again = did(
        at,
        &format!("revoke --db db --key {agent} --grant-hash {grant}"),
    );
    let lines: Vec<_> = again.text().lines().skip(1).collect();
    let both = [
        format!("key={agent} new"),
        format!("grant={grant} already revoked"),
    ];
    assert_eq!(lines, both, "in the order given");
    assert_eq!(again.err.matches("not checked").count(), 2, "{}", again.err);
    let told = world.ask(&request());
    assert_eq!(told.said(), "grant-revoked");

    // Notes are kept clean, but by `hldel` alone.
    let sql = "UPDATE revoked SET note = 'a' || char(10) || 'allowed ' WHERE kind = 'key'";
    raw(world.0.db()).execute(sql, []).unwrap();
    let listed = did(at, "revoked --db db");
    let lines: Vec<_> = listed.text().lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].starts_with(&format!("grant={grant} at=20")));
    assert!(lines[0].ends_with("Z note=lost key=laptop"));
    assert!(lines[1].starts_with(&format!("key={agent} at=20")));
    assert!(lines[1].ends_with("Z note=a\\u{a}allowed "));
}

/// Seconds since 1970, as `date` reads what was printed.
fn seconds(time: &str) -> u64 {
    let date = Command::new("date")
        .args(["-u", "+%s", "-d", time])
        .output();
    let text = String::from_utf8(date.unwrap().stdout).unwrap();
    text.trim().parse().unwrap()
}

#[test]
fn a_grant_runs_the_days_it_was_given() {
    let world = World::new();
    for (days, option) in [(7, ""), (1, " --days 1"), (3, " --days 3")] {
        let _ = fs::remove_file(world.at().join("new"));
        let ran = did(world.at(), &(world.grant("new") + option));
        let grant = Grant::parse(&fs::read(world.at().join("new")).unwrap()).unwrap();
        assert_eq!(grant.exp() - grant.nbf(), days * 86400);
        assert!(hldel::system_clock().unwrap() - grant.nbf() < 60);
        assert_eq!(seconds(ran.value("expires")), grant.exp());
    }
}

#[test]
fn every_value_of_an_option_given_again_counts() {
    let world = World::new();
    let line = world.grant("new") + " --aud other.x --scope queue:build.run:beta/*";
    let line = line.replace("other.x", &audience().replace("builds.", "other."));
    did(world.at(), &line);
    let grant = Grant::parse(&fs::read(world.at().join("new")).unwrap()).unwrap();
    let audiences = [audience(), audience().replace("builds.", "other.")];
    assert_eq!(grant.aud(), audiences);
    let scopes: Vec<_> = grant.scopes().iter().map(|s| s.to_string()).collect();
    assert_eq!(scopes, ["queue:build.run:acme/*", "queue:build.run:beta/*"]);

    let hashes = (1..=2).map(|n| format!("--grant-hash {}", format!("{n:02x}").repeat(32)));
    let keys = (1..=30).map(|n| format!("--key {}", Fingerprint([n; 32])));
    let all: Vec<_> = hashes.chain(keys).collect();
    let ran = did(world.at(), &format!("revoke --db db {}", all.join(" ")));
    assert_eq!(ran.text().matches(" new\n").count(), 32);
    let whole = did(world.at(), "revoked --db db").out;
    assert_eq!(whole.split(|b| *b == b'\n').count(), 33);

    // A disk that takes only the start of the list.
    let script = format!(
        "trap '' XFSZ; ulimit -f 1; exec {} revoked --db db > list",
        env!("CARGO_BIN_EXE_hldel")
    );
    let mut shell = Command::new("sh");
    shell.arg("-c").arg(script).current_dir(world.at());
    assert_eq!(shell.output().unwrap().status.code(), Some(2));
    let list = fs::read(world.at().join("list")).unwrap();
    assert!(!list.is_empty() && list.len() < whole.len());
}

#[test]
fn a_fence_prints_its_clock_and_mark_and_refuses_up_to_it() {
    let world = World::new();
    let request = world.request();
    let fence = did(world.at(), "fence --db db");
    assert_eq!(fence.value("audience"), audience());
    let clock = seconds(fence.value("clock"));
    assert!(hldel::system_clock().unwrap() - clock < 60);
    assert_eq!(seconds(fence.value("mark")), clock + 120);
    assert_eq!(world.ask(&request).said(), "mark");

    let until = "2999-02-28T23:59:59Z";
    let init = format!("init --config config --db new --until {until}");
    for line in [
        &format!("fence --db db --until {until}"),
        "fence --db db",
        &init,
    ] {
        assert_eq!(did(world.at(), line).value("mark"), until, "{line}");
    }
}

#[test]
fn a_file_made_is_whole_and_new_or_not_there() {
    let world = World::new();
    let new = &world.at().join("new");
    let grant = world.grant("new");
    for (line, mode) in [("keygen-agent new", 0o600), (&grant, 0o644)] {
        fs::write(new, "mine").unwrap();
        assert_eq!(run(world.at(), line).code, 2);
        assert_eq!(fs::read(new).unwrap(), b"mine");
        fs::remove_file(new).unwrap();
        symlink("elsewhere", new).unwrap();
        assert_eq!(run(world.at(), line).code, 2);
        assert!(!world.at().join("elsewhere").exists());
        fs::remove_file(new).unwrap();

        // A disk that takes no byte of it.
        let limited = |limit: &str| {
            let binary = env!("CARGO_BIN_EXE_hldel");
            let script =
                format!("umask 022; trap '' XFSZ; ulimit -f {limit}; exec {binary} {line}");
            let mut shell = Command::new("sh");
            shell.arg("-c").arg(script).current_dir(world.at());
            Ran::new(shell.output().unwrap(), false)
        };
        let failed = limited("0");
        assert_eq!(failed.code, 2);
        assert!(failed.err.contains("too large"), "{}", failed.err);
        assert!(!new.exists());
        assert_eq!(limited("unlimited").code, 0);
        let made = fs::metadata(new).unwrap().permissions().mode();
        assert_eq!(made & 0o777, mode);
        fs::remove_file(new).unwrap();
        if !skipped_for_root("a directory that can't be synced") {
            let shut = &world.at().join("shut");
            fs::create_dir(shut).unwrap();
            chmod(shut, 0o300).unwrap();
            let failed = run(world.at(), &line.replace("new", "shut/new"));
            assert_eq!(failed.code, 2);
            chmod(shut, 0o700).unwrap();
            // It only goes if it is empty.
            fs::remove_dir(shut).unwrap();
        }
    }

    let public = did(world.at(), "keygen-agent new");
    let another = did(world.at(), "keygen-agent another");
    assert_ne!(public.value("public"), another.value("public"));
    let text = fs::read_to_string(new).unwrap();
    let digits = text.strip_suffix('\n').unwrap();
    assert!(digits.len() == 64 && !public.text().contains(digits));
    let mut seed = [0; 32];
    for (byte, two) in seed.iter_mut().zip(digits.as_bytes().chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(two).unwrap(), 16).unwrap();
    }
    let key = Fingerprint::of(&AgentKey::from_seed(&seed).public());
    assert_eq!(public.value("fingerprint"), key.to_string());
}

#[test]
fn a_key_not_the_users_alone_or_not_a_key_signs_nothing_and_is_not_shown() {
    let world = World::new();
    let path = |name: &str| world.at().join(name);
    let seed = "5e".repeat(32);
    let put = |text: &str, mode: u32| {
        let _ = fs::remove_file(path("bad"));
        fs::write(path("bad"), text).unwrap();
        chmod(&path("bad"), mode).unwrap();
    };
    let grant = world.grant("new").replace("id.key", "bad");
    let request = format!("{REQUEST} {}", audience()).replace("agent.key", "bad");
    let refused = |what: &str, line: &str| {
        let before = world.0.snapshot();
        let ran = run(world.at(), line);
        assert_eq!(ran.code, 2, "{what}: {line}");
        assert!(!ran.err.contains(&seed[..8]), "{}", ran.err);
        assert_eq!(world.0.snapshot(), before, "{what}");
    };
    let (short, long) = (&seed[1..], format!("{seed}0"));
    let padded = format!("{seed}{}", "\n".repeat(65));
    let sign = format!("+{}", &seed[1..]);
    let mut cases = vec![
        ("empty", "", 0o600),
        ("short", short, 0o600),
        ("long", &long, 0o600),
        ("large", &padded, 0o600),
        ("not hex", &sign, 0o600),
    ];
    for bit in 0..6 {
        cases.push(("shared", &seed, 0o600 | 1 << bit));
    }
    for (what, text, mode) in cases {
        put(text, mode);
        refused(what, &grant);
        refused(what, &request);
    }
    fs::remove_file(path("bad")).unwrap();
    refused("missing", &grant);
    fs::create_dir(path("bad")).unwrap();
    refused("a directory", &grant);
    fs::remove_dir(path("bad")).unwrap();
    if !skipped_for_root("another user's key") {
        symlink("/etc/passwd", path("bad")).unwrap();
        let ran = run(world.at(), &grant);
        assert!(ran.err.contains("another user"), "{}", ran.err);
    }

    let root = format!("[[root]]\nkey = \"{}g\"\nscopes = []\n", &seed[1..]);
    let text = format!("audience = \"{}\"\n{root}", audience());
    let verify = VERIFY.replace("config --db", "config2 --db");
    write_config(&path("config2"), &text);
    refused("a digit wrong in a config", &verify);
    write_config(&path("config2"), text.replace("scopes", "scope"));
    let ran = run(world.at(), &verify);
    assert!(ran.err.contains("config2: line 4: "), "{}", ran.err);

    // A good key, named where something else belongs, and as large as one may be.
    put(&format!(" \t{seed}{}", "\n".repeat(62)), 0o600);
    let signed_by_another = request.replace("bad", "agent.key");
    refused(
        "as a grant",
        &signed_by_another.replace("--grant-file grant", "--grant-file bad"),
    );
    refused("as a config", &VERIFY.replace("config --db", "bad --db"));
    refused("as an argument", &format!("fence --db db {seed}"));
    refused("as a key's file", &grant.replace("bad", &seed));
    refused("as a key's file", &request.replace("bad", &seed));
    refused("in an option", &format!("fence --db db --key={seed}"));
    refused("as a hash", &format!("revoke --db db --grant-hash {seed}0"));
    did(world.at(), &grant);
    assert!(!did(world.at(), &request).out.is_empty());
}

#[test]
fn an_argument_missing_repeated_or_unknown_stops_every_command() {
    let world = World::new();
    let at = world.at();
    let refused = |words: &[&str]| {
        let before = world.0.snapshot();
        assert_eq!(run_words(at, words).code, 2, "{words:?}");
        assert_eq!(world.0.snapshot(), before, "{words:?}");
    };
    let (hash, key) = ("ab".repeat(32), Fingerprint([3; 32]).to_string());
    let grant = world.grant("new") + " --days 3";
    let request = format!("{REQUEST} {}", audience());
    let revoke = format!("revoke --db db --grant-hash {hash} --note a");
    let until = "--until 2027-01-31T00:00:00Z";
    let (init, fence) = (
        format!("init --config config --db db2 {until}"),
        format!("fence --db db {until}"),
    );
    let may_go = ["--days", "--until", "--note"];
    for line in [
        "keygen-agent new.key",
        &grant,
        &request,
        &init,
        VERIFY,
        &revoke,
        "revoked --db db",
        &fence,
    ] {
        let words: Vec<_> = line.split(' ').collect();
        refused(&[&words[..], &["more"]].concat());
        refused(&[&words[..], &["--more", "x"]].concat());
        refused(&[&words[..], &["-h"]].concat());
        refused(&[&words[..], &["--help"]].concat());
        for at in (1..words.len()).filter(|n| words[*n].starts_with("--")) {
            let (option, value) = (words[at], words[at + 1]);
            let rest = [&words[..at], &words[at + 2..]].concat();
            if !may_go.contains(&option) {
                refused(&rest);
            }
            refused(&[&rest[..], &[option]].concat());
            refused(&[&rest[..1], &[option], &rest[1..], &["x"]].concat());
            if !["--aud", "--scope", "--grant-hash"].contains(&option) || line == request {
                refused(&[&words[..], &[option, value]].concat());
            }
        }
        let help = did(at, &format!("{} --help", words[0]));
        assert!(help.text().contains(&format!("\nhldel {}", words[0])));
        if line != VERIFY {
            did(at, line);
        }
    }
    let (with_hash, with_note) = (format!("{revoke}2 --key {key}"), "revoke --db db --note a");
    for line in [
        "keygen-agent",
        "nothing --db db",
        "",
        with_note,
        &format!("revoke --db db --key {key} --key {hash}"),
        &format!("revoke --db db --key {key} --note --key"),
        &with_hash.replace(&hash, &hash[1..]),
        &with_hash.replace(&hash, &key),
        &with_hash.replace("a2", "a\tb"),
        &with_hash.replace("a2", &"a".repeat(201)),
        &fence.replace("31T", "32T"),
        &world.grant("new2 --days 0"),
        &world.grant("new2 --days 8"),
        &world.grant("new2 --days 07"),
        &world.grant("new2").replace("acme/*", "acme/../*"),
        &world.grant("new2").replace("--agent ", "--agent 0"),
        &request.replace("acme/app", "acme/*"),
        &VERIFY.replace("acme/app", "acme/*"),
        &VERIFY.replace("payload payload", "payload no\n\u{1b}[1mallowed"),
    ] {
        refused(&line.split(' ').collect::<Vec<_>>());
    }
    did(at, &with_hash);
    assert!(did(at, "--help").text().contains("\nhldel verify "));
}
