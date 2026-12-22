use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use crate::config::Config;
use crate::{db, decide, Answer, Error};
use hl_delegation::grant::Grant;
use hl_delegation::request::Request;
use hl_delegation::scope::Action;
use hl_identity::{AgentKey, Fingerprint, IdentityKey, PublicKey};
use rusqlite::{params, Connection};

pub const NOW: u64 = 1_800_000_000;
pub const PAYLOAD: &[u8] = b"payload";
pub const ACTION: &str = "queue:build.run:acme/app";

/// A directory of its own, 0700, removed when dropped.
pub struct Dir(pub PathBuf);

impl Dir {
    /// In memory where there is a place for it, since every commit syncs.
    pub fn new() -> Dir {
        let ram = Path::new("/dev/shm");
        match ram.is_dir() {
            true => Dir::within(ram),
            false => Dir::on_disk(),
        }
    }

    /// Where a sync takes time, so that there is a middle to a commit.
    pub fn on_disk() -> Dir {
        Dir::within(&std::env::temp_dir())
    }

    pub fn within(parent: &Path) -> Dir {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = parent.join(format!("hldel-test-{}-{n}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Dir(path)
    }

    /// With a database that has allowed nothing and takes requests signed
    /// after `NOW - 1000`.
    pub fn with_db() -> Dir {
        let dir = Dir::new();
        dir.init();
        dir
    }

    pub fn init(&self) {
        db::init(&self.db(), &config(), None, || Ok(NOW - 1120)).unwrap();
    }

    pub fn db(&self) -> PathBuf {
        self.0.join("db")
    }

    /// The directory and every file in it, with its mode and what it holds.
    pub fn snapshot(&self) -> BTreeMap<PathBuf, (u32, Option<Vec<u8>>)> {
        let one = |path: PathBuf| {
            let meta = fs::symlink_metadata(&path).unwrap();
            let bytes = meta.is_file().then(|| fs::read(&path).ok()).flatten();
            (path, (meta.mode(), bytes))
        };
        let (path, state) = one(self.0.clone());
        chmod(&self.0, 0o700).unwrap();
        let files = fs::read_dir(&self.0).unwrap();
        let mut all: BTreeMap<_, _> = files.map(|f| one(f.unwrap().path())).collect();
        chmod(&self.0, state.0 & 0o7777).unwrap();
        all.insert(path, state);
        all
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = chmod(&self.0, 0o700);
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Root reads and owns everything, so what refuses others can't be shown.
pub fn skipped_for_root(what: &str) -> bool {
    let root = rustix::process::geteuid().is_root();
    if root {
        eprintln!("SKIPPED, running as root: {what}");
    }
    root
}

pub fn chmod(path: &Path, mode: u32) -> std::io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

pub fn issuer() -> IdentityKey {
    IdentityKey::from_seed(&[1; 32])
}

pub fn agent() -> PublicKey {
    AgentKey::from_seed(&[2; 32]).public()
}

pub fn audience() -> String {
    format!("builds.{}", Fingerprint(([7; 32]).map(|b| b + 1)))
}

pub fn root(key: &PublicKey, scopes: &str) -> String {
    let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
    format!("[[root]]\nkey = \"{hex}\"\nscopes = [{scopes}]\n")
}

pub fn write_config(path: &Path, text: impl AsRef<[u8]>) {
    fs::write(path, text).unwrap();
    chmod(path, 0o644).unwrap();
}

pub fn config_text() -> String {
    let root = root(&issuer().public(), "\"queue:*:acme/*\"");
    format!("audience = \"{}\"\n{root}", audience())
}

pub fn config() -> Config {
    Config::parse(&config_text()).unwrap()
}

pub fn grant() -> Grant {
    let (aud, scopes) = (audience(), ["queue:build.run:acme/*"]);
    Grant::sign(
        &issuer(),
        &agent(),
        &[&aud],
        &scopes,
        NOW - 9000,
        NOW + 86400,
    )
    .unwrap()
}

pub fn id(n: u32) -> [u8; 16] {
    let mut id = [9; 16];
    id[..4].copy_from_slice(&n.to_be_bytes());
    id
}

pub fn action() -> Action {
    Action::parse(ACTION).unwrap()
}

/// The `n`th request, signed at `time`.
pub fn request(n: u32, time: u64) -> Vec<u8> {
    let key = AgentKey::from_seed(&[2; 32]);
    let grant = grant();
    let (aud, id) = (audience(), id(n));
    let signed = Request::sign(&key, &aud, &action(), PAYLOAD, time, id, grant.bytes());
    signed.unwrap().bytes().to_vec()
}

/// `allowed`, the word for a refusal, or `error`.
pub fn said(answer: &Result<Answer, Error>) -> &'static str {
    match answer {
        Ok(Answer::Allowed { .. }) => "allowed",
        Ok(Answer::Refused { word, .. }) => word,
        Err(_) => "error",
    }
}

pub fn ask(db: &Path, n: u32, time: u64, now: u64) -> Result<Answer, Error> {
    decide(&config(), db, &request(n, time), PAYLOAD, &action(), || {
        Ok(now)
    })
}

/// What a request signed and asked at `NOW` is told.
pub fn asked(db: &Path, n: u32) -> &'static str {
    said(&ask(db, n, NOW, NOW))
}

/// SQLite as anyone would open it, with none of `hldel`'s rules.
pub fn raw(path: impl AsRef<Path>) -> Connection {
    let conn = Connection::open(path).unwrap();
    conn.busy_timeout(std::time::Duration::ZERO).unwrap();
    conn
}

pub fn raw_insert(conn: &Connection, n: u32) -> rusqlite::Result<usize> {
    let sql = "INSERT INTO seen (agent, id, time) VALUES (?1, ?2, ?3)";
    conn.execute(sql, params![agent(), id(n), NOW.to_be_bytes()])
}

pub fn locked(path: &Path) -> bool {
    raw(path).execute_batch("BEGIN IMMEDIATE").is_err()
}
