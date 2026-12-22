//! The database: the audience it serves, the requests seen, the mark, and
//! what is revoked. Each rule here that looks needless keeps SQLite from
//! allowing a request twice (`docs/design-v1.md` §5 in hl-delegation).

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::Duration;

use hl_delegation::seen::{SeenStore, HELD_FOR};
use hl_delegation::verify;
use hl_identity::{Fingerprint, PublicKey};
use rusqlite::{params, Connection, OpenFlags, TransactionBehavior};

use crate::config::Config;
use crate::{During, Error};

const VERSION: i64 = 1;

/// Every table has a rowid and a primary key, so SQLite keeps each key
/// twice and `integrity_check` compares the copies. Times are 8 bytes,
/// big-endian, because SQLite's integers are signed.
const SCHEMA: &str = "
CREATE TABLE state (
    audience TEXT NOT NULL,
    pruned_through BLOB NOT NULL,
    PRIMARY KEY (audience, pruned_through)
) STRICT;
CREATE TABLE seen (
    agent BLOB NOT NULL,
    id BLOB NOT NULL,
    time BLOB NOT NULL,
    PRIMARY KEY (agent, id)
) STRICT;
CREATE INDEX seen_time ON seen (time);
CREATE TABLE revoked (
    kind TEXT NOT NULL,
    hash BLOB NOT NULL,
    at BLOB NOT NULL,
    note TEXT,
    PRIMARY KEY (kind, hash)
) STRICT;
";

/// How far ahead of the verifier's clock a request's `time` may be, seconds.
const SKEW: u64 = 120;
/// How many requests may be held for one agent.
const AGENT_LIMIT: i64 = 1000;
const NOTE_MAX_BYTES: usize = 200;

/// Why a store would not record a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Cause {
    /// The request is no newer than the mark, so whether it was seen is no
    /// longer known.
    Mark,
    /// Its agent has as many requests held as it may.
    Limit,
    /// Not a decision: the store could not answer.
    Failure(Error),
}

impl fmt::Display for Cause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Cause::Mark => write!(f, "request is no newer than the store's mark"),
            Cause::Limit => write!(f, "agent has {AGENT_LIMIT} requests held"),
            Cause::Failure(e) => write!(f, "{e}"),
        }
    }
}

impl From<Error> for Cause {
    fn from(e: Error) -> Cause {
        Cause::Failure(e)
    }
}

impl From<rusqlite::Error> for Cause {
    fn from(e: rusqlite::Error) -> Cause {
        Cause::Failure(e.into())
    }
}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Error {
        Error(format!("database: {e}"))
    }
}

type Sync = fn(&File) -> io::Result<()>;

/// An open database whose place, owner, modes and pragmas are as they
/// must be. What it holds is checked by [`Database::begin`].
///
/// Private, as [`Transaction`] is: a caller could record a request without
/// asking what is revoked, or whose audience this is.
/// ```compile_fail,E0603
/// use hldel::db::Database;
/// ```
pub(crate) struct Database {
    conn: Connection,
    dir: File,
    sync: Sync,
}

/// Refuses what is not `uid`'s alone. The file is never opened to look at
/// it: closing it again would drop the locks SQLite holds.
fn private(path: &Path, mode: u32, uid: u32) -> Result<fs::Metadata, Error> {
    let meta = fs::symlink_metadata(path).during(path.display())?;
    let wrong = |what: String| Err(Error(format!("{}: {what}", path.display())));
    if meta.uid() != uid {
        return wrong(format!("owned by user {}, not {uid}", meta.uid()));
    }
    if meta.mode() & 0o777 != mode {
        return wrong(format!("mode {:o}, not {mode:o}", meta.mode() & 0o777));
    }
    Ok(meta)
}

/// Sets a pragma and reads it back: SQLite takes a value it doesn't know
/// in silence.
fn pragma(conn: &Connection, name: &str, value: i64) -> Result<(), Error> {
    conn.pragma_update(None, name, value)?;
    match conn.pragma_query_value(None, name, |r| r.get(0))? {
        got if value == got => Ok(()),
        got => Err(Error(format!("{name} is {got}, not {value}"))),
    }
}

impl Database {
    pub(crate) fn open(path: &Path) -> Result<Database, Error> {
        // SQLite reads options out of a relative path like `file:db?nolock=1`.
        let path = &fs::canonicalize(path).during(path.display())?;
        let uid = rustix::process::geteuid().as_raw();
        let meta = private(path, 0o600, uid)?;
        if !meta.is_file() || meta.nlink() != 1 {
            let what = "not a regular file with one name";
            return Err(Error(format!("{}: {what}", path.display())));
        }
        let dir = path.parent().ok_or_else(|| Error::new("no directory"))?;
        private(dir, 0o700, uid)?;
        // Opened now, since an allow must not find out later that it can't.
        let dir = File::open(dir).during(dir.display())?;

        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path, flags)?;
        conn.busy_timeout(Duration::from_secs(5))?;
        // Only read: converting a WAL database would hide a lost WAL file.
        let journal: String = conn.pragma_query_value(None, "journal_mode", |r| r.get(0))?;
        if journal != "delete" {
            return Err(Error(format!("journal_mode is {journal}, not delete")));
        }
        const EXTRA: i64 = 3;
        pragma(&conn, "synchronous", EXTRA)?;
        // Matters on macOS only, whose fsync leaves data in the drive's cache.
        pragma(&conn, "fullfsync", 1)?;
        Ok(Database {
            conn,
            dir,
            sync: File::sync_all,
        })
    }

    /// Takes the lock, waiting up to 5 s, then checks everything held. The
    /// lock lasts until the transaction commits or is dropped.
    pub(crate) fn begin(&mut self) -> Result<Transaction<'_>, Error> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let ok: String = tx.pragma_query_value(None, "integrity_check", |r| r.get(0))?;
        if ok != "ok" {
            return Err(Error(format!("database is damaged: {ok}")));
        }
        let version: i64 = tx.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if version != VERSION {
            let what = format!("database has schema version {version}, not {VERSION}");
            return Err(Error(what));
        }
        let fresh = Connection::open_in_memory()?;
        fresh.execute_batch(SCHEMA)?;
        if schema(&tx)? != schema(&fresh)? {
            return Err(Error::new("database has another schema"));
        }
        let state = tx
            .prepare("SELECT audience, pruned_through FROM state")?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<Vec<(String, [u8; 8])>, _>>()?;
        let [(audience, mark)] = &state[..] else {
            return Err(Error::new("database has no one audience and mark"));
        };
        Ok(Transaction {
            audience: audience.clone(),
            mark: u64::from_be_bytes(*mark),
            tx: Some(tx),
            dir: &self.dir,
            sync: self.sync,
            cause: None,
        })
    }
}

/// Every object and its text, a planted trigger included.
fn schema(conn: &Connection) -> Result<Vec<[String; 4]>, Error> {
    let sql = "SELECT type, name, tbl_name, coalesce(sql, '') FROM sqlite_schema ORDER BY name";
    let mut query = conn.prepare(sql)?;
    let rows = query.query_map([], |r| Ok([r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?]))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// The store for one decision: an open transaction that at most one insert
/// commits, so that what it answers true to is on disk.
pub(crate) struct Transaction<'a> {
    /// None once an insert has used it.
    tx: Option<rusqlite::Transaction<'a>>,
    dir: &'a File,
    sync: Sync,
    audience: String,
    /// No request signed at or before this can be recorded.
    pub(crate) mark: u64,
    cause: Option<Cause>,
}

impl<'a> Transaction<'a> {
    pub(crate) fn audience(&self) -> &str {
        &self.audience
    }

    /// Why the insert failed, if one did. `verify` keeps only its text.
    pub(crate) fn cause(self) -> Option<Cause> {
        self.cause
    }

    fn take(&mut self) -> Result<rusqlite::Transaction<'a>, Error> {
        self.tx.take().ok_or_else(spent)
    }

    pub(crate) fn revoked(&self) -> Result<Vec<Entry>, Error> {
        let tx = self.tx.as_ref().ok_or_else(spent)?;
        let mut query = tx.prepare("SELECT kind, hash, at, note FROM revoked ORDER BY rowid")?;
        let mut rows = query.query([])?;
        let mut entries = vec![];
        while let Some(row) = rows.next()? {
            let (kind, hash): (String, [u8; 32]) = (row.get(0)?, row.get(1)?);
            entries.push(Entry {
                what: match kind.as_str() {
                    "grant" => Revocation::Grant(hash),
                    "key" => Revocation::Key(Fingerprint(hash)),
                    _ => return Err(Error(format!("{kind:?} is revoked, not a grant or key"))),
                },
                at: u64::from_be_bytes(row.get(2)?),
                note: row.get(3)?,
            });
        }
        Ok(entries)
    }

    fn insert(
        &mut self,
        agent: &PublicKey,
        id: &[u8; 16],
        time: u64,
        now: u64,
    ) -> Result<bool, Cause> {
        let tx = self.take()?;
        let held = "SELECT EXISTS (SELECT 1 FROM seen WHERE agent = ?1 AND id = ?2)";
        if tx.query_row(held, params![agent, id], |r| r.get(0))? {
            return Ok(false);
        }
        // An entry goes once `now > time + HELD_FOR`.
        let keep_from = now.saturating_sub(HELD_FOR).to_be_bytes();
        let newest_gone = "SELECT max(time) FROM seen WHERE time < ?1";
        let gone: Option<[u8; 8]> = tx.query_row(newest_gone, [keep_from], |r| r.get(0))?;
        let mark = self.mark.max(gone.map_or(0, u64::from_be_bytes));
        if time <= mark {
            return Err(Cause::Mark);
        }
        let left = "SELECT count(*) FROM seen WHERE agent = ?1 AND time >= ?2";
        let left: i64 = tx.query_row(left, params![agent, keep_from], |r| r.get(0))?;
        if left >= AGENT_LIMIT {
            return Err(Cause::Limit);
        }
        tx.execute("DELETE FROM seen WHERE time < ?1", [keep_from])?;
        set_mark(&tx, mark)?;
        tx.execute(
            "INSERT INTO seen (agent, id, time) VALUES (?1, ?2, ?3)",
            params![agent, id, time.to_be_bytes()],
        )?;
        commit(tx, self.dir, self.sync)?;
        Ok(true)
    }
}

fn spent() -> Error {
    Error::new("this transaction has been used")
}

/// Commits, then syncs the directory: SQLite's own sync of it, which makes
/// the journal's removal last, is skipped in silence if it can't open it.
/// Until then a power cut could bring the journal back, and with it the
/// state before this commit or an earlier one.
fn commit(tx: rusqlite::Transaction, dir: &File, sync: Sync) -> Result<(), Error> {
    tx.commit()?;
    sync(dir).during("syncing the database's directory")
}

fn set_mark(tx: &Connection, mark: u64) -> Result<(), Error> {
    let sql = "UPDATE state SET pruned_through = ?1";
    tx.execute(sql, [mark.to_be_bytes()])?;
    Ok(())
}

impl SeenStore for Transaction<'_> {
    type Error = Cause;

    fn insert_if_absent(
        &mut self,
        agent: &PublicKey,
        id: &[u8; 16],
        time: u64,
        now: u64,
    ) -> Result<bool, Cause> {
        let answer = self.insert(agent, id, time, now);
        self.cause = answer.clone().err();
        answer
    }
}

/// A grant, by the SHA-256 of its exact bytes, or the key of a principal
/// or an agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Revocation {
    Grant([u8; 32]),
    Key(Fingerprint),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub what: Revocation,
    /// When it was first revoked, Unix seconds.
    pub at: u64,
    pub note: Option<String>,
}

/// What [`init`] and [`fence`] left, and the clock they went by, for the
/// operator to check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fence {
    pub audience: String,
    pub now: u64,
    pub mark: u64,
}

/// The mark that refuses every request allowed by a verifier whose clock
/// never read past `now`, nor past `until - 120`.
fn fenced(now: u64, until: Option<u64>) -> u64 {
    now.saturating_add(SKEW).max(until.unwrap_or(0))
}

/// Makes the database, never over a file already there. Killed partway, it
/// leaves one that is refused.
pub fn init(
    path: &Path,
    config: &Config,
    until: Option<u64>,
    clock: impl FnOnce() -> Result<u64, Error>,
) -> Result<Fence, Error> {
    let parent = match path.parent() {
        Some(p) if p != Path::new("") => p,
        _ => Path::new("."),
    };
    let dir = fs::canonicalize(parent).during(parent.display())?;
    private(&dir, 0o700, rustix::process::geteuid().as_raw())?;
    let mut new = OpenOptions::new();
    new.write(true).create_new(true).mode(0o600);
    new.open(path).during(path.display())?;

    let mut db = Database::open(path)?;
    let tx = db
        .conn
        .transaction_with_behavior(TransactionBehavior::Immediate)?;
    let now = clock()?;
    let mark = fenced(now, until);
    tx.execute_batch(SCHEMA)?;
    tx.pragma_update(None, "user_version", VERSION)?;
    tx.execute(
        "INSERT INTO state (audience, pruned_through) VALUES (?1, ?2)",
        params![config.audience(), mark.to_be_bytes()],
    )?;
    commit(tx, &db.dir, db.sync)?;
    Ok(Fence {
        audience: config.audience().to_owned(),
        now,
        mark,
    })
}

/// After a restore: refuses for good every request that may have been
/// allowed since the copy was made. Never lowers the mark.
pub fn fence(
    path: &Path,
    until: Option<u64>,
    clock: impl FnOnce() -> Result<u64, Error>,
) -> Result<Fence, Error> {
    Database::open(path)?.fence(until, clock)
}

/// Revokes all of `what` or, on an error, none. Returns the database's
/// audience and, for each, whether it was new; one that wasn't keeps its
/// first time and note.
pub fn revoke(
    path: &Path,
    what: &[Revocation],
    note: Option<&str>,
    clock: impl FnOnce() -> Result<u64, Error>,
) -> Result<(String, Vec<bool>), Error> {
    Database::open(path)?.revoke(what, note, clock)
}

/// The database's audience and what is revoked, oldest first. The database
/// is closed by the time this returns, so a slow reader of the list holds
/// up no verifier.
pub fn revocations(path: &Path) -> Result<(String, Vec<Entry>), Error> {
    let mut db = Database::open(path)?;
    let tx = db.begin()?;
    Ok((tx.audience().to_owned(), tx.revoked()?))
}

impl Database {
    fn fence(
        &mut self,
        until: Option<u64>,
        clock: impl FnOnce() -> Result<u64, Error>,
    ) -> Result<Fence, Error> {
        let mut t = self.begin()?;
        let now = clock()?;
        let mark = fenced(now, until).max(t.mark);
        let tx = t.take()?;
        set_mark(&tx, mark)?;
        commit(tx, t.dir, t.sync)?;
        Ok(Fence {
            audience: t.audience,
            now,
            mark,
        })
    }

    fn revoke(
        &mut self,
        what: &[Revocation],
        note: Option<&str>,
        clock: impl FnOnce() -> Result<u64, Error>,
    ) -> Result<(String, Vec<bool>), Error> {
        if !note.is_none_or(note_ok) {
            let what = format!("a note is up to {NOTE_MAX_BYTES} bytes of printable text");
            return Err(Error(what));
        }
        let mut t = self.begin()?;
        let at = clock()?.to_be_bytes();
        let tx = t.take()?;
        let mut new = vec![];
        for what in what {
            let (kind, hash) = match what {
                Revocation::Grant(hash) => ("grant", hash),
                Revocation::Key(fingerprint) => ("key", &fingerprint.0),
            };
            let sql = "INSERT INTO revoked (kind, hash, at, note) VALUES (?1, ?2, ?3, ?4)
                       ON CONFLICT (kind, hash) DO NOTHING";
            new.push(tx.execute(sql, params![kind, hash, at, note])? == 1);
        }
        commit(tx, t.dir, t.sync)?;
        Ok((t.audience, new))
    }
}

fn note_ok(note: &str) -> bool {
    // escape_debug alters what isn't printable, and these three. The `a`
    // is because it also alters a combining mark at the very start.
    let plain = format!("a{note}").replace(['"', '\'', '\\'], "a");
    note.len() <= NOTE_MAX_BYTES && plain.escape_debug().eq(plain.chars())
}

/// What step 9 of `verify` refuses.
pub(crate) fn listed(entries: &[Entry]) -> verify::Revoked {
    let grants = entries.iter().filter_map(|e| match e.what {
        Revocation::Grant(hash) => Some(hash),
        Revocation::Key(_) => None,
    });
    let keys = entries.iter().filter_map(|e| match e.what {
        Revocation::Key(fingerprint) => Some(fingerprint),
        Revocation::Grant(_) => None,
    });
    verify::Revoked::new(grants, keys)
}

#[cfg(test)]
mod tests;
