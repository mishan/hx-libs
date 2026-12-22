//! The traps of `docs/design-v1.md` §5, "Using SQLite without its traps".

use std::fs;
use std::path::Path;

use crate::db::{self, fence, revocations, revoke, Database};
use rusqlite::Connection;

use crate::tests::processes::child;
use crate::tests::support::*;

/// What `Database::open` refuses it for.
fn refused(path: &Path) -> String {
    Database::open(path).err().expect("refused").to_string()
}

#[test]
fn a_path_is_never_read_as_options() {
    // Control: what SQLite makes of such a name.
    let dir = Dir::with_db();
    let uri = format!("file:{}?nolock=1", dir.db().display());
    let [first, second] = [raw(&uri), raw(&uri)];
    for conn in [&first, &second] {
        conn.execute_batch("BEGIN IMMEDIATE").unwrap();
    }
    assert_eq!(raw_insert(&first, 1), Ok(1));
    assert_eq!(raw_insert(&second, 1), Ok(1), "allowed twice");
    drop((first, second));
    assert!(Database::open(Path::new(&uri)).is_err());

    // A file really called that, asked for from its own directory.
    let dir = Dir::with_db();
    for name in ["file:db?nolock=1", ":memory:", "file:db"] {
        let status = child("relative", &dir.0).env("NAME", name).status();
        assert!(status.success(), "{name}");
        assert_eq!(asked(&dir.0.join(name), 1), "replay", "{name}");
    }
    assert_eq!(asked(&dir.db(), 1), "allowed", "never touched");
}

#[test]
fn nothing_but_sqlite_opens_the_database() {
    let dir = Dir::with_db();
    // Control: closing any other descriptor on it drops SQLite's locks.
    let mut conn = raw(dir.db());
    let tx = conn.transaction().unwrap();
    raw_insert(&tx, 1).unwrap();
    let other = || child("insert", &dir.db()).status().success();
    assert!(!other(), "locked out");
    fs::read(dir.db()).unwrap();
    assert!(other(), "let in, to record the same request");
    drop(tx);
    drop(conn);

    // A process of its own: a fork by another test would hold the file
    // open a moment longer.
    #[cfg(target_os = "linux")]
    assert!(child("watch", &Dir::with_db().0).status().success());
}

/// How often each operation opens the database in `dir`.
#[cfg(target_os = "linux")]
pub fn watch_opens(dir: &Path) {
    use rustix::fs::inotify::{add_watch, init, CreateFlags, ReadFlags, Reader, WatchFlags};
    let db = &dir.join("db");
    let watch = init(CreateFlags::NONBLOCK).unwrap();
    let flags = WatchFlags::OPEN | WatchFlags::CLOSE;
    add_watch(&watch, dir, flags).unwrap();
    let opened = |run: &dyn Fn()| {
        run();
        let mut buf = [std::mem::MaybeUninit::uninit(); 4096];
        let mut events = Reader::new(&watch, &mut buf);
        let mut seen = vec![];
        while let Ok(event) = events.next() {
            if event.file_name() == Some(c"db") {
                seen.push(event.events());
            }
        }
        seen
    };
    let once = [ReadFlags::OPEN, ReadFlags::CLOSE_WRITE];
    assert_eq!(opened(&|| assert_eq!(asked(db, 1), "allowed")), once);
    assert_eq!(opened(&|| assert_eq!(asked(db, 1), "replay")), once);
    assert_eq!(opened(&|| assert!(revocations(db).is_ok())), once);
    assert_eq!(
        opened(&|| assert!(revoke(db, &[], None, || Ok(1)).is_ok())),
        once
    );
    assert_eq!(opened(&|| assert!(fence(db, None, || Ok(1)).is_ok())), once);
    assert_eq!(opened(&|| fs::remove_file(db).unwrap()), []);
    assert_eq!(
        opened(&|| assert!(db::init(db, &config(), None, || Ok(NOW)).is_ok())),
        [once, once].concat(),
        "made, then opened"
    );
    assert_ne!(opened(&|| drop(fs::read(db))), [], "control");
}

/// Commits request `n` by hand and returns the journal it used, which a
/// crash or a power cut at the end of the commit leaves behind.
fn commit_keeping_journal(db: &Path, n: u32) -> std::path::PathBuf {
    let mut conn = raw(db);
    let tx = conn.transaction().unwrap();
    raw_insert(&tx, n).unwrap();
    let kept = db.with_file_name("kept");
    fs::hard_link(db.with_file_name("db-journal"), &kept).unwrap();
    tx.commit().unwrap();
    kept
}

/// Why the directory is synced after a commit, and by whom: `db`'s own
/// tests show an insert whose sync fails is not an allow.
#[test]
fn a_journal_that_comes_back_undoes_an_allow() {
    let dir = Dir::with_db();
    let kept = commit_keeping_journal(&dir.db(), 1);
    assert_eq!(asked(&dir.db(), 1), "replay");
    fs::rename(kept, dir.0.join("db-journal")).unwrap();
    assert_eq!(asked(&dir.db(), 1), "allowed");
}

#[test]
fn a_database_with_two_names_is_refused() {
    let dir = Dir::with_db();
    let other = dir.0.join("other");
    // Control: a crash under one name, then an allow under the other.
    let kept = commit_keeping_journal(&dir.db(), 1);
    fs::hard_link(dir.db(), &other).unwrap();
    fs::rename(kept, dir.0.join("db-journal")).unwrap();
    assert_eq!(raw_insert(&raw(&other), 2), Ok(1));
    assert_eq!(raw_insert(&raw(dir.db()), 2), Ok(1), "allowed twice");

    for name in [&dir.db(), &other] {
        assert!(refused(name).contains("one name"));
        assert_eq!(asked(name, 3), "error");
    }
    fs::remove_file(other).unwrap();
    assert_eq!(asked(&dir.db(), 3), "allowed");
}

#[test]
fn a_pipe_of_the_right_mode_is_refused_unopened() {
    let dir = Dir::new();
    crate::tests::fail_closed::mkfifo(&dir.db());
    chmod(&dir.db(), 0o600).unwrap();
    assert!(refused(&dir.db()).contains("not a regular file"));
}

#[test]
fn a_symlink_leads_to_the_one_database() {
    let (dir, elsewhere) = (Dir::with_db(), Dir::new());
    let link = elsewhere.0.join("link");
    std::os::unix::fs::symlink(dir.db(), &link).unwrap();
    assert_eq!(asked(&link, 1), "allowed");
    assert_eq!(asked(&dir.db(), 1), "replay");
}

/// Its journal takes the mount's name, as with two names above. The whole
/// is shown where this user may make a mount, which some systems forbid;
/// the check itself, on a mount every Linux has.
#[cfg(target_os = "linux")]
#[test]
fn a_database_mounted_by_itself_is_refused() {
    let dir = Dir::with_db();
    let of = |path: &Path| crate::db::not_mounted(path).map_err(|e| e.to_string());
    assert_eq!(of(&dir.db()), Ok(()));
    assert!(of(Path::new("/proc"))
        .unwrap_err()
        .contains("a mount point"));

    let own = |script: &str| {
        let mut unshare = std::process::Command::new("unshare");
        let unshare = unshare.args(["-rm", "sh", "-ec", script, "sh"]);
        let run = unshare.arg(dir.db()).arg(std::env::current_exe().unwrap());
        run.env("AT", dir.db())
            .env("WHAT", "mounted")
            .output()
            .unwrap()
    };
    if !own("mount --bind \"$1\" \"$1\"").status.success() {
        let ci = std::env::var_os("CI").is_some();
        assert!(!ci, "ci.yml lets this test make a mount, and it can't");
        eprintln!("SKIPPED: this user may not make a mount");
        return;
    }
    let helper = "exec \"$2\" --exact tests::processes::helper --ignored";
    assert!(!own(helper).status.success(), "control: not mounted");
    let out = own(&format!("mount --bind \"$1\" \"$1\"; {helper}"));
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(asked(&dir.db(), 1), "replay", "the control's");
}

#[test]
fn a_wal_database_is_refused_and_not_converted() {
    let dir = Dir::with_db();
    let mode = |conn: &Connection| -> String {
        conn.pragma_query_value(None, "journal_mode", |r| r.get(0))
            .unwrap()
    };
    let wal = raw(dir.db());
    wal.pragma_update(None, "journal_mode", "wal").unwrap();
    // Control: the file without its WAL has lost the request.
    raw_insert(&wal, 1).unwrap();
    let copy = Dir::new();
    fs::copy(dir.db(), copy.db()).unwrap();
    assert_eq!(raw_insert(&raw(copy.db()), 1), Ok(1), "allowed twice");

    for db in [dir.db(), copy.db()] {
        assert!(refused(&db).contains("journal_mode is wal"));
        assert_eq!(asked(&db, 2), "error");
        assert_eq!(mode(&raw(&db)), "wal");
    }
    drop(wal);
    raw(dir.db())
        .pragma_update(None, "journal_mode", "delete")
        .unwrap();
    assert_eq!(asked(&dir.db(), 1), "replay");
}
