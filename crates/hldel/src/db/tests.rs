//! What only the inside can show: the pragmas, the owner, and the sync of
//! the directory, which no test can see a missing one of without a power cut.

use std::cell::RefCell;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;

use super::*;

const NOW: u64 = 1_800_000_000;

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn database(name: &str) -> (Database, Dir) {
    let dir = format!("hldel-unit-{}-{name}", std::process::id());
    let dir = Dir(std::env::temp_dir().join(dir));
    fs::DirBuilder::new().mode(0o700).create(&dir.0).unwrap();
    let audience = format!("a.{}", Fingerprint([7; 32]));
    let config = Config::parse(&format!("audience = \"{audience}\"")).unwrap();
    init(&dir.0.join("db"), &config, None, || Ok(NOW)).unwrap();
    (Database::open(&dir.0.join("db")).unwrap(), dir)
}

#[test]
fn a_pragma_that_does_not_take_is_an_error() {
    let (db, _dir) = database("pragma");
    let get = |name| -> i64 {
        db.conn
            .pragma_query_value(None, name, |r| r.get(0))
            .unwrap()
    };
    assert_eq!((get("synchronous"), get("fullfsync")), (3, 1));
    // Control: SQLite says nothing, and stops syncing.
    db.conn.pragma_update(None, "synchronous", 7).unwrap();
    assert_eq!(get("synchronous"), 0);
    assert!(pragma(&db.conn, "synchronous", 7).is_err());
    assert!(pragma(&db.conn, "synchronous", 3).is_ok());
}

#[test]
fn only_its_own_users_files_are_private() {
    let (_db, dir) = database("owner");
    let file = dir.0.join("db");
    let uid = fs::metadata(&file).unwrap().uid();
    assert!(private(&file, 0o600, uid).is_ok());
    assert!(private(&file, 0o600, uid ^ 1).is_err());
}

thread_local! {
    /// The directories synced, and for each whether the lock was free.
    static SYNCED: RefCell<Vec<(u64, bool)>> = const { RefCell::new(vec![]) };
    static DB: RefCell<PathBuf> = RefCell::default();
}

fn watched(dir: &File) -> io::Result<()> {
    let other = Connection::open(DB.with_borrow(PathBuf::clone)).unwrap();
    other.busy_timeout(Duration::ZERO).unwrap();
    let committed = other.execute_batch("BEGIN IMMEDIATE").is_ok();
    SYNCED.with_borrow_mut(|s| s.push((dir.metadata().unwrap().ino(), committed)));
    dir.sync_all()
}

#[test]
fn the_directory_is_synced_after_every_commit_and_before_any_answer() {
    let (mut db, dir) = database("sync");
    DB.set(dir.0.join("db"));
    db.sync = watched;
    let synced = |what: &str| {
        let ino = fs::metadata(&dir.0).unwrap().ino();
        assert_eq!(SYNCED.take(), [(ino, true)], "{what}");
    };
    let (agent, time) = ([1; 32], NOW + 121);
    let insert = |db: &mut Database, id| {
        let mut tx = db.begin().unwrap();
        tx.insert_if_absent(&agent, &[id; 16], time, NOW)
    };
    assert_eq!(insert(&mut db, 1), Ok(true));
    synced("insert");
    let what = [Revocation::Grant([5; 32])];
    for new in [true, false] {
        let (_, was_new) = db.revoke(&what, None, || Ok(NOW)).unwrap();
        assert_eq!(was_new, [new]);
        synced("revoke");
    }
    for _ in 0..2 {
        db.fence(None, || Ok(NOW)).unwrap();
        synced("fence");
    }

    db.sync = |_| Err(io::Error::other("no sync"));
    let failed = insert(&mut db, 2);
    assert!(matches!(failed, Err(Cause::Failure(_))), "{failed:?}");
    assert!(db.revoke(&what, None, || Ok(NOW)).is_err());
    assert!(db.fence(None, || Ok(NOW)).is_err());
}

#[test]
fn a_revoke_that_fails_partway_revokes_nothing() {
    let (mut db, dir) = database("full");
    let many: Vec<_> = (0..200).map(|n| Revocation::Grant([n; 32])).collect();
    db.conn.pragma_update(None, "max_page_count", 1).unwrap();
    let full = db.revoke(&many, None, || Ok(NOW)).unwrap_err();
    assert!(full.to_string().contains("full"), "{full}");
    assert_eq!(revocations(&dir.0.join("db")).unwrap().1, []);
    db.conn.pragma_update(None, "max_page_count", 1000).unwrap();
    assert!(db.revoke(&many, None, || Ok(NOW)).is_ok());
    assert_eq!(revocations(&dir.0.join("db")).unwrap().1.len(), 200);
}

#[test]
fn a_note_is_short_printable_text() {
    let long = "x".repeat(200);
    for good in [
        "",
        "It's \"lost\" \\ gone",
        "caf\u{e9}",
        "\u{301}e\u{301}",
        &long,
    ] {
        assert!(note_ok(good), "{good:?}");
    }
    let longer = "x".repeat(201);
    for bad in [
        "a\nb",
        "\t",
        "\u{1b}[2J",
        "\u{7f}",
        "\u{85}",
        "\u{202e}",
        "\u{2028}",
        &longer,
    ] {
        assert!(!note_ok(bad), "{bad:?}");
    }
}
