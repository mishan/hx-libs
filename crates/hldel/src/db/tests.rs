//! What only the inside can show: the pragmas, the owner, and the sync of
//! the directory, which no test can see a missing one of without a power cut.

use std::cell::RefCell;
use std::path::PathBuf;

use super::*;
use crate::tests::support::{config, Dir, NOW};

fn database() -> (Database, Dir) {
    let dir = Dir::with_db();
    (Database::open(&dir.db()).unwrap(), dir)
}

#[test]
fn a_pragma_that_does_not_take_is_an_error() {
    let (db, _dir) = database();
    let get = |name| -> i64 {
        db.conn
            .pragma_query_value(None, name, |r| r.get(0))
            .unwrap()
    };
    let got = ["synchronous", "fullfsync", "busy_timeout"].map(get);
    assert_eq!(got, [3, 1, 5000]);
    // Control: SQLite says nothing, and stops syncing.
    db.conn.pragma_update(None, "synchronous", 7).unwrap();
    assert_eq!(get("synchronous"), 0);
    assert!(pragma(&db.conn, "synchronous", 7).is_err());
    assert!(pragma(&db.conn, "synchronous", 3).is_ok());
}

#[test]
fn only_its_own_users_files_are_private() {
    let (_db, dir) = database();
    let file = dir.db();
    let uid = fs::metadata(&file).unwrap().uid();
    assert!(private(&file, 0o600, uid).is_ok());
    assert!(private(&file, 0o600, uid ^ 1).is_err());
}

/// At a time past every mark these tests set.
fn insert(db: &mut Database, id: u8) -> Result<bool, Cause> {
    let mut tx = db.begin().unwrap();
    tx.insert_if_absent(&[1; 32], &[id; 16], NOW + 121, NOW)
}

thread_local! {
    /// The directories synced, and for each whether the lock was free.
    static SYNCED: RefCell<Vec<(u64, bool)>> = const { RefCell::new(vec![]) };
    static DB: RefCell<PathBuf> = RefCell::default();
}

fn watched(dir: &File) -> io::Result<()> {
    let other = Connection::open(DB.with_borrow(PathBuf::clone)).unwrap();
    other.busy_timeout(std::time::Duration::ZERO).unwrap();
    let committed = other.execute_batch("BEGIN IMMEDIATE").is_ok();
    SYNCED.with_borrow_mut(|s| s.push((dir.metadata().unwrap().ino(), committed)));
    dir.sync_all()
}

#[test]
fn the_directory_is_synced_after_every_commit_and_before_any_answer() {
    let (mut db, dir) = database();
    DB.set(dir.db());
    db.place.sync = watched;
    let synced = |what: &str| {
        let ino = fs::metadata(&dir.0).unwrap().ino();
        assert_eq!(SYNCED.take(), [(ino, true)], "{what}");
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
    assert_eq!(db.revocations().unwrap().1.len(), 1);
    synced("revocations");
    fs::remove_file(dir.db()).unwrap();
    init_syncing(&dir.db(), &config(), None, || Ok(NOW), watched).unwrap();
    synced("init");

    let (mut db, dir) = database();
    db.place.sync = |_| Err(io::Error::other("no sync"));
    let failed = insert(&mut db, 2);
    assert!(matches!(failed, Err(Cause::Failure(_))), "{failed:?}");
    assert!(db.revoke(&what, None, || Ok(NOW)).is_err());
    assert!(db.fence(None, || Ok(NOW)).is_err());
    assert!(db.revocations().is_err());
    fs::remove_file(dir.db()).unwrap();
    let none = |_: &File| Err(io::Error::other("no sync"));
    assert!(init_syncing(&dir.db(), &config(), None, || Ok(NOW), none).is_err());
}

/// Puts a copy where the database is, as a restore would.
fn replace(_: &File) -> io::Result<()> {
    let db = DB.with_borrow(PathBuf::clone);
    let copy = db.with_file_name("copy");
    fs::copy(&db, &copy)?;
    fs::rename(copy, db)
}

#[test]
fn a_database_replaced_while_open_is_an_error() {
    let what = [Revocation::Grant([5; 32])];
    let run = |sync, act: fn(&mut Database, &[Revocation]) -> bool| {
        let (mut db, dir) = database();
        db.revoke(&what, None, || Ok(NOW)).unwrap();
        db.fence(None, || Ok(NOW)).unwrap();
        DB.set(dir.db());
        db.place.sync = sync;
        act(&mut db, &what)
    };
    let acts: [fn(&mut Database, &[Revocation]) -> bool; 3] = [
        |db, _| insert(db, 1) == Ok(true),
        |db, what| db.revoke(what, None, || Ok(NOW)).is_ok(),
        |db, _| db.fence(None, || Ok(NOW)).is_ok(),
    ];
    for act in acts {
        assert!(run(File::sync_all, act), "control");
        assert!(!run(replace, act));
    }
}

#[test]
fn a_commit_or_a_write_that_fails_is_a_failure() {
    let (mut db, dir) = database();
    pragma(&db.conn, "busy_timeout", 0).unwrap();
    let reader = Connection::open(dir.db()).unwrap();
    reader.execute_batch("BEGIN; SELECT * FROM seen").unwrap();
    let failed = insert(&mut db, 1);
    assert!(matches!(failed, Err(Cause::Failure(_))), "{failed:?}");
    drop(reader);

    let mut t = db.begin().unwrap();
    pragma(t.tx.as_ref().unwrap(), "query_only", 1).unwrap();
    let failed = t.insert_if_absent(&[1; 32], &[1; 16], NOW + 121, NOW);
    assert!(matches!(failed, Err(Cause::Failure(_))), "{failed:?}");
    drop(t);
    pragma(&db.conn, "query_only", 0).unwrap();
    assert_eq!(insert(&mut db, 1), Ok(true));
}

#[test]
fn a_database_made_wal_after_it_was_opened_is_refused() {
    let (mut db, dir) = database();
    assert!(db.begin().is_ok());
    let other = Connection::open(dir.db()).unwrap();
    other.pragma_update(None, "journal_mode", "wal").unwrap();
    let refused = db.begin().err().unwrap().to_string();
    assert!(refused.contains("journal_mode is wal"), "{refused}");
}

#[test]
fn a_revoke_that_fails_partway_revokes_nothing() {
    let (mut db, dir) = database();
    let many: Vec<_> = (0..200).map(|n| Revocation::Grant([n; 32])).collect();
    db.conn.pragma_update(None, "max_page_count", 1).unwrap();
    let full = db.revoke(&many, None, || Ok(NOW)).unwrap_err();
    assert!(full.to_string().contains("full"), "{full}");
    assert_eq!(revocations(&dir.db()).unwrap().1, []);
    db.conn.pragma_update(None, "max_page_count", 1000).unwrap();
    assert!(db.revoke(&many, None, || Ok(NOW)).is_ok());
    assert_eq!(revocations(&dir.db()).unwrap().1.len(), 200);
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
        "a\u{200b}b",
        "\u{2066}",
        "\u{feff}",
        "\u{e0041}",
        &longer,
    ] {
        assert!(!note_ok(bad), "{bad:?}");
    }
}
