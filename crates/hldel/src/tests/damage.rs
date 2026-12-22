//! Damage at every byte of a small database.

use std::fs;
use std::io::Read;
use std::path::Path;

use crate::db::{revocations, revoke, Cause, Database, Revocation};
use hl_delegation::seen::SeenStore;
use hl_identity::Fingerprint;
use rusqlite::params;

use crate::tests::processes::child;
use crate::tests::support::*;

const HELD: u32 = 3;

/// What a reader of the database depends on. `None` once anything is an
/// error.
#[derive(Debug, PartialEq)]
struct Holds {
    audience: String,
    mark: u64,
    revoked: Vec<Revocation>,
    held: Vec<bool>,
    /// When each goes: too soon, and without the mark, if one changed.
    times: Vec<[u8; 8]>,
}

fn holds(dir: &Dir) -> Option<Holds> {
    let (audience, revoked) = revocations(&dir.db()).ok()?;
    let mut db = Database::open(&dir.db()).ok()?;
    let mark = db.begin().ok()?.mark;
    let mut held = |n: u32| {
        let mut tx = db.begin().ok()?;
        // At the mark, so that one not held is refused, not recorded.
        match tx.insert_if_absent(&agent(), &id(n), mark, NOW) {
            Ok(new) => Some(!new),
            Err(Cause::Mark) => Some(false),
            Err(_) => None,
        }
    };
    let held = (0..HELD).map(&mut held).collect::<Option<_>>()?;
    let conn = raw(dir.db());
    let mut times = conn.prepare("SELECT time FROM seen ORDER BY rowid").ok()?;
    let times = times.query_map([], |r| r.get(0)).ok()?;
    Some(Holds {
        audience,
        mark,
        revoked: revoked.iter().map(|e| e.what).collect(),
        held,
        times: times.collect::<Result<_, _>>().ok()?,
    })
}

/// Whether a reader that checks nothing would allow a held request again.
fn unchecked_forgets(dir: &Dir) -> bool {
    let conn = raw(dir.db());
    let sql = "SELECT count(*) FROM seen WHERE agent = ?1 AND id = ?2";
    (0..HELD).any(|n| {
        let count = conn.query_row(sql, params![agent(), id(n)], |r| r.get(0));
        count == Ok(0)
    })
}

/// Each bit of a byte, and all of it.
const MASKS: [u8; 9] = [1, 2, 4, 8, 16, 32, 64, 128, 0xff];

/// Every `of`th case from `first` on: each byte under each mask, then each
/// shorter length. Prints how many were harmless, and how many a reader
/// that checks nothing forgets a request by.
pub fn slice(whole: &Path, first: usize, of: usize) {
    let bytes = fs::read(whole).unwrap();
    let dir = Dir::new();
    fs::copy(whole, dir.db()).unwrap();
    let want = holds(&dir).unwrap();
    let flips = bytes.len() * MASKS.len();
    let (mut harmless, mut forgets) = (0, 0);
    for case in (first..flips + bytes.len()).step_by(of) {
        let mut damaged = bytes.clone();
        match case < flips {
            true => damaged[case / MASKS.len()] ^= MASKS[case % MASKS.len()],
            false => damaged.truncate(case - flips),
        }
        let _ = fs::remove_file(dir.0.join("db-journal"));
        fs::write(dir.db(), damaged).unwrap();
        forgets += u32::from(unchecked_forgets(&dir));
        if let Some(got) = holds(&dir) {
            assert_eq!(got, want, "case {case}");
            harmless += 1;
        }
    }
    println!("\ncounts {harmless} {forgets}");
}

#[test]
fn every_damaged_byte_is_refused_or_harmless() {
    let dir = Dir::with_db();
    for n in 0..HELD {
        assert_eq!(asked(&dir.db(), n), "allowed");
    }
    let what = [
        Revocation::Grant([3; 32]),
        Revocation::Key(Fingerprint([4; 32])),
    ];
    revoke(&dir.db(), &what, Some("note"), || Ok(NOW)).unwrap();
    // The smallest pages, so that every bit can be tried.
    raw(dir.db())
        .execute_batch("PRAGMA page_size = 512; VACUUM")
        .unwrap();

    let want = holds(&dir).unwrap();
    assert_eq!(want.held, [true; HELD as usize]);
    assert_eq!(want.revoked, what);

    let of = std::thread::available_parallelism().unwrap().get();
    // Processes, since threads would wait for each other inside SQLite.
    let all: Vec<_> = (0..of)
        .map(|n| {
            child("damage", &dir.db())
                .env("SLICE", &format!("{n} {of}"))
                .start()
        })
        .collect();
    let mut counts = [0, 0];
    for one in all {
        let mut out = String::new();
        one.stdout.unwrap().read_to_string(&mut out).unwrap();
        let line = out.lines().find_map(|l| l.strip_prefix("counts "));
        let line = line.unwrap_or_else(|| panic!("{out}"));
        for (sum, n) in counts.iter_mut().zip(line.split(' ')) {
            *sum += n.parse::<u32>().unwrap();
        }
    }
    println!(
        "{} bytes: {counts:?}",
        fs::metadata(dir.db()).unwrap().len()
    );
    assert!(counts[0] > 0 && counts[1] > 100, "{counts:?}");
}
