//! Every file missing or wrong: nothing is allowed, made or changed.

use std::fs;
use std::io;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::config::Config;
use crate::db::{self, fence, revocations, revoke, Database};
use crate::{decide, read_payload, read_request};

use crate::near::audience_misses;
use crate::tests::support::*;

type Put = fn(&Path);
type Change = Box<dyn Fn(&Dir)>;

pub fn mkfifo(path: &Path) {
    assert!(Command::new("mkfifo").arg(path).status().unwrap().success());
}

/// Puts what isn't a readable file where a file was.
const NOT_A_FILE: [(&str, Put); 5] = [
    ("missing", |_| {}),
    ("a directory", |p| fs::create_dir(p).unwrap()),
    ("a pipe", mkfifo),
    ("a device", |p| {
        std::os::unix::fs::symlink("/dev/zero", p).unwrap()
    }),
    ("unreadable", |p| {
        fs::write(p, config_text()).unwrap();
        chmod(p, 0).unwrap();
    }),
];

fn sql(text: &'static str) -> Change {
    Box::new(move |dir| raw(dir.db()).execute_batch(text).unwrap())
}

#[test]
fn a_database_that_is_not_as_made_is_refused_and_left_alone() {
    let mut cases: Vec<(String, Change)> = vec![];
    for (name, put) in NOT_A_FILE {
        if name == "unreadable" && skipped_for_root(name) {
            continue;
        }
        let change = move |dir: &Dir| {
            fs::remove_file(dir.db()).unwrap();
            put(&dir.db());
        };
        cases.push((name.into(), Box::new(change)));
    }
    for (name, bytes) in [("empty", &b""[..]), ("text", &[b'x'; 5000])] {
        let write = move |dir: &Dir| fs::write(dir.db(), bytes).unwrap();
        cases.push((name.into(), Box::new(write)));
    }
    for bit in 0..9 {
        let [file, dir] = [0o600, 0o700].map(|mode| mode ^ 1 << bit);
        let change = move |d: &Dir| chmod(&d.db(), file).unwrap();
        cases.push((format!("file of mode {file:o}"), Box::new(change)));
        let change = move |d: &Dir| chmod(&d.0, dir).unwrap();
        cases.push((format!("directory of mode {dir:o}"), Box::new(change)));
    }
    for text in [
        "PRAGMA user_version = 0",
        "PRAGMA user_version = 2",
        "CREATE TRIGGER t AFTER INSERT ON seen BEGIN DELETE FROM seen; END",
        "CREATE TABLE more (x)",
        "DROP INDEX seen_time",
        "DROP TABLE revoked",
        "ALTER TABLE revoked RENAME COLUMN note TO nota",
        "DELETE FROM state",
        "INSERT INTO state VALUES ('b.c', x'0000000000000000')",
        "UPDATE state SET pruned_through = x'00000000000000'",
        "UPDATE state SET pruned_through = x'000000000000000000'",
    ] {
        cases.push((text.into(), sql(text)));
    }
    for (name, change) in cases {
        let dir = Dir::with_db();
        let db = &dir.db();
        let works = |n| {
            [
                asked(db, n) == "allowed",
                fence(db, None, || Ok(NOW - 1000)).is_ok(),
                revoke(db, &[], None, || Ok(NOW)).is_ok(),
                revocations(db).is_ok(),
            ]
        };
        assert_eq!(works(1), [true; 4], "control");
        change(&dir);
        let before = dir.snapshot();
        assert_eq!(works(2), [false; 4], "{name}");
        assert_eq!(dir.snapshot(), before, "{name}");
    }
}

#[test]
fn a_revocation_that_cannot_be_read_is_an_error() {
    for row in [
        "'both', zeroblob(32), zeroblob(8)",
        "'key', zeroblob(31), zeroblob(8)",
        "'key', zeroblob(32), x''",
    ] {
        let dir = Dir::with_db();
        assert_eq!(asked(&dir.db(), 1), "allowed");
        let insert = format!("INSERT INTO revoked (kind, hash, at) VALUES ({row})");
        raw(dir.db()).execute_batch(&insert).unwrap();
        assert_eq!(asked(&dir.db(), 2), "error", "{row}");
        assert!(revocations(&dir.db()).is_err(), "{row}");
    }
}

#[test]
fn a_database_of_another_audience_decides_nothing() {
    let dir = Dir::with_db();
    let serve = |audience: &str| {
        let set = "UPDATE state SET audience = ?1";
        raw(dir.db()).execute(set, [audience]).unwrap();
    };
    for near in audience_misses(&audience()) {
        serve(&near);
        let before = dir.snapshot();
        assert_eq!(asked(&dir.db(), 1), "error", "{near}");
        assert_eq!(dir.snapshot(), before);
    }
    serve(&audience());
    assert_eq!(asked(&dir.db(), 1), "allowed");
}

#[test]
fn another_users_database_is_refused() {
    if skipped_for_root("another user's database") {
        return;
    }
    let refused = Database::open(Path::new("/etc/passwd")).err().unwrap();
    assert!(refused.to_string().contains("owned by user 0"), "{refused}");
}

#[test]
fn init_makes_a_new_file_or_nothing() {
    let init = |dir: &Dir| db::init(&dir.db(), &config(), None, || Ok(NOW));
    let mut cases: Vec<(&str, Change)> = vec![
        ("a database", Box::new(|dir| dir.init())),
        (
            "an empty file",
            Box::new(|dir| fs::write(dir.db(), "").unwrap()),
        ),
        (
            "a link to nothing",
            Box::new(|dir| std::os::unix::fs::symlink("nothing", dir.db()).unwrap()),
        ),
    ];
    for mode in [0o750, 0o701, 0o720] {
        cases.push((
            "a shared directory",
            Box::new(move |dir| chmod(&dir.0, mode).unwrap()),
        ));
    }
    for (name, prepare) in cases {
        let dir = Dir::new();
        prepare(&dir);
        let before = dir.snapshot();
        assert!(init(&dir).is_err(), "{name}");
        assert_eq!(dir.snapshot(), before, "{name}");
    }
    let dir = Dir::new();
    assert!(init(&dir).is_ok());
    let (mode, _) = dir.snapshot()[&dir.db()];
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn a_clock_that_fails_is_an_error_and_records_nothing() {
    let dir = Dir::with_db();
    let before = dir.snapshot();
    for bad in [1, 2] {
        let mut reads = 0;
        let answer = decide(
            &config(),
            &dir.db(),
            &request(1, NOW),
            PAYLOAD,
            &action(),
            || {
                reads += 1;
                match reads == bad {
                    true => read_payload(Path::new("/none")).map(|_| 0),
                    false => Ok(NOW),
                }
            },
        );
        assert_eq!(said(&answer), "error");
        assert_eq!(dir.snapshot(), before);
    }
    assert_eq!(asked(&dir.db(), 1), "allowed");
}

#[test]
fn a_config_or_payload_that_is_no_readable_file_is_an_error() {
    let dir = Dir::new();
    let path = dir.0.join("file");
    write_config(&path, config_text());
    assert!(Config::load(&path).is_ok());
    assert_eq!(read_payload(&path).unwrap(), config_text().as_bytes());
    for (name, put) in NOT_A_FILE {
        if name == "unreadable" && skipped_for_root(name) {
            continue;
        }
        let _ = fs::remove_file(&path);
        put(&path);
        // On a thread, since a pipe opened the plain way waits for ever.
        let (tell, told) = std::sync::mpsc::channel();
        let path = path.clone();
        std::thread::spawn(move || {
            let _ = tell.send((Config::load(&path).is_err(), read_payload(&path).is_err()));
        });
        let refused = told.recv_timeout(Duration::from_secs(10));
        assert_eq!(refused, Ok((true, true)), "{name}");
        let _ = fs::remove_dir(dir.0.join("file"));
    }

    let _ = fs::remove_file(&path);
    let sized = |len| fs::File::create(&path).unwrap().set_len(len).unwrap();
    sized(64 << 20);
    assert_eq!(read_payload(&path).unwrap().len(), 64 << 20);
    sized((64 << 20) + 1);
    assert!(read_payload(&path).is_err());

    let padded = |len: usize| config_text() + &"#".repeat(len - config_text().len());
    write_config(&path, padded(1 << 20));
    assert!(Config::load(&path).is_ok());
    write_config(&path, padded((1 << 20) + 1));
    assert!(Config::load(&path).is_err());
    write_config(&path, [config_text().as_bytes(), b"#\xff"].concat());
    assert!(Config::load(&path).is_err());

    write_config(&path, config_text());
    for bit in 0..9 {
        chmod(&path, 0o444 ^ 1 << bit).unwrap();
        let shared = bit == 1 || bit == 4;
        // The owner's own bit to read is the one that load needs.
        if bit != 8 {
            assert_eq!(Config::load(&path).is_err(), shared, "bit {bit}");
        }
    }
}

#[test]
fn any_request_that_can_be_read_gets_a_decision() {
    let dir = Dir::with_db();
    let whole = request(1, NOW);
    let ask = |bytes: &[u8]| {
        let request = read_request(bytes).unwrap();
        said(&decide(
            &config(),
            &dir.db(),
            &request,
            PAYLOAD,
            &action(),
            || Ok(NOW),
        ))
    };
    for bytes in [&[][..], &whole[1..], &whole[..whole.len() - 1], &[0; 6000]] {
        assert_eq!(ask(bytes), "request");
    }
    // Turned away with no database to ask.
    let nowhere = Path::new("/none/db");
    let ask_nowhere = |time| said(&crate::tests::support::ask(nowhere, 1, time, NOW));
    assert_eq!(
        [ask_nowhere(NOW - 601), ask_nowhere(NOW)],
        ["time", "error"]
    );

    let mut long = whole.clone();
    long.resize(5121, 0);
    assert_eq!(
        read_request(&long[..]).unwrap(),
        long,
        "enough to see it is too long"
    );
    assert_eq!(ask(&whole), "allowed");

    struct Broken;
    impl io::Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("gone"))
        }
    }
    assert!(read_request(Broken).is_err());
}

#[test]
fn the_clock_is_the_systems() {
    let unix = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    let before = unix();
    let now = crate::system_clock().unwrap();
    assert!((before..=unix()).contains(&now));
}

#[test]
fn a_config_is_refused_for_anything_not_in_it_exactly() {
    let base = config_text();
    assert!(Config::parse(&base).is_ok());
    let key = &base[base.find("key = ").unwrap() + 7..][..64];
    for (from, to) in [
        ("audience", "audiance"),
        ("audience = ", "audience = 1 #"),
        ("builds.", "builds"),
        ("[[root]]", "extra = 1\n[[root]]"),
        ("[[root]]", "[[roots]]"),
        ("[[root]]", "[root]"),
        ("scopes = ", "note = \"\"\nscopes = "),
        ("scopes = ", "# scopes = "),
        ("scopes = ", "scopes = [\"queue\"] #"),
        ("key = \"", "key = \"0"),
        (key, &key[1..]),
        (key, &format!("+{}", &key[1..])),
        (key, &format!("g{}", &key[1..])),
        (
            "[[root]]",
            &format!("{}[[root]]", root(&issuer().public(), "")),
        ),
        (&base, ""),
    ] {
        let text = base.replacen(from, to, 1);
        assert_ne!(text, base);
        assert!(Config::parse(&text).is_err(), "{text}");
    }
}

#[test]
fn a_config_cut_short_allows_no_more() {
    let first = root(&agent(), "\"*:*:*\"");
    let whole = config_text().replace("[[root]]", &format!("{first}[[root]]"));
    let allows = |text: &str| {
        let config = Config::parse(text).ok()?;
        let dir = Dir::with_db();
        let request = request(1, NOW);
        let run = decide(&config, &dir.db(), &request, PAYLOAD, &action(), || Ok(NOW));
        Some(said(&run))
    };
    assert_eq!(allows(&whole), Some("allowed"));
    let cuts: Vec<_> = (0..whole.len()).map(|n| allows(&whole[..n])).collect();
    // All but the last newline is needed; a cut root is an error or gone.
    let (last, cuts) = cuts.split_last().unwrap();
    assert_eq!(*last, Some("allowed"));
    let parsed: Vec<_> = cuts.iter().flatten().collect();
    assert!(!parsed.is_empty() && parsed.iter().all(|s| **s == "not-a-root"));
}
