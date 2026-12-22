//! Every file `verify` reads, missing or wrong: nothing is allowed, made or
//! changed, and once the file is put right the same request is allowed.

use std::fs;
use std::io::Write;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::{Command, Stdio};

use hl_identity::Fingerprint;

use crate::support::*;
use crate::world::*;

/// Puts something where a file was.
type Put = Box<dyn Fn(&Path)>;

fn bytes(bytes: impl Into<Vec<u8>>) -> Put {
    let bytes = bytes.into();
    Box::new(move |path| {
        fs::write(path, &bytes).unwrap();
        chmod(path, 0o600).unwrap();
    })
}

fn no_file(good: Vec<u8>) -> Vec<(&'static str, Put)> {
    let mut all: Vec<(_, Put)> = vec![
        ("missing", Box::new(|_| {})),
        ("a directory", Box::new(|p| fs::create_dir(p).unwrap())),
        (
            "a pipe",
            Box::new(|p| {
                let made = Command::new("mkfifo").args(["-m", "600"]).arg(p).status();
                assert!(made.unwrap().success());
            }),
        ),
        ("a device", Box::new(|p| symlink("/dev/zero", p).unwrap())),
        ("empty", bytes("")),
        ("not text", bytes([0xff; 40])),
    ];
    if !skipped_for_root("unreadable") {
        let unreadable = move |p: &Path| {
            fs::write(p, &good).unwrap();
            chmod(p, 0).unwrap();
        };
        all.push(("unreadable", Box::new(unreadable)));
    }
    all
}

fn remove(path: &Path) {
    let _ = fs::remove_file(path);
    let _ = fs::remove_dir(path);
}

/// Asks with each in turn where `name` was, then with `name` put back.
fn refuses_each(world: &World, name: &str, puts: Vec<(String, Put)>, want: &str) {
    let path = world.at().join(name);
    let good = bytes(fs::read(&path).unwrap());
    let request = world.request();
    assert_eq!(world.ask(&world.request()).said(), "allowed", "control");
    let good = match name {
        // The control changed it.
        "db" => bytes(fs::read(&path).unwrap()),
        _ => good,
    };
    for (what, put) in puts {
        remove(&path);
        put(&path);
        let before = world.0.snapshot();
        assert_eq!(world.ask(&request).said(), want, "{name}: {what}");
        assert_eq!(world.0.snapshot(), before, "{name}: {what}");
    }
    remove(&path);
    good(&path);
    assert_eq!(world.ask(&request).said(), "allowed", "{name} put back");
}

fn cuts(whole: &[u8]) -> Vec<(String, Put)> {
    let cut = |n| (format!("cut to {n}"), bytes(&whole[..n]));
    (0..whole.len()).map(cut).collect()
}

fn flips(whole: &[u8]) -> Vec<(String, Put)> {
    let flip = |n: usize| {
        let mut damaged = whole.to_vec();
        damaged[n] ^= 1;
        (format!("byte {n} changed"), bytes(damaged))
    };
    (0..whole.len()).map(flip).collect()
}

#[test]
fn a_config_payload_or_database_that_is_no_good_file_decides_nothing() {
    for name in ["config", "payload", "db"] {
        let world = World::new();
        let mut puts = no_file(fs::read(world.at().join(name)).unwrap());
        if name == "payload" {
            // Bytes are bytes: those two are payloads, only not this one.
            puts.retain(|(what, _)| !["empty", "not text"].contains(what));
            let large = |p: &Path| {
                let file = fs::File::create(p).unwrap();
                file.set_len((64 << 20) + 1).unwrap();
            };
            puts.push(("too large", Box::new(large)));
        }
        let puts = puts.into_iter().map(|(what, put)| (what.into(), put));
        refuses_each(&world, name, puts.collect(), "error");
    }
}

#[test]
fn a_payload_other_than_the_one_signed_for_is_refused() {
    let puts = [cuts(PAYLOAD), flips(PAYLOAD)].into_iter().flatten();
    refuses_each(&World::new(), "payload", puts.collect(), "body");
}

#[test]
fn a_config_cut_short_or_not_as_specified_allows_nothing() {
    let whole = config_text();
    // Its last byte is a newline, which it can do without.
    let mut puts = cuts(&whole.as_bytes()[..whole.len() - 1]);
    let first_root = whole.find("[[root]]").unwrap();
    // Cut there it is whole, with no root.
    let rootless = puts.split_off(first_root - 1);
    let (rootless, mut half): (Vec<_>, Vec<_>) = rootless.into_iter().partition(|(what, _)| {
        [first_root - 1, first_root]
            .map(|n| format!("cut to {n}"))
            .contains(what)
    });
    puts.append(&mut half);
    let twice = format!("{whole}{}", &whole[first_root..]);
    puts.push(("a root twice".into(), bytes(twice)));
    let shared: Put = Box::new(move |p| {
        fs::write(p, config_text()).unwrap();
        chmod(p, 0o620).unwrap();
    });
    puts.push(("its group's to write".into(), shared));
    refuses_each(&World::new(), "config", puts, "error");
    refuses_each(&World::new(), "config", rootless, "not-a-root");
}

#[test]
fn a_database_cut_short_or_not_this_verifiers_decides_nothing() {
    let world = World::new();
    // So that no page is empty: one's zeros can be cut and nothing is lost.
    let key = Fingerprint([3; 32]);
    did(world.at(), &format!("revoke --db db --key {key}"));
    assert_eq!(world.ask(&world.request()).said(), "allowed");
    raw(world.0.db())
        .execute_batch("PRAGMA page_size = 512; VACUUM")
        .unwrap();
    let whole = fs::read(world.0.db()).unwrap();
    let mut puts = cuts(&whole);
    for sql in [
        "UPDATE state SET audience = 'other' || substr(audience, 7)",
        "PRAGMA user_version = 2",
        "CREATE TABLE more (x)",
        "DROP TABLE revoked",
    ] {
        let whole = whole.clone();
        let put = move |p: &Path| {
            bytes(&whole[..])(p);
            raw(p).execute_batch(sql).unwrap();
        };
        puts.push((sql.into(), Box::new(put)));
    }
    refuses_each(&world, "db", puts, "error");
}

/// One damaged byte may be one nothing depends on: then the answer is right.
#[test]
fn a_damaged_database_forgets_nothing() {
    let world = World::new();
    let request = world.request();
    assert_eq!(world.ask(&request).said(), "allowed");
    let whole = fs::read(world.0.db()).unwrap();
    let mut errors = 0;
    for (what, put) in flips(&whole).into_iter().step_by(61) {
        put(&world.0.db());
        let ran = world.ask(&request);
        assert!(["error", "replay"].contains(&ran.said()), "{what}");
        errors += u32::from(ran.said() == "error");
    }
    assert!(errors > 0);
}

#[test]
fn a_request_not_whole_is_refused_and_one_unreadable_is_an_error() {
    let world = World::new();
    let request = world.request();
    assert_eq!(world.ask(&world.request()).said(), "allowed", "control");
    let before = world.0.snapshot();
    let mut long = request.clone();
    long.resize(1 << 20, 0);
    let (cuts, flips) = (cuts(&request), flips(&request));
    let file = world.at().join("payload");
    for (what, put) in cuts
        .into_iter()
        .chain(flips)
        .chain([("long".into(), bytes(long))])
    {
        put(&file);
        let bad = fs::read(&file).unwrap();
        bytes(PAYLOAD)(&file);
        assert_eq!(world.ask(&bad).said(), "request", "{what}");
    }
    let verify: Vec<_> = VERIFY.split(' ').collect();
    let write_only = fs::OpenOptions::new().write(true).open("/dev/null");
    for unreadable in [fs::File::open("/").unwrap(), write_only.unwrap()] {
        let ran = hldel(world.at(), &verify).stdin(unreadable).output();
        assert_eq!(Ran::new(ran.unwrap(), true).said(), "error");
    }
    let unchanged = world.0.snapshot();
    assert_eq!(unchanged[&world.0.db()], before[&world.0.db()]);
    assert_eq!(world.ask(&request).said(), "allowed");
}

#[test]
fn an_answer_that_is_not_taken_is_an_error() {
    let world = World::new();
    let run = |to: &str, request: &[u8]| {
        let mut shell = Command::new("sh");
        shell.arg("-c").arg(format!("exec \"$0\" {VERIFY} {to}"));
        shell.arg(hldel(world.at(), &[]).get_program());
        shell.current_dir(world.at()).stdin(Stdio::piped());
        let mut child = shell.stderr(Stdio::piped()).spawn().unwrap();
        let _ = child.stdin.take().unwrap().write_all(request);
        child.wait_with_output().unwrap()
    };
    for (to, code, then) in [
        ("> /dev/null", 0, "replay"),
        ("1<> out", 0, "replay"),
        ("> /dev/full", 2, "replay"),
        // Not open to write, which std's own stdout takes for written.
        ("1< /dev/null", 2, "replay"),
        // Seen before anything is decided.
        (">&-", 2, "allowed"),
        ("<&-", 2, "allowed"),
    ] {
        let request = world.request();
        let output = run(to, &request);
        assert_eq!(output.status.code(), Some(code), "{to}");
        assert_eq!(output.stderr.is_empty(), code == 0, "{to}");
        assert_eq!(world.ask(&request).said(), then, "{to}");
    }
    // Why it was refused may go unread; that it was may not.
    let refused = run("2> /dev/full", b"");
    assert_eq!(refused.status.code(), Some(1));
}
