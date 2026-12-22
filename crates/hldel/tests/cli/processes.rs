use std::io::{Read, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use crate::support::*;
use crate::world::*;

#[test]
fn many_verifies_of_one_request_allow_it_once() {
    let world = World::new();
    for _ in 0..8 {
        let request = world.request();
        let mut all: Vec<_> = (0..24).map(|_| world.verify()).collect();
        // Every one is running before any has its request's last byte.
        let (last, most) = request.split_last().unwrap();
        for one in &mut all {
            one.stdin.as_mut().unwrap().write_all(most).unwrap();
        }
        for one in &mut all {
            one.stdin.take().unwrap().write_all(&[*last]).unwrap();
        }
        let mut said: Vec<String> = vec![];
        for one in all {
            let output = one.wait_with_output().unwrap();
            said.push(Ran::new(output, true).said().into());
        }
        said.sort();
        assert_eq!(said[0], "allowed");
        assert!(said[1..].iter().all(|s| s == "replay"), "{said:?}");
    }
}

/// Kills each some time after it starts, or on seeing its journal appear
/// (before the commit), its journal go (after it), or its answer.
#[test]
fn a_killed_verify_leaves_no_allowed_request_allowable() {
    let world = World::within(Dir::within(Path::new(env!("CARGO_TARGET_TMPDIR"))));
    let journal = world.at().join("db-journal");
    let (mut told, mut undone, mut untold, mut unasked) = (0, 0, 0, 0);
    for round in 0..120 {
        let request = world.request();
        let mut verify = world.verify();
        verify.stdin.take().unwrap().write_all(&request).unwrap();
        let started = Instant::now();
        let mut until = |there: bool| {
            while journal.exists() != there && verify.try_wait().unwrap().is_none() {
                assert!(started.elapsed() < Duration::from_secs(20));
            }
        };
        let mut out = vec![0; 8];
        match round % 4 {
            0 => std::thread::sleep(Duration::from_micros(round * 200)),
            1 => until(true),
            2 => {
                until(true);
                until(false);
            }
            _ => verify
                .stdout
                .as_mut()
                .unwrap()
                .read_exact(&mut out)
                .unwrap(),
        }
        verify.kill().unwrap();
        out.retain(|b| *b != 0);
        out.extend(verify.wait_with_output().unwrap().stdout);
        let allowed = out.starts_with(b"allowed ");
        let hot = std::fs::metadata(&journal).is_ok_and(|m| m.len() > 0);
        let again = world.ask(&request);
        match (again.said(), allowed) {
            ("replay", true) => told += 1,
            ("replay", false) => untold += 1,
            ("allowed", false) if hot => undone += 1,
            ("allowed", false) => unasked += 1,
            (said, _) => panic!("round {round}: allowed {allowed}, then {said}"),
        }
        assert_eq!(world.ask(&request).said(), "replay");
    }
    println!(
        "{told} told; killed {undone} mid-commit, {untold} before saying so, {unasked} before"
    );
    assert!(told > 0 && undone > 0 && untold > 0);
}
