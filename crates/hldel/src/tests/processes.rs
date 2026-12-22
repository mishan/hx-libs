//! Processes of their own: this test binary run again, as [`helper`].

use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use crate::db;

use crate::oracle::gen::Rng;
use crate::tests::support::*;

pub struct Helper(Command);

/// A process that will do `what` to the database or directory `path`.
pub fn child(what: &str, path: &Path) -> Helper {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command.args([
        "--exact",
        "tests::processes::helper",
        "--ignored",
        "--nocapture",
    ]);
    command.env("WHAT", what).env("AT", path);
    command.stdin(Stdio::piped()).stdout(Stdio::piped());
    Helper(command)
}

impl Helper {
    pub fn env(mut self, name: &str, value: &str) -> Helper {
        self.0.env(name, value);
        self
    }

    pub fn status(mut self) -> ExitStatus {
        self.0.output().unwrap().status
    }

    pub fn start(mut self) -> Child {
        self.0.spawn().unwrap()
    }
}

#[test]
#[ignore = "what the other tests' processes run"]
fn helper() {
    let Ok(what) = std::env::var("WHAT") else {
        return;
    };
    let at = std::path::PathBuf::from(std::env::var_os("AT").unwrap());
    match what.as_str() {
        "insert" => {
            let conn = raw(&at);
            assert!(conn.execute_batch("BEGIN IMMEDIATE").is_ok());
            assert!(raw_insert(&conn, 1).is_ok());
        }
        "relative" => {
            std::env::set_current_dir(&at).unwrap();
            let name = std::env::var("NAME").unwrap();
            let name = Path::new(&name);
            db::init(name, &config(), None, || Ok(NOW - 1120)).unwrap();
            assert_eq!(asked(name, 1), "allowed");
        }
        "ask once told" => {
            std::io::stdin().read_to_end(&mut vec![]).unwrap();
            println!("\nsaid {}", asked(&at, 1));
        }
        "ask on and on" => {
            for n in 0..900 {
                assert_eq!(asked(&at, n), "allowed");
                let line = format!("\nallowed {n}\n");
                std::io::stdout().write_all(line.as_bytes()).unwrap();
            }
        }
        #[cfg(target_os = "linux")]
        "watch" => crate::tests::traps::watch_opens(&at),
        #[cfg(target_os = "linux")]
        "mounted" => {
            let refused = ask(&at, 1, NOW, NOW).unwrap_err().to_string();
            assert!(refused.contains("a mount point"), "{refused}");
        }
        "damage" => {
            let slice = std::env::var("SLICE").unwrap();
            let (first, of) = slice.split_once(' ').unwrap();
            crate::tests::damage::slice(&at, first.parse().unwrap(), of.parse().unwrap());
        }
        _ => panic!("{what}"),
    }
}

#[test]
fn many_processes_with_one_request_get_one_allow() {
    for _ in 0..8 {
        let dir = Dir::with_db();
        let mut all: Vec<_> = (0..24)
            .map(|_| child("ask once told", &dir.db()).start())
            .collect();
        // Every one is running by the time any is told to go.
        let told: Vec<_> = all.iter_mut().map(|c| c.stdin.take()).collect();
        drop(told);
        let mut said: Vec<String> = vec![];
        for one in all {
            let out = String::from_utf8(one.wait_with_output().unwrap().stdout).unwrap();
            let line = out.lines().find_map(|l| l.strip_prefix("said "));
            said.push(line.unwrap().to_string());
        }
        said.sort();
        assert_eq!(said[0], "allowed");
        assert!(said[1..].iter().all(|s| s == "replay"), "{said:?}");
    }
}

/// Kills a process that is asking and asking, at a random time, on seeing
/// its journal appear (before a commit) or go (after one).
#[test]
fn a_killed_process_leaves_no_allowed_request_allowable() {
    let mut rng = Rng::new(3);
    let (mut allowed, mut undone, mut untold) = (0, 0, 0);
    for round in 0..60 {
        let dir = Dir::on_disk();
        dir.init();
        let journal = dir.0.join("db-journal");
        let mut asking = child("ask on and on", &dir.db()).start();
        let mut until = |there: bool| {
            let started = Instant::now();
            // A machine this slow may let it finish between two looks.
            while journal.exists() != there && asking.try_wait().unwrap().is_none() {
                assert!(started.elapsed() < Duration::from_secs(20));
            }
        };
        for _ in 0..1 + rng.below(5) {
            until(true);
            until(false);
        }
        match round % 3 {
            0 => std::thread::sleep(Duration::from_micros(rng.below(20_000) as u64)),
            1 => until(true),
            _ => {}
        }
        asking.kill().unwrap();
        let out = asking.wait_with_output().unwrap().stdout;
        let out = String::from_utf8(out).unwrap();
        let told = out.lines().filter(|l| l.starts_with("allowed ")).count() as u32;
        allowed += told;

        undone += u32::from(fs::metadata(&journal).is_ok_and(|m| m.len() > 0));
        for n in 0..told {
            assert_eq!(
                asked(&dir.db(), n),
                "replay",
                "round {round}, {n} of {told}"
            );
        }
        match asked(&dir.db(), told) {
            "allowed" => {}
            "replay" => untold += 1,
            other => panic!("round {round}: {other}"),
        }
        assert_eq!(asked(&dir.db(), told + 1), "allowed");
    }
    println!("{allowed} allowed; killed {undone} mid-commit, {untold} before saying so");
    assert!(allowed > 0 && undone > 0 && untold > 0);
}
