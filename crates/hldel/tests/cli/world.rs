use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};

use crate::support::*;

pub const VERIFY: &str =
    "verify --config config --db db --payload payload --action queue:build.run:acme/app";
pub const REQUEST: &str = "request --agent-key agent.key --grant-file grant --payload payload \
                           --action queue:build.run:acme/app --aud";
pub const GRANT: &str = "grant --identity-key id.key --scope queue:build.run:acme/*";

pub struct Ran {
    pub code: i32,
    pub out: Vec<u8>,
    pub err: String,
}

impl Ran {
    /// Holds what it printed to what any run may print.
    pub fn new(output: Output, verify: bool) -> Ran {
        let err = String::from_utf8(output.stderr).unwrap();
        for line in err.split_terminator('\n') {
            assert!(line.starts_with("hldel: "), "{err:?}");
            assert!(!line.contains(char::is_control), "{err:?}");
        }
        let ran = Ran {
            code: output.status.code().unwrap(),
            out: output.stdout,
            err,
        };
        match (ran.code, verify) {
            (0 | 1, true) => {
                let start = ["allowed principal=", "refused step="][ran.code as usize];
                assert!(ran.text().starts_with(start), "{}", ran.text());
                assert!(ran.text().ends_with('\n'));
                assert_eq!(ran.text().lines().count(), 1);
            }
            (0, false) => assert!(!ran.out.starts_with(b"allowed ")),
            (2, _) => assert!(ran.out.is_empty() && !ran.err.is_empty()),
            (code, _) => panic!("exit {code}: {}", ran.err),
        }
        ran
    }

    pub fn text(&self) -> &str {
        std::str::from_utf8(&self.out).unwrap()
    }

    /// `allowed`, the word for a refusal, or `error`.
    pub fn said(&self) -> &str {
        match self.code {
            0 => "allowed",
            1 => self.text().trim_end().rsplit('=').next().unwrap(),
            _ => "error",
        }
    }

    /// What follows `name=` on a line of its own.
    pub fn value(&self, name: &str) -> &str {
        let mut lines = self.text().lines();
        let value = lines.find_map(|l| l.strip_prefix(name)?.strip_prefix('='));
        value.unwrap_or_else(|| panic!("no {name} in {}{}", self.text(), self.err))
    }
}

pub fn hldel(dir: &Path, words: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_hldel"));
    command.current_dir(dir).args(words).stdin(Stdio::null());
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    command
}

pub fn run(dir: &Path, line: &str) -> Ran {
    run_words(dir, &line.split(' ').collect::<Vec<_>>())
}

pub fn run_words(dir: &Path, words: &[&str]) -> Ran {
    let verify = words[0] == "verify" && words[1] != "--help";
    Ran::new(hldel(dir, words).output().unwrap(), verify)
}

pub fn did(dir: &Path, line: &str) -> Ran {
    let ran = run(dir, line);
    assert_eq!(ran.code, 0, "{line}: {}", ran.err);
    ran
}

pub fn write_key(path: &Path, seed: u8) {
    fs::write(path, format!("{seed:02x}").repeat(32) + "\n").unwrap();
    chmod(path, 0o600).unwrap();
}

/// Stands in for the two minutes a new database refuses everything.
pub fn wait_out_the_mark(dir: &Dir) {
    let sql = "UPDATE state SET pruned_through = zeroblob(8)";
    raw(dir.db()).execute(sql, []).unwrap();
}

/// A verifier's files and an agent's, all in one directory.
pub struct World(pub Dir);

impl World {
    pub fn new() -> World {
        World::within(Dir::new())
    }

    pub fn within(dir: Dir) -> World {
        let at = &dir.0;
        write_key(&at.join("id.key"), 1);
        write_key(&at.join("agent.key"), 2);
        write_config(&at.join("config"), config_text());
        fs::write(at.join("payload"), PAYLOAD).unwrap();
        did(at, "init --config config --db db");
        wait_out_the_mark(&dir);
        let world = World(dir);
        did(world.at(), &world.grant("grant"));
        world
    }

    pub fn at(&self) -> &Path {
        &self.0 .0
    }

    pub fn grant(&self, out: &str) -> String {
        let agent: String = agent().iter().map(|b| format!("{b:02x}")).collect();
        format!("{GRANT} --aud {} --agent {agent} --out {out}", audience())
    }

    pub fn request(&self) -> Vec<u8> {
        did(self.at(), &format!("{REQUEST} {}", audience())).out
    }

    /// A verify that has its files' names and waits for the request.
    pub fn verify(&self) -> Child {
        let words: Vec<_> = VERIFY.split(' ').collect();
        let mut verify = hldel(self.at(), &words);
        verify.stdin(Stdio::piped()).spawn().unwrap()
    }

    pub fn ask(&self, request: &[u8]) -> Ran {
        finish(self.verify(), request)
    }
}

pub fn finish(mut verify: Child, request: &[u8]) -> Ran {
    // It may have failed, and gone, before it read any.
    let _ = verify.stdin.take().unwrap().write_all(request);
    Ran::new(verify.wait_with_output().unwrap(), true)
}
