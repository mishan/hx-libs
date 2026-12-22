//! The `hldel` binary, run as its callers run it.

use hldel::{config, db, decide, Answer, Error};

#[allow(dead_code)]
#[path = "../src/tests/support.rs"]
mod support;

#[path = "cli/commands.rs"]
mod commands;
#[path = "cli/fail_closed.rs"]
mod fail_closed;
#[path = "cli/processes.rs"]
mod processes;
#[path = "cli/world.rs"]
mod world;
