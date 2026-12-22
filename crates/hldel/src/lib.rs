//! The `hldel` command, [`cli`], and what it is made of: the verifier's
//! config, its database of seen requests and revocations, and [`decide`], which
//! answers one request from both (`crates/hl-delegation/docs/delegation.md`
//! §6). Unix only.

#![forbid(unsafe_code)]

pub mod cli;
pub mod config;
pub mod db;
mod decide;
mod files;
mod time;

// hl-delegation's own tests of a store. They name each other from the root.
#[cfg(test)]
#[path = "../../hl-delegation/tests/conformance/mod.rs"]
mod conformance;
#[cfg(test)]
#[path = "../../hl-delegation/tests/near/mod.rs"]
mod near;
#[cfg(test)]
#[path = "../../hl-delegation/tests/oracle/mod.rs"]
mod oracle;
#[cfg(test)]
mod tests;

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

pub use decide::{decide, Answer};
pub use files::{read_payload, read_request};

/// Something kept `hldel` from doing what was asked. For [`decide`] this
/// is not a refusal: nothing was decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(String);

impl Error {
    fn new(what: impl fmt::Display) -> Error {
        Error(what.to_string())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

/// Says what was being done when something failed.
trait During<T> {
    fn during(self, what: impl fmt::Display) -> Result<T, Error>;
}

impl<T, E: fmt::Display> During<T> for Result<T, E> {
    fn during(self, what: impl fmt::Display) -> Result<T, Error> {
        self.map_err(|e| Error(format!("{what}: {e}")))
    }
}

/// The clock every function here that takes one is meant to be given:
/// Unix seconds, and an error before 1970.
pub fn system_clock() -> Result<u64, Error> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    Ok(now.during("the clock reads before 1970")?.as_secs())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(hex: &str) -> Option<[u8; 32]> {
    // from_str_radix takes a sign, so the digits are checked first.
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = [0; 32];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(bytes)
}
