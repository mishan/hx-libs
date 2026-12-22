//! Standard input and output as files. std's own take a descriptor that
//! isn't open the right way for one that is empty, or that took every byte.

use std::fmt::Display;
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt};

use rustix::fs::{fcntl_getfl, OFlags};

use crate::{db, During, Error};

/// Refuses one that was closed. By now it is /dev/null, which would read as
/// an empty request or lose an answer in silence: Rust opens that in its
/// place, to read and write, which `< /dev/null` and `> /dev/null` don't.
fn file(name: &str, stream: impl AsFd) -> Result<File, Error> {
    let file: File = stream.as_fd().try_clone_to_owned().during(name)?.into();
    let meta = file.metadata().during(name)?;
    let null = meta.file_type().is_char_device()
        && fs::metadata("/dev/null").is_ok_and(|null| null.rdev() == meta.rdev());
    let flags = fcntl_getfl(&file).during(name)?;
    match null && flags.contains(OFlags::RDWR) {
        true => Err(Error(format!("{name} is closed"))),
        false => Ok(file),
    }
}

pub(super) fn stdin() -> Result<File, Error> {
    file("stdin", io::stdin())
}

pub(super) fn stdout() -> Result<File, Error> {
    file("stdout", io::stdout())
}

pub(super) fn say(mut out: File, bytes: &[u8]) -> Result<(), Error> {
    let said = out.write_all(bytes).and_then(|()| out.flush());
    said.during("done, but stdout did not take the answer")
}

/// To stderr, whether or not anyone can read it.
pub(super) fn complain(what: impl Display) {
    let what = what.to_string();
    let lines = what.lines().map(|l| format!("hldel: {}\n", visible(l)));
    let _ = io::stderr().write_all(lines.collect::<String>().as_bytes());
}

/// With whatever could end the line or disguise it written out.
pub(super) fn visible(text: &str) -> String {
    let one = |c: char| match db::hides(c) {
        true => c.escape_unicode().to_string(),
        false => c.to_string(),
    };
    text.chars().map(one).collect()
}
