//! Standard input and output as files. std's own take a descriptor that
//! isn't open the right way for one that is empty, or that took every byte.

use std::fmt::Display;
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt};

use rustix::fs::{fcntl_getfl, OFlags};

use crate::{db, During, Error};

fn file(stream: impl AsFd) -> io::Result<File> {
    Ok(stream.as_fd().try_clone_to_owned()?.into())
}

pub(super) fn stdin() -> Result<File, Error> {
    file(io::stdin()).during("stdin")
}

/// Refuses one that was closed. By now it is /dev/null, where an answer
/// would be lost in silence: Rust opens that in its place, to read and
/// write, which `> /dev/null` doesn't.
pub(super) fn stdout() -> Result<File, Error> {
    let out = file(io::stdout()).during("stdout")?;
    let meta = out.metadata().during("stdout")?;
    let null = meta.file_type().is_char_device()
        && fs::metadata("/dev/null").is_ok_and(|null| null.rdev() == meta.rdev());
    let flags = fcntl_getfl(&out).during("stdout")?;
    match null && flags.contains(OFlags::RDWR) {
        true => Err(Error::new("stdout is closed")),
        false => Ok(out),
    }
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
