//! Every file but the database. Each is read whole and closed, or made new.

use std::fmt::Display;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use hl_delegation::request::REQUEST_MAX_BYTES;
use rustix::fs::OFlags;

use crate::{unhex, During, Error};

const PAYLOAD_MAX_BYTES: u64 = 64 << 20;
/// A seed in hex, and room for the space around it that `hlid` allows.
const KEY_MAX_BYTES: u64 = 128;

/// Opens a regular file to read. Without waiting, since a pipe with no
/// writer would hold this up for good, and only then asking what it is, so
/// that nothing can be put in its place between.
pub(crate) fn open(path: &Path) -> Result<File, Error> {
    open_as(path, &path.display())
}

/// [`open`], with what to call the file in an error.
fn open_as(path: &Path, name: &impl Display) -> Result<File, Error> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(OFlags::NONBLOCK.bits() as i32);
    let file = options.open(path).during(name)?;
    match file.metadata().during(name)?.is_file() {
        true => Ok(file),
        false => Err(Error::new(format!("{name}: not a regular file"))),
    }
}

pub(crate) fn read(file: File, path: &Path, max: u64) -> Result<Vec<u8>, Error> {
    read_as(file, &path.display(), max)
}

fn read_as(file: File, name: &impl Display, max: u64) -> Result<Vec<u8>, Error> {
    let mut bytes = vec![];
    file.take(max + 1).read_to_end(&mut bytes).during(name)?;
    if bytes.len() as u64 > max {
        return Err(Error::new(format!("{name}: over {max} bytes")));
    }
    Ok(bytes)
}

pub fn read_payload(path: &Path) -> Result<Vec<u8>, Error> {
    read(open(path)?, path, PAYLOAD_MAX_BYTES)
}

/// A request, from stdin or the like: whatever bytes it holds,
/// [`crate::decide`] has an answer for them. It reads one more than the
/// largest request has, so that a longer one is still seen to be too long.
pub fn read_request(from: impl Read) -> Result<Vec<u8>, Error> {
    let mut bytes = vec![];
    let read = from
        .take(REQUEST_MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes);
    read.during("the request")?;
    Ok(bytes)
}

/// The seed of a key, from a file that is this user's alone. An error gives
/// the option and neither the file's text nor its path, which may be a seed
/// put where its file's name belongs.
pub(crate) fn read_key(option: &str, path: &Path) -> Result<[u8; 32], Error> {
    let wrong = |what: &str| Error(format!("{option}: {what}"));
    let file = open_as(path, &option)?;
    let meta = file.metadata().during(option)?;
    if meta.uid() != rustix::process::geteuid().as_raw() {
        return Err(wrong("owned by another user"));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(wrong("others than its owner can use it"));
    }
    let bytes = read_as(file, &option, KEY_MAX_BYTES)?;
    let seed = std::str::from_utf8(&bytes).ok().map(str::trim);
    let seed = seed.and_then(unhex);
    seed.ok_or_else(|| wrong("not a key, which is 64 hex digits"))
}

pub(crate) fn dir_of(path: &Path) -> &Path {
    match path.parent() {
        Some(dir) if dir != Path::new("") => dir,
        _ => Path::new("."),
    }
}

/// Makes a file and syncs it, never over one already there. If it can't be
/// finished it is removed.
pub(crate) fn write_new(path: &Path, bytes: &[u8], mode: u32) -> Result<(), Error> {
    let dir = dir_of(path);
    // First, since one that can't be opened can't be synced.
    let dir = File::open(dir).during(dir.display())?;
    let mut new = OpenOptions::new();
    new.write(true).create_new(true).mode(mode);
    let mut file = new.open(path).during(path.display())?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    let written = written.and_then(|()| dir.sync_all());
    if written.is_err() {
        let _ = fs::remove_file(path);
    }
    written.during(path.display())
}
