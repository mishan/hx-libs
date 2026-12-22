//! Files a person or a requester wrote. Each is read whole and closed.

use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use hl_delegation::request::REQUEST_MAX_BYTES;
use rustix::fs::OFlags;

use crate::{During, Error};

const PAYLOAD_MAX_BYTES: u64 = 64 << 20;

/// Opens a regular file to read. Without waiting, since a pipe with no
/// writer would hold this up for good, and only then asking what it is, so
/// that nothing can be put in its place between.
pub(crate) fn open(path: &Path) -> Result<File, Error> {
    let name = path.display();
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(OFlags::NONBLOCK.bits() as i32);
    let file = options.open(path).during(&name)?;
    match file.metadata().during(&name)?.is_file() {
        true => Ok(file),
        false => Err(Error::new(format!("{name}: not a regular file"))),
    }
}

pub(crate) fn read(file: File, path: &Path, max: u64) -> Result<Vec<u8>, Error> {
    let name = path.display();
    let mut bytes = vec![];
    file.take(max + 1).read_to_end(&mut bytes).during(&name)?;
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
