//! Files a person or a requester wrote. Each is read whole and closed.

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use crate::{During, Error};

const PAYLOAD_MAX_BYTES: u64 = 64 << 20;
/// One more than the largest request, so that a longer one is still seen
/// to be too long.
const REQUEST_READ_BYTES: u64 = 5120 + 1;

pub(crate) fn read(path: &Path, max: u64) -> Result<Vec<u8>, Error> {
    let name = path.display();
    // Asked before opening, which waits for a writer if this is a pipe.
    if !fs::metadata(path).during(&name)?.is_file() {
        return Err(Error::new(format!("{name}: not a regular file")));
    }
    let mut bytes = vec![];
    let file = File::open(path).during(&name)?;
    file.take(max + 1).read_to_end(&mut bytes).during(&name)?;
    if bytes.len() as u64 > max {
        return Err(Error::new(format!("{name}: over {max} bytes")));
    }
    Ok(bytes)
}

pub fn read_payload(path: &Path) -> Result<Vec<u8>, Error> {
    read(path, PAYLOAD_MAX_BYTES)
}

/// A request, from stdin or the like: whatever bytes it holds,
/// [`crate::decide`] has an answer for them.
pub fn read_request(from: impl Read) -> Result<Vec<u8>, Error> {
    let mut bytes = vec![];
    let read = from.take(REQUEST_READ_BYTES).read_to_end(&mut bytes);
    read.during("the request")?;
    Ok(bytes)
}
