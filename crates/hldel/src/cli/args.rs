//! What a command was given. No value is repeated in an error, since it may
//! be a secret put in the wrong place.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use crate::{time, unhex, Error};

pub(super) struct Args {
    file: Option<OsString>,
    options: Vec<(&'static str, OsString)>,
}

impl Args {
    /// `known` are the options there are; one marked `...` may be repeated.
    pub(super) fn parse(
        mut words: impl Iterator<Item = OsString>,
        takes_file: bool,
        known: &'static str,
    ) -> Result<Args, Error> {
        let mut args = Args {
            file: None,
            options: vec![],
        };
        while let Some(word) = words.next() {
            if !word.as_bytes().starts_with(b"-") {
                if !takes_file || args.file.is_some() {
                    return Err(Error::new("an argument too many"));
                }
                args.file = Some(word);
                continue;
            }
            let named = |k: &&str| word == k.trim_end_matches("...");
            let Some(option) = known.split(' ').find(named) else {
                let word = word.to_string_lossy();
                let name = word.split('=').next().unwrap_or_default();
                return Err(Error(format!("unknown option {name}")));
            };
            let name = option.trim_end_matches("...");
            if name == option && args.one(name).is_ok() {
                return Err(Error(format!("{name} is given twice")));
            }
            // An option here means that this one's value was left out.
            let value = words.next().filter(|v| !v.as_bytes().starts_with(b"--"));
            let value = value.ok_or_else(|| Error(format!("{name} takes a value")))?;
            args.options.push((name, value));
        }
        Ok(args)
    }

    pub(super) fn file(&self) -> Result<&Path, Error> {
        let file = self.file.as_ref().map(Path::new);
        file.ok_or_else(|| Error::new("the file to write is missing"))
    }

    /// Those named, in the order given.
    pub(super) fn all(&self, names: &[&str]) -> Vec<(&'static str, &OsStr)> {
        let given = self.options.iter().map(|(n, v)| (*n, v.as_os_str()));
        given.filter(|(n, _)| names.contains(n)).collect()
    }

    fn one(&self, name: &str) -> Result<&OsStr, Error> {
        let given = self.options.iter().find(|(n, _)| *n == name);
        let missing = || Error(format!("{name} is missing"));
        given.map(|(_, v)| v.as_os_str()).ok_or_else(missing)
    }

    pub(super) fn path(&self, name: &str) -> Result<&Path, Error> {
        self.one(name).map(Path::new)
    }

    pub(super) fn text(&self, name: &str) -> Result<&str, Error> {
        text(name, self.one(name)?)
    }

    pub(super) fn texts(&self, name: &str) -> Result<Vec<&str>, Error> {
        self.one(name)?;
        let given = self.all(&[name]).into_iter();
        given.map(|(n, v)| text(n, v)).collect()
    }

    pub(super) fn text_if_given(&self, name: &str) -> Result<Option<&str>, Error> {
        let given = self.one(name).ok();
        given.map(|v| text(name, v)).transpose()
    }

    pub(super) fn until(&self) -> Result<Option<u64>, Error> {
        let Some(text) = self.text_if_given("--until")? else {
            return Ok(None);
        };
        let what = "--until is not a UTC time such as 2027-01-31T00:00:00Z";
        time::parse(text).map(Some).ok_or_else(|| Error::new(what))
    }
}

pub(super) fn text<'a>(name: &str, value: &'a OsStr) -> Result<&'a str, Error> {
    let what = || Error(format!("{name} is not UTF-8"));
    value.to_str().ok_or_else(what)
}

pub(super) fn hex(name: &str, value: &OsStr) -> Result<[u8; 32], Error> {
    let what = || Error(format!("{name} is not 64 hex digits"));
    unhex(text(name, value)?).ok_or_else(what)
}
