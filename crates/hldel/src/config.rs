//! The verifier's config: TOML that a person writes and programs only read.

use std::os::unix::fs::MetadataExt;
use std::path::Path;

use hl_delegation::check;
use serde::Deserialize;

use crate::{files, unhex, During, Error};

const MAX_BYTES: u64 = 1 << 20;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Text {
    audience: String,
    /// None listed refuses every request.
    #[serde(default)]
    root: Vec<Root>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Root {
    key: String,
    scopes: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Config {
    audience: String,
    pub(crate) checked: check::Config,
}

impl Config {
    pub fn load(path: &Path) -> Result<Config, Error> {
        let file = files::open(path)?;
        if file.metadata().during(path.display())?.mode() & 0o022 != 0 {
            let what = "others than its owner can write it";
            return Err(Error(format!("{}: {what}", path.display())));
        }
        let bytes = files::read(file, path, MAX_BYTES)?;
        let text = std::str::from_utf8(&bytes).during(path.display())?;
        Config::parse(text).during(path.display())
    }

    pub fn parse(text: &str) -> Result<Config, Error> {
        let text: Text = toml::from_str(text).map_err(|e| {
            // Not its Display, which quotes the line: a key file named here
            // by mistake would be shown.
            let before = e.span().and_then(|at| text.get(..at.start));
            let line = before.map_or(0, |b| b.matches('\n').count()) + 1;
            Error(format!("line {line}: {}", e.message()))
        })?;
        let roots = text.root.iter().map(|root| {
            let scopes = root.scopes.iter().map(String::as_str).collect();
            let key = unhex(&root.key);
            let key = key.ok_or_else(|| Error::new("a root's key is not 64 hex digits"));
            Ok((key?, scopes))
        });
        let roots: Vec<_> = roots.collect::<Result<_, Error>>()?;
        Ok(Config {
            checked: check::Config::new(&text.audience, &roots).map_err(Error::new)?,
            audience: text.audience,
        })
    }

    pub fn audience(&self) -> &str {
        &self.audience
    }
}
