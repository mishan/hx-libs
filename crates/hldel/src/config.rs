//! The verifier's config: TOML that a person writes and programs only read.

use std::os::unix::fs::MetadataExt;
use std::path::Path;

use hl_delegation::check;
use hl_identity::PublicKey;
use serde::Deserialize;

use crate::{files, During, Error};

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
        let text: Text = toml::from_str(text).map_err(Error::new)?;
        let roots = text.root.iter().map(|root| {
            let scopes = root.scopes.iter().map(String::as_str).collect();
            Ok((public_key(&root.key)?, scopes))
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

fn public_key(hex: &str) -> Result<PublicKey, Error> {
    let mut key = [0; 32];
    // from_str_radix takes a sign, so the digits are checked first.
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::new(format!("root key {hex:?} is not 64 hex digits")));
    }
    for (i, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(Error::new)?;
    }
    Ok(key)
}
