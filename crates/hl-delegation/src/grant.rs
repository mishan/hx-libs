//! Grants (`docs/delegation.md` §2.1): a principal's signed word that an
//! agent may act within some scopes, for some audiences, for a while.
//!
//! [`Grant::sign`] and [`Grant::parse`] refuse the same terms. Each calls
//! the shared field checks itself, so a check missing from one of them
//! shows up in that one's tests.

use std::fmt;

use hl_identity::cbor::{self, Value};
use hl_identity::keys::DELEGATION_GRANT_DOMAIN;
use hl_identity::{Error, IdentityKey, PublicKey, SignedMap};
use sha2::{Digest, Sha256};

use crate::scope::{Scope, ScopeError};

/// Checked on the raw bytes, before decoding.
pub(crate) const GRANT_MAX_BYTES: usize = 4096;
/// The longest a grant may run, `exp - nbf`: seven days.
pub(crate) const GRANT_MAX_LIFETIME: u64 = 604_800;

const AUD_MAX_ENTRIES: usize = 4;
const AUD_MAX_BYTES: usize = 128;
const SCOPES_MAX_ENTRIES: usize = 8;
/// Every key of the field table, `sig` and `v` included; a grant with any
/// other key is refused.
pub const FIELDS: [&str; 8] = ["agent", "aud", "exp", "issuer", "nbf", "scopes", "sig", "v"];

/// Why a grant was refused: the first check it failed, in the order of
/// `docs/delegation.md` §2.1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantError {
    TooLarge,
    /// Not a canonical map with `v` = 1 and a 64-byte `sig`.
    Open(Error),
    /// A key outside the table, text or not.
    UnknownKey,
    Missing(&'static str),
    /// The wrong type, or a key of the wrong width.
    Bad(&'static str),
    /// `aud` or `scopes` with no entries or too many.
    Count(&'static str),
    /// An `aud` entry outside the audience grammar.
    Audience,
    Scope(ScopeError),
    /// `aud` or `scopes` not strictly ascending by bytes: out of order,
    /// or an entry twice.
    Order(&'static str),
    /// `nbf` not before `exp`.
    Window,
    /// `exp - nbf` over seven days.
    Lifetime,
    /// `agent` equal to `issuer`.
    SelfGrant,
    /// Not signed by `issuer` under the grant domain.
    Signature(Error),
}

impl fmt::Display for GrantError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GrantError::TooLarge => write!(f, "grant over {GRANT_MAX_BYTES} bytes"),
            GrantError::Open(e) => write!(f, "grant does not open: {e}"),
            GrantError::UnknownKey => write!(f, "grant has a key outside its table"),
            GrantError::Missing(k) => write!(f, "grant lacks `{k}`"),
            GrantError::Bad(k) => write!(f, "grant `{k}` has the wrong type or width"),
            GrantError::Count(k) => write!(f, "grant `{k}` has too few or too many entries"),
            GrantError::Audience => write!(f, "grant `aud` entry is not an audience id"),
            GrantError::Scope(e) => write!(f, "grant scope: {e}"),
            GrantError::Order(k) => write!(f, "grant `{k}` is not sorted without duplicates"),
            GrantError::Window => write!(f, "grant `nbf` is not before `exp`"),
            GrantError::Lifetime => write!(f, "grant runs longer than seven days"),
            GrantError::SelfGrant => write!(f, "grant names its issuer as its agent"),
            GrantError::Signature(e) => write!(f, "grant signature: {e}"),
        }
    }
}

impl std::error::Error for GrantError {}

/// A grant that parsed and verified by its issuer: nothing more. Whether
/// the issuer is trusted, and whether the grant is in force now, are the
/// verifier's later steps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    issuer: PublicKey,
    agent: PublicKey,
    aud: Vec<String>,
    scopes: Vec<Scope>,
    nbf: u64,
    exp: u64,
    bytes: Vec<u8>,
}

/// 1 to 128 bytes of `[A-Za-z0-9.-]`.
pub(crate) fn audience_ok(a: &str) -> bool {
    (1..=AUD_MAX_BYTES).contains(&a.len())
        && a.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

/// Raw byte order, not CBOR's length-first key order: what a reader
/// without a CBOR library can check.
fn ascending(items: &[String], key: &'static str) -> Result<(), GrantError> {
    match items.windows(2).all(|w| w[0].as_bytes() < w[1].as_bytes()) {
        true => Ok(()),
        false => Err(GrantError::Order(key)),
    }
}

fn check_aud(aud: &[String]) -> Result<(), GrantError> {
    if !(1..=AUD_MAX_ENTRIES).contains(&aud.len()) {
        return Err(GrantError::Count("aud"));
    }
    if !aud.iter().all(|a| audience_ok(a)) {
        return Err(GrantError::Audience);
    }
    ascending(aud, "aud")
}

// No separate 354-byte check: the grammar's parts (32 + 1 + 64 + 1 + 256)
// already bound a scope to that.
fn check_scopes(scopes: &[String]) -> Result<Vec<Scope>, GrantError> {
    if !(1..=SCOPES_MAX_ENTRIES).contains(&scopes.len()) {
        return Err(GrantError::Count("scopes"));
    }
    let parsed = scopes
        .iter()
        .map(|s| Scope::parse(s))
        .collect::<Result<Vec<_>, _>>()
        .map_err(GrantError::Scope)?;
    ascending(scopes, "scopes")?;
    Ok(parsed)
}

fn check_window(nbf: u64, exp: u64) -> Result<(), GrantError> {
    if nbf >= exp {
        return Err(GrantError::Window);
    }
    if exp - nbf > GRANT_MAX_LIFETIME {
        return Err(GrantError::Lifetime);
    }
    Ok(())
}

fn key(env: &SignedMap, k: &'static str) -> Result<PublicKey, GrantError> {
    match env.get(k) {
        Some(Value::Bytes(b)) => b.as_slice().try_into().map_err(|_| GrantError::Bad(k)),
        Some(_) => Err(GrantError::Bad(k)),
        None => Err(GrantError::Missing(k)),
    }
}

fn texts(env: &SignedMap, k: &'static str) -> Result<Vec<String>, GrantError> {
    match env.get(k) {
        Some(Value::Array(items)) => items
            .iter()
            .map(|i| match i {
                Value::Text(t) => Ok(t.clone()),
                _ => Err(GrantError::Bad(k)),
            })
            .collect(),
        Some(_) => Err(GrantError::Bad(k)),
        None => Err(GrantError::Missing(k)),
    }
}

fn uint(env: &SignedMap, k: &'static str) -> Result<u64, GrantError> {
    match env.get(k) {
        Some(Value::Uint(n)) => Ok(*n),
        Some(_) => Err(GrantError::Bad(k)),
        None => Err(GrantError::Missing(k)),
    }
}

fn text_array(items: &[String]) -> Value {
    Value::Array(items.iter().map(|s| Value::Text(s.clone())).collect())
}

impl Grant {
    /// Sign a grant to `agent`. Refuses terms [`Grant::parse`] would
    /// refuse, rather than sorting or trimming them: the grant says
    /// exactly what its issuer was shown.
    pub fn sign(
        issuer: &IdentityKey,
        agent: &PublicKey,
        aud: &[&str],
        scopes: &[&str],
        nbf: u64,
        exp: u64,
    ) -> Result<Grant, GrantError> {
        let aud: Vec<String> = aud.iter().map(|s| s.to_string()).collect();
        let scope_texts: Vec<String> = scopes.iter().map(|s| s.to_string()).collect();
        check_aud(&aud)?;
        let scopes = check_scopes(&scope_texts)?;
        check_window(nbf, exp)?;
        if *agent == issuer.public() {
            return Err(GrantError::SelfGrant);
        }
        let unsigned = cbor::map(vec![
            ("issuer", Some(Value::Bytes(issuer.public().to_vec()))),
            ("agent", Some(Value::Bytes(agent.to_vec()))),
            ("aud", Some(text_array(&aud))),
            ("scopes", Some(text_array(&scope_texts))),
            ("nbf", Some(Value::Uint(nbf))),
            ("exp", Some(Value::Uint(exp))),
            ("v", Some(Value::Uint(1))),
        ]);
        let bytes = issuer
            .seal_delegation_grant(unsigned)
            .expect("an unsigned map");
        Ok(Grant {
            issuer: issuer.public(),
            agent: *agent,
            aud,
            scopes,
            nbf,
            exp,
            bytes,
        })
    }

    pub fn parse(bytes: &[u8]) -> Result<Grant, GrantError> {
        if bytes.len() > GRANT_MAX_BYTES {
            return Err(GrantError::TooLarge);
        }
        let env = SignedMap::open(bytes).map_err(GrantError::Open)?;
        if !env
            .keys()
            .all(|k| matches!(k, Value::Text(t) if FIELDS.contains(&t.as_str())))
        {
            return Err(GrantError::UnknownKey);
        }
        let issuer = key(&env, "issuer")?;
        let agent = key(&env, "agent")?;
        let aud = texts(&env, "aud")?;
        check_aud(&aud)?;
        let scopes = check_scopes(&texts(&env, "scopes")?)?;
        let nbf = uint(&env, "nbf")?;
        let exp = uint(&env, "exp")?;
        check_window(nbf, exp)?;
        if agent == issuer {
            return Err(GrantError::SelfGrant);
        }
        env.verify(&issuer, DELEGATION_GRANT_DOMAIN)
            .map_err(GrantError::Signature)?;
        Ok(Grant {
            issuer,
            agent,
            aud,
            scopes,
            nbf,
            exp,
            bytes: bytes.to_vec(),
        })
    }

    /// SHA-256 of the exact bytes, `sig` included: what a revocation
    /// entry names.
    pub fn name(&self) -> [u8; 32] {
        Sha256::digest(&self.bytes).into()
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn issuer(&self) -> &PublicKey {
        &self.issuer
    }

    pub fn agent(&self) -> &PublicKey {
        &self.agent
    }

    pub fn aud(&self) -> &[String] {
        &self.aud
    }

    pub fn scopes(&self) -> &[Scope] {
        &self.scopes
    }

    pub fn nbf(&self) -> u64 {
        self.nbf
    }

    pub fn exp(&self) -> u64 {
        self.exp
    }
}
