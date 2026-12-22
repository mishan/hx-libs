//! Steps 1-8 of verification (`docs/delegation.md` §4): everything about
//! a request that needs no revocation list and no seen store.
//! [`crate::verify::verify`] (steps 9 and 10) builds on [`check`] and is
//! the only way to an allow; a [`Checked`] request may still be revoked or
//! a replay.

use std::collections::HashSet;
use std::fmt;

use hl_identity::{Fingerprint, PublicKey};
use sha2::{Digest, Sha256};

use crate::grant::{audience_ok, Grant, GrantError};
use crate::request::{Request, RequestError};
use crate::scope::{Action, Scope, ScopeError};

/// Clock skew allowed between agent and verifier, seconds.
pub const SKEW: u64 = 120;
/// How old a request may be, seconds.
const MAX_AGE: u64 = 600;

/// A principal the verifier trusts, and the most it may grant.
#[derive(Debug, Clone)]
struct Root {
    key: PublicKey,
    scopes: Vec<Scope>,
}

/// The verifier's audience id and roots.
#[derive(Debug, Clone)]
pub struct Config {
    aud: String,
    roots: Vec<Root>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    /// Not `<name>.<fingerprint>`, with the fingerprint in hl-identity's
    /// display form: anything else could be shared by two deployments.
    Audience,
    /// A principal listed as a root twice: which entry's scopes hold
    /// would depend on their order.
    DuplicateRoot(PublicKey),
    Scope(String, ScopeError),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::Audience => write!(f, "audience id is not <name>.<fingerprint>"),
            ConfigError::DuplicateRoot(_) => write!(f, "a root is listed twice"),
            ConfigError::Scope(s, e) => write!(f, "root scope {s:?}: {e}"),
        }
    }
}

impl std::error::Error for ConfigError {}

impl Config {
    pub fn new(aud: &str, roots: &[(PublicKey, Vec<&str>)]) -> Result<Config, ConfigError> {
        // The display form only: `Fingerprint::parse` also takes case and
        // confusables, which would give one deployment several ids.
        let canonical = |fp: &str| Fingerprint::parse(fp).is_some_and(|f| f.to_string() == fp);
        match aud.rsplit_once('.') {
            Some((name, fp)) if audience_ok(aud) && !name.is_empty() && canonical(fp) => {}
            _ => return Err(ConfigError::Audience),
        }
        let mut seen = HashSet::new();
        let roots = roots
            .iter()
            .map(|(key, scopes)| {
                if !seen.insert(*key) {
                    return Err(ConfigError::DuplicateRoot(*key));
                }
                let scopes = scopes
                    .iter()
                    .map(|s| Scope::parse(s).map_err(|e| ConfigError::Scope(s.to_string(), e)))
                    .collect::<Result<_, _>>()?;
                Ok(Root { key: *key, scopes })
            })
            .collect::<Result<_, _>>()?;
        Ok(Config {
            aud: aud.to_owned(),
            roots,
        })
    }
}

/// Why a request was refused, each under the step that refuses it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Why {
    Request(RequestError),
    Audience,
    Body,
    Action,
    Time,
    Grant(GrantError),
    NotARoot,
    Agent,
    GrantAudience,
    Window,
    Containment,
    Covering,
    GrantRevoked,
    PrincipalRevoked,
    AgentRevoked,
    Replay,
    /// The seen store failed, with what it said.
    SeenStore(String),
}

impl Why {
    pub fn step(&self) -> u8 {
        match self {
            Why::Request(_) => 1,
            Why::Audience | Why::Body | Why::Action => 2,
            Why::Time => 3,
            Why::Grant(_) => 4,
            Why::NotARoot | Why::Agent | Why::GrantAudience => 5,
            Why::Window => 6,
            Why::Containment => 7,
            Why::Covering => 8,
            Why::GrantRevoked | Why::PrincipalRevoked | Why::AgentRevoked => 9,
            Why::Replay | Why::SeenStore(_) => 10,
        }
    }
}

impl fmt::Display for Why {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Why::Request(e) => write!(f, "{e}"),
            Why::Audience => write!(f, "request is for another audience"),
            Why::Body => write!(f, "payload does not match the request's body"),
            Why::Action => write!(f, "request's action is not the payload's"),
            Why::Time => write!(f, "request time is outside the window"),
            Why::Grant(e) => write!(f, "{e}"),
            Why::NotARoot => write!(f, "grant issuer is not a root"),
            Why::Agent => write!(f, "grant is for another agent"),
            Why::GrantAudience => write!(f, "grant does not name this audience"),
            Why::Window => write!(f, "grant is not in force"),
            Why::Containment => write!(f, "grant reaches past its root's scopes"),
            Why::Covering => write!(f, "no grant scope covers the action"),
            Why::GrantRevoked => write!(f, "grant is revoked"),
            Why::PrincipalRevoked => write!(f, "principal's key is revoked"),
            Why::AgentRevoked => write!(f, "agent's key is revoked"),
            Why::Replay => write!(f, "request was already allowed"),
            Why::SeenStore(e) => write!(f, "seen store: {e}"),
        }
    }
}

/// The first check a request failed. `step` is always `why.step()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub step: u8,
    pub why: Why,
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "step {}: {}", self.step, self.why)
    }
}

impl std::error::Error for Refused {}

impl From<Why> for Refused {
    fn from(why: Why) -> Refused {
        Refused {
            step: why.step(),
            why,
        }
    }
}

/// A request that passed steps 1-8. Made only by [`check`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    principal: PublicKey,
    agent: PublicKey,
    action: Action,
    grant_hash: [u8; 32],
    id: [u8; 16],
    time: u64,
}

impl Checked {
    /// The root whose grant this is.
    pub fn principal(&self) -> &PublicKey {
        &self.principal
    }

    pub fn agent(&self) -> &PublicKey {
        &self.agent
    }

    pub fn action(&self) -> &Action {
        &self.action
    }

    /// The grant's name: SHA-256 of its exact bytes.
    pub fn grant_hash(&self) -> &[u8; 32] {
        &self.grant_hash
    }

    pub fn id(&self) -> &[u8; 16] {
        &self.id
    }

    pub fn time(&self) -> u64 {
        self.time
    }
}

/// Steps 1-8 of `docs/delegation.md` §4, refusing at the first that fails.
/// `expected_action` is what the service's adapter derived from `payload`.
pub fn check(
    request: &[u8],
    payload: &[u8],
    expected_action: &Action,
    config: &Config,
    now: u64,
) -> Result<Checked, Refused> {
    let r = Request::parse(request).map_err(Why::Request)?;

    if r.aud() != config.aud {
        return Err(Why::Audience.into());
    }
    if r.body()[..] != Sha256::digest(payload)[..] {
        return Err(Why::Body.into());
    }
    if r.action() != expected_action {
        return Err(Why::Action.into());
    }

    if r.time() < now.saturating_sub(MAX_AGE) || r.time() > now.saturating_add(SKEW) {
        return Err(Why::Time.into());
    }

    let g = Grant::parse(r.grant()).map_err(Why::Grant)?;

    let root = config
        .roots
        .iter()
        .find(|root| root.key == *g.issuer())
        .ok_or(Why::NotARoot)?;
    if g.agent() != r.agent() {
        return Err(Why::Agent.into());
    }
    if !g.aud().contains(&config.aud) {
        return Err(Why::GrantAudience.into());
    }

    if g.nbf() > now.saturating_add(SKEW) || now >= g.exp() {
        return Err(Why::Window.into());
    }

    let contained = |s: &Scope| root.scopes.iter().any(|r| r.contains(s));
    if !g.scopes().iter().all(contained) {
        return Err(Why::Containment.into());
    }

    if !g.scopes().iter().any(|s| s.covers(r.action())) {
        return Err(Why::Covering.into());
    }

    Ok(Checked {
        principal: *g.issuer(),
        agent: *r.agent(),
        action: r.action().clone(),
        grant_hash: g.name(),
        id: *r.id(),
        time: r.time(),
    })
}
