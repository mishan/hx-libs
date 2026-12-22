//! Verification (`docs/delegation.md` §4): [`check`]'s steps 1-8, then
//! revocation and replay. [`verify`] is the only way to an [`Allowed`].

use std::collections::HashSet;

use hl_identity::{Fingerprint, PublicKey};

use crate::check::{check, Config, Refused, Why};
use crate::scope::Action;
use crate::seen::SeenStore;

/// What step 9 refuses. There is no default: a verifier with nothing
/// revoked says so.
#[derive(Debug, Clone)]
pub struct Revoked {
    grants: HashSet<[u8; 32]>,
    keys: HashSet<Fingerprint>,
}

impl Revoked {
    /// `grants` by name (SHA-256 of their exact bytes), and `keys`, of
    /// principals or agents, by fingerprint.
    pub fn new(
        grants: impl IntoIterator<Item = [u8; 32]>,
        keys: impl IntoIterator<Item = Fingerprint>,
    ) -> Revoked {
        Revoked {
            grants: grants.into_iter().collect(),
            keys: keys.into_iter().collect(),
        }
    }
}

/// A request that passed every step and is recorded as seen. Made only by
/// [`verify`]:
///
/// ```compile_fail,E0451
/// fn forge(a: hl_delegation::verify::Allowed) -> hl_delegation::verify::Allowed {
///     hl_delegation::verify::Allowed { grant_hash: [0; 32], ..a }
/// }
/// ```
///
/// Dropping one unread warns, even past a `?`:
///
/// ```
/// # #![deny(unused_must_use)]
/// # use hl_delegation::{check::Refused, verify::Allowed};
/// fn act(answer: Result<Allowed, Refused>) -> Result<(), Refused> {
///     let _allowed = answer?;
///     Ok(())
/// }
/// ```
/// ```compile_fail
/// # #![deny(unused_must_use)]
/// # use hl_delegation::{check::Refused, verify::Allowed};
/// fn act(answer: Result<Allowed, Refused>) -> Result<(), Refused> {
///     answer?;
///     Ok(())
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "it names who authorized what"]
pub struct Allowed {
    principal: PublicKey,
    agent: PublicKey,
    action: Action,
    grant_hash: [u8; 32],
}

impl Allowed {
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
}

/// Every step of `docs/delegation.md` §4, refusing at the first that
/// fails. `expected_action` is what the service's adapter derived from
/// `payload`. An allow is recorded in `seen`, so the same request is
/// refused from then on. A refusal leaves `seen` unchanged, unless the
/// store itself failed while writing (see [`SeenStore`]).
pub fn verify(
    request: &[u8],
    payload: &[u8],
    expected_action: &Action,
    config: &Config,
    revoked: &Revoked,
    now: u64,
    seen: &mut impl SeenStore,
) -> Result<Allowed, Refused> {
    let c = check(request, payload, expected_action, config, now)?;

    if revoked.grants.contains(c.grant_hash()) {
        return Err(Why::GrantRevoked.into());
    }
    if revoked.keys.contains(&Fingerprint::of(c.principal())) {
        return Err(Why::PrincipalRevoked.into());
    }
    if revoked.keys.contains(&Fingerprint::of(c.agent())) {
        return Err(Why::AgentRevoked.into());
    }

    match seen.insert_if_absent(c.agent(), c.id(), c.time(), now) {
        Ok(true) => Ok(Allowed {
            principal: *c.principal(),
            agent: *c.agent(),
            action: c.action().clone(),
            grant_hash: *c.grant_hash(),
        }),
        Ok(false) => Err(Why::Replay.into()),
        Err(e) => Err(Why::SeenStore(e.to_string()).into()),
    }
}
