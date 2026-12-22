//! Requests (`docs/delegation.md` §2.2): an agent's signed ask to perform
//! one concrete action under a grant it carries.

use std::fmt;

use hl_identity::cbor::{self, Value};
use hl_identity::keys::DELEGATION_REQUEST_DOMAIN;
use hl_identity::{AgentKey, Error, PublicKey, SignedMap};
use sha2::{Digest, Sha256};

use crate::grant::audience_ok;
use crate::scope::{Action, ScopeError};

/// Checked on the raw bytes, before decoding.
pub(crate) const REQUEST_MAX_BYTES: usize = 5120;

/// Every key of the field table, `sig` and `v` included; a request with
/// any other key is refused.
pub const FIELDS: [&str; 9] = [
    "action", "agent", "aud", "body", "grant", "id", "sig", "time", "v",
];

/// Why a request was refused: the first check it failed, in the order of
/// `docs/delegation.md` §2.2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestError {
    TooLarge,
    /// Not a canonical map with `v` = 1 and a 64-byte `sig`.
    Open(Error),
    /// A key outside the table, text or not.
    UnknownKey,
    Missing(&'static str),
    /// The wrong type, or a byte string of the wrong width.
    Bad(&'static str),
    /// `aud` outside the audience grammar.
    Audience,
    /// `action` is not a concrete action.
    Action(ScopeError),
    /// Not signed by `agent` under the request domain.
    Signature(Error),
}

impl fmt::Display for RequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RequestError::TooLarge => write!(f, "request over {REQUEST_MAX_BYTES} bytes"),
            RequestError::Open(e) => write!(f, "request does not open: {e}"),
            RequestError::UnknownKey => write!(f, "request has a key outside its table"),
            RequestError::Missing(k) => write!(f, "request lacks `{k}`"),
            RequestError::Bad(k) => write!(f, "request `{k}` has the wrong type or width"),
            RequestError::Audience => write!(f, "request `aud` is not an audience id"),
            RequestError::Action(e) => write!(f, "request action: {e}"),
            RequestError::Signature(e) => write!(f, "request signature: {e}"),
        }
    }
}

impl std::error::Error for RequestError {}

/// A request that parsed and verified by its own `agent`: nothing more.
/// Its grant is still bytes; [`crate::check::check`] does the rest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    agent: PublicKey,
    aud: String,
    action: Action,
    body: [u8; 32],
    time: u64,
    id: [u8; 16],
    grant: Vec<u8>,
    bytes: Vec<u8>,
}

fn field<'a>(env: &'a SignedMap, k: &'static str) -> Result<&'a Value, RequestError> {
    env.get(k).ok_or(RequestError::Missing(k))
}

fn fixed<const N: usize>(env: &SignedMap, k: &'static str) -> Result<[u8; N], RequestError> {
    match field(env, k)? {
        Value::Bytes(b) => b.as_slice().try_into().map_err(|_| RequestError::Bad(k)),
        _ => Err(RequestError::Bad(k)),
    }
}

fn text<'a>(env: &'a SignedMap, k: &'static str) -> Result<&'a str, RequestError> {
    match field(env, k)? {
        Value::Text(t) => Ok(t),
        _ => Err(RequestError::Bad(k)),
    }
}

impl Request {
    /// Sign a request for `payload`, carrying `grant`'s exact bytes.
    /// Refuses what [`Request::parse`] would refuse of its own fields;
    /// the grant is the verifier's to judge.
    pub fn sign(
        agent: &AgentKey,
        aud: &str,
        action: &Action,
        payload: &[u8],
        time: u64,
        id: [u8; 16],
        grant: &[u8],
    ) -> Result<Request, RequestError> {
        if !audience_ok(aud) {
            return Err(RequestError::Audience);
        }
        let body: [u8; 32] = Sha256::digest(payload).into();
        let unsigned = cbor::map(vec![
            ("agent", Some(Value::Bytes(agent.public().to_vec()))),
            ("aud", Some(Value::Text(aud.to_owned()))),
            ("action", Some(Value::Text(action.to_string()))),
            ("body", Some(Value::Bytes(body.to_vec()))),
            ("time", Some(Value::Uint(time))),
            ("id", Some(Value::Bytes(id.to_vec()))),
            ("grant", Some(Value::Bytes(grant.to_vec()))),
            ("v", Some(Value::Uint(1))),
        ]);
        let bytes = agent
            .seal_delegation_request(unsigned)
            .expect("an unsigned map");
        if bytes.len() > REQUEST_MAX_BYTES {
            return Err(RequestError::TooLarge);
        }
        Ok(Request {
            agent: agent.public(),
            aud: aud.to_owned(),
            action: action.clone(),
            body,
            time,
            id,
            grant: grant.to_vec(),
            bytes,
        })
    }

    pub fn parse(bytes: &[u8]) -> Result<Request, RequestError> {
        if bytes.len() > REQUEST_MAX_BYTES {
            return Err(RequestError::TooLarge);
        }
        let env = SignedMap::open(bytes).map_err(RequestError::Open)?;
        if !env
            .keys()
            .all(|k| matches!(k, Value::Text(t) if FIELDS.contains(&t.as_str())))
        {
            return Err(RequestError::UnknownKey);
        }
        let agent = fixed(&env, "agent")?;
        let aud = text(&env, "aud")?;
        if !audience_ok(aud) {
            return Err(RequestError::Audience);
        }
        let action = Action::parse(text(&env, "action")?).map_err(RequestError::Action)?;
        let body = fixed(&env, "body")?;
        let time = match field(&env, "time")? {
            Value::Uint(n) => *n,
            _ => return Err(RequestError::Bad("time")),
        };
        let id = fixed(&env, "id")?;
        let Value::Bytes(grant) = field(&env, "grant")? else {
            return Err(RequestError::Bad("grant"));
        };
        env.verify(&agent, DELEGATION_REQUEST_DOMAIN)
            .map_err(RequestError::Signature)?;
        Ok(Request {
            agent,
            aud: aud.to_owned(),
            action,
            body,
            time,
            id,
            grant: grant.clone(),
            bytes: bytes.to_vec(),
        })
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn agent(&self) -> &PublicKey {
        &self.agent
    }

    pub fn aud(&self) -> &str {
        &self.aud
    }

    pub fn action(&self) -> &Action {
        &self.action
    }

    /// SHA-256 of the payload the agent signed for.
    pub fn body(&self) -> &[u8; 32] {
        &self.body
    }

    pub fn time(&self) -> u64 {
        self.time
    }

    pub fn id(&self) -> &[u8; 16] {
        &self.id
    }

    /// The grant's exact bytes, unparsed.
    pub fn grant(&self) -> &[u8] {
        &self.grant
    }
}
