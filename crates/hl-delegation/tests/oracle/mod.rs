//! A reference checker for steps 1-10 of `docs/design-v1.md` §4, written
//! from that document and `docs/delegation.md` alone: it uses
//! hl-identity's codec and `verify_domain`, and none of hl-delegation, so
//! that `verify` and this checker agreeing is evidence rather than one
//! implementation compared with itself. Containment is decided by
//! enumerating actions (§7 I1), not by §3.3's rules, which `check` uses:
//! for each pair of scopes compared, a universe built from those two.

#![allow(dead_code)]

pub mod gen;

use hl_identity::cbor::{self, Value};
use hl_identity::keys::verify_domain;
use sha2::{Digest, Sha256};

pub const REQUEST_DOMAIN: &str = "hl-delegation/request/v1";
pub const GRANT_DOMAIN: &str = "hl-delegation/grant/v1";

#[derive(Debug, Clone)]
pub struct Root {
    pub key: [u8; 32],
    pub scopes: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub aud: String,
    pub roots: Vec<Root>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allowed {
    pub principal: [u8; 32],
    pub agent: [u8; 32],
    pub action: String,
    pub grant_hash: [u8; 32],
    pub id: [u8; 16],
    pub time: u64,
}

/// Allowed, or the step (1 to 10) that refused.
pub type Outcome = Result<Allowed, u8>;

/// What step 9 refuses: grants by name, keys by fingerprint, each a
/// SHA-256.
#[derive(Debug, Clone, Default)]
pub struct Revoked {
    pub grants: Vec<[u8; 32]>,
    pub keys: Vec<[u8; 32]>,
}

/// §6's store, kept as every insert it ever recorded, in order. What it
/// has pruned is worked out from that history each time.
#[derive(Debug, Clone, Default)]
pub struct Seen(Vec<Record>);

#[derive(Debug, Clone)]
struct Record {
    agent: [u8; 32],
    id: [u8; 16],
    time: u64,
    now: u64,
}

/// The two errors `Seen::insert` answers, for §6's checks 2 and 3.
pub const BELOW_MARK: &str = "at or before a pruned request's time";
pub const OWN_PRUNE: &str = "at or before what this insert would prune";

impl Seen {
    /// Whether the `i`th record went at any insert after it.
    fn pruned(&self, i: usize) -> bool {
        let gone_after = self.0[i].time.saturating_add(600 + 120 + 300);
        self.0[i + 1..].iter().any(|later| later.now > gone_after)
    }

    fn pruned_through(&self, time: u64) -> bool {
        (0..self.0.len()).any(|i| self.pruned(i) && time <= self.0[i].time)
    }

    /// Whether (`agent`, `id`) was absent and is now recorded.
    pub fn insert(
        &mut self,
        agent: [u8; 32],
        id: [u8; 16],
        time: u64,
        now: u64,
    ) -> Result<bool, &'static str> {
        let same = |r: &Record| (r.agent, r.id) == (agent, id);
        if (0..self.0.len()).any(|i| same(&self.0[i]) && !self.pruned(i)) {
            return Ok(false);
        }
        if self.pruned_through(time) {
            return Err(BELOW_MARK);
        }
        // With this insert in the history, what it prunes itself counts
        // beside what earlier ones did.
        let mut next = self.clone();
        next.0.push(Record {
            agent,
            id,
            time,
            now,
        });
        if next.pruned_through(time) {
            return Err(OWN_PRUNE);
        }
        *self = next;
        Ok(true)
    }
}

/// All ten steps, against a store that lasts from one request to the next.
pub fn verify(
    request: &[u8],
    payload: &[u8],
    expected_action: &str,
    config: &Config,
    revoked: &Revoked,
    now: u64,
    seen: &mut Seen,
) -> Outcome {
    let ok = check(request, payload, expected_action, config, now)?;
    let listed = |key: &[u8; 32]| revoked.keys.contains(&Sha256::digest(key).into());
    if revoked.grants.contains(&ok.grant_hash) || listed(&ok.principal) || listed(&ok.agent) {
        return Err(9);
    }
    match seen.insert(ok.agent, ok.id, ok.time, now) {
        Ok(true) => Ok(ok),
        Ok(false) | Err(_) => Err(10),
    }
}

/// Steps 1-8.
pub fn check(
    request: &[u8],
    payload: &[u8],
    expected_action: &str,
    config: &Config,
    now: u64,
) -> Outcome {
    let r = request_fields(request).ok_or(1u8)?;

    if r.aud != config.aud
        || r.body[..] != Sha256::digest(payload)[..]
        || r.action != expected_action
    {
        return Err(2);
    }

    if r.time < now.saturating_sub(600) || r.time > now.saturating_add(120) {
        return Err(3);
    }

    let g = grant_fields(&r.grant).ok_or(4u8)?;

    let root = config.roots.iter().find(|root| root.key == g.issuer);
    let Some(root) = root.filter(|_| g.agent == r.agent && g.aud.contains(&config.aud)) else {
        return Err(5);
    };

    if g.nbf > now.saturating_add(120) || now >= g.exp {
        return Err(6);
    }

    let root_scopes: Vec<Scope> = root
        .scopes
        .iter()
        .map(|s| scope(s, true).unwrap())
        .collect();
    if !g
        .scopes
        .iter()
        .all(|inner| root_scopes.iter().any(|outer| contains(outer, inner)))
    {
        return Err(7);
    }

    let action = scope(&r.action, false).unwrap();
    if !g.scopes.iter().any(|s| covers(s, &action)) {
        return Err(8);
    }

    Ok(Allowed {
        principal: g.issuer,
        agent: r.agent,
        action: r.action,
        grant_hash: Sha256::digest(&r.grant).into(),
        id: r.id,
        time: r.time,
    })
}

struct Request {
    agent: [u8; 32],
    aud: String,
    action: String,
    body: [u8; 32],
    time: u64,
    id: [u8; 16],
    grant: Vec<u8>,
}

fn request_fields(bytes: &[u8]) -> Option<Request> {
    if bytes.len() > 5120 {
        return None;
    }
    let (map, signed, sig) = signed_map(
        bytes,
        &["agent", "aud", "action", "body", "time", "id", "grant"],
    )?;
    let agent = fixed::<32>(map.get("agent")?)?;
    let aud = text(map.get("aud")?).filter(|a| audience(a))?;
    let action = text(map.get("action")?).filter(|a| scope(a, false).is_some())?;
    let body = fixed::<32>(map.get("body")?)?;
    let time = uint(map.get("time")?)?;
    let id = fixed::<16>(map.get("id")?)?;
    let Value::Bytes(grant) = map.get("grant")? else {
        return None;
    };
    verify_domain(&agent, REQUEST_DOMAIN, &signed, &sig).ok()?;
    Some(Request {
        agent,
        aud,
        action,
        body,
        time,
        id,
        grant: grant.clone(),
    })
}

struct Grant {
    issuer: [u8; 32],
    agent: [u8; 32],
    aud: Vec<String>,
    scopes: Vec<Scope>,
    nbf: u64,
    exp: u64,
}

fn grant_fields(bytes: &[u8]) -> Option<Grant> {
    if bytes.len() > 4096 {
        return None;
    }
    let (map, signed, sig) =
        signed_map(bytes, &["issuer", "agent", "aud", "scopes", "nbf", "exp"])?;
    let issuer = fixed::<32>(map.get("issuer")?)?;
    let agent = fixed::<32>(map.get("agent")?)?;
    let aud = texts(map.get("aud")?, 4)?;
    let scope_texts = texts(map.get("scopes")?, 8)?;
    let nbf = uint(map.get("nbf")?)?;
    let exp = uint(map.get("exp")?)?;
    if !aud.iter().all(|a| audience(a)) || nbf >= exp || exp - nbf > 604800 || agent == issuer {
        return None;
    }
    let scopes = scope_texts
        .iter()
        .map(|s| scope(s, true))
        .collect::<Option<Vec<_>>>()?;
    verify_domain(&issuer, GRANT_DOMAIN, &signed, &sig).ok()?;
    Some(Grant {
        issuer,
        agent,
        aud,
        scopes,
        nbf,
        exp,
    })
}

/// A canonical map with `v` = 1, a 64-byte `sig`, and no key outside
/// `fields`; returns it with the bytes `sig` covers.
fn signed_map(bytes: &[u8], fields: &[&str]) -> Option<(Value, Vec<u8>, [u8; 64])> {
    let map = cbor::decode_canonical(bytes).ok()?;
    let Value::Map(entries) = &map else {
        return None;
    };
    let known = |k: &Value| matches!(k, Value::Text(t) if t == "v" || t == "sig" || fields.contains(&t.as_str()));
    if !entries.iter().all(|(k, _)| known(k)) || uint(map.get("v")?)? != 1 {
        return None;
    }
    let sig = fixed::<64>(map.get("sig")?)?;
    let signed = cbor::encode(&map.without("sig"));
    Some((map, signed, sig))
}

fn fixed<const N: usize>(v: &Value) -> Option<[u8; N]> {
    match v {
        Value::Bytes(b) => b.as_slice().try_into().ok(),
        _ => None,
    }
}

fn uint(v: &Value) -> Option<u64> {
    match v {
        Value::Uint(n) => Some(*n),
        _ => None,
    }
}

fn text(v: &Value) -> Option<String> {
    match v {
        Value::Text(t) => Some(t.clone()),
        _ => None,
    }
}

/// 1 to `max` text entries, strictly increasing by their UTF-8 bytes.
fn texts(v: &Value, max: usize) -> Option<Vec<String>> {
    let Value::Array(items) = v else {
        return None;
    };
    let out = items.iter().map(text).collect::<Option<Vec<_>>>()?;
    let sorted = out.windows(2).all(|w| w[0].as_bytes() < w[1].as_bytes());
    (!out.is_empty() && out.len() <= max && sorted).then_some(out)
}

fn audience(a: &str) -> bool {
    (1..=128).contains(&a.len())
        && a.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

#[derive(Debug, Clone, PartialEq)]
pub enum Resource {
    Any,
    Literal(String),
    Prefix(String),
}

#[derive(Debug, Clone)]
pub struct Scope {
    service: Option<String>,
    action: Option<String>,
    resource: Resource,
}

/// §3.1. `pattern` admits a grant's wildcards; without it, a concrete
/// action. `None` is `*` in a segment.
pub fn scope(s: &str, pattern: bool) -> Option<Scope> {
    let mut parts = s.splitn(3, ':');
    let (svc, act, res) = (parts.next()?, parts.next()?, parts.next()?);
    let lower = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
    let wild = |p: &str| pattern && p == "*";

    let service = if wild(svc) {
        None
    } else if (1..=32).contains(&svc.len()) && svc.bytes().all(lower) {
        Some(svc.to_string())
    } else {
        return None;
    };
    let action = if wild(act) {
        None
    } else if act.len() <= 64
        && act
            .split('.')
            .all(|p| !p.is_empty() && p.bytes().all(lower))
    {
        Some(act.to_string())
    } else {
        return None;
    };
    let resource = if wild(res) {
        Resource::Any
    } else if let Some(p) = res.strip_suffix("/*").filter(|_| pattern) {
        Resource::Prefix(literal(p).filter(|_| res.len() <= 256)?.to_string())
    } else {
        Resource::Literal(literal(res)?.to_string())
    };
    Some(Scope {
        service,
        action,
        resource,
    })
}

fn literal(r: &str) -> Option<&str> {
    let printable = r.bytes().all(|b| (0x21..=0x7e).contains(&b) && b != b'*');
    let segments = r.split('/').all(|s| !s.is_empty() && s != "." && s != "..");
    ((1..=256).contains(&r.len()) && printable && segments).then_some(r)
}

/// §3.2, for a concrete `action` (whose segments are all `Some`, and
/// resource a literal).
fn covers(scope: &Scope, action: &Scope) -> bool {
    let Resource::Literal(res) = &action.resource else {
        unreachable!("a concrete action's resource is a literal")
    };
    (scope.service.is_none() || scope.service == action.service)
        && (scope.action.is_none() || scope.action == action.action)
        && match &scope.resource {
            Resource::Any => true,
            Resource::Literal(l) => l == res,
            Resource::Prefix(p) => res.len() > p.len() + 1 && res.starts_with(&format!("{p}/")),
        }
}

/// Whether every action `inner` covers, `outer` covers, over a universe
/// that holds a witness for every way the two can differ: each literal;
/// each prefix pattern's `p`, `p` with either of two segments added, and
/// `p` with a character added (a sibling); and two names neither scope
/// mentions. Witnesses come in pairs where an outer literal could match
/// one of them.
pub fn contains(outer: &Scope, inner: &Scope) -> bool {
    let names = |a: &Option<String>, b: &Option<String>| {
        let mut v = vec!["zz0".to_string(), "zz1".to_string()];
        v.extend(a.iter().chain(b.iter()).cloned());
        v
    };
    let mut resources = vec!["zz0".to_string(), "zz1".to_string()];
    for r in [&outer.resource, &inner.resource] {
        match r {
            Resource::Any => {}
            Resource::Literal(l) => resources.push(l.clone()),
            Resource::Prefix(p) => {
                resources.extend([
                    p.clone(),
                    format!("{p}/x"),
                    format!("{p}/y"),
                    format!("{p}x"),
                ]);
            }
        }
    }
    for service in names(&outer.service, &inner.service) {
        for action in names(&outer.action, &inner.action) {
            for res in &resources {
                let a = Scope {
                    service: Some(service.clone()),
                    action: Some(action.clone()),
                    resource: Resource::Literal(res.clone()),
                };
                if covers(inner, &a) && !covers(outer, &a) {
                    return false;
                }
            }
        }
    }
    true
}
