//! Requests, grants and configs whose fields are drawn independently,
//! each mostly valid and sometimes not, with values at every bound of
//! `docs/design-v1.md` §2 and §4. Everything is signed here with raw
//! Ed25519, so no case depends on hl-delegation's signers.

use ed25519_dalek::{Signer, SigningKey};
use hl_identity::cbor::{self, Value};
use hl_identity::Fingerprint;
use sha2::{Digest, Sha256};

use crate::near::{audience_misses, misses};

use super::{Config, Revoked, Root, GRANT_DOMAIN, REQUEST_DOMAIN};

/// SplitMix64: a fixed seed gives the same cases on every run.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed)
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    pub fn pick<T: Clone>(&mut self, xs: &[T]) -> T {
        xs[self.below(xs.len())].clone()
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }

    pub fn shuffle<T>(&mut self, xs: &mut [T]) {
        for i in (1..xs.len()).rev() {
            xs.swap(i, self.below(i + 1));
        }
    }
}

#[derive(Clone)]
pub struct Case {
    pub request: Vec<u8>,
    pub payload: Vec<u8>,
    pub expected_action: String,
    pub config: Config,
    pub now: u64,
}

pub fn identity(i: u8) -> SigningKey {
    SigningKey::from_bytes(&[0x10 + i; 32])
}

pub fn agent(i: u8) -> SigningKey {
    SigningKey::from_bytes(&[0x20 + i; 32])
}

fn public(k: &SigningKey) -> [u8; 32] {
    k.verifying_key().to_bytes()
}

/// A point of small order: it decodes, and `verify_domain` must refuse it.
const WEAK_KEY: [u8; 32] = [0; 32];

pub fn audience() -> String {
    format!("build.{}", Fingerprint::of(&[0x77; 32]))
}

/// Root scopes, and the shared pool of nested resources grant scopes and
/// actions are drawn from, so containment and covering go both ways.
pub const ROOT_SCOPES: &[&str] = &[
    "*:*:*",
    "*:*:*",
    "build:*:*",
    "build:*:*",
    "build:run:acme/*",
    "build:run:acme/*",
    "*:*:acme/repo/*",
    "git:push:acme/repo",
    // A literal beside the grant pool's `build:run:acme/repo/*`, which it
    // does not contain.
    "build:run:acme/repo",
];
const GRANT_SCOPES: &[&str] = &[
    "build:run:acme/repo/*",
    "build:run:acme/repo/*",
    "build:run:acme/repo/*",
    "build:*:*",
    // From here, eight distinct scopes for a grant with eight.
    "*:*:*",
    "build:run:*",
    "build:run:acme/*",
    "build:run:acme/repo",
    "*:run:acme/repo/*",
    "build:run.fast:acme/repo/main",
    "git:push:acme/repo",
    "git:*:acme-evil/*",
    "build:run:acme-evil",
];
const BAD_SCOPES: &[&str] = &[
    "build:run:acme/../x",
    "build:run:/*",
    "Build:run:x",
    "build:pr.*:x",
    "build:run:acme//x",
    "build:run:acme/",
    "build:run:a*b",
    "build:run",
    "build::x",
];
const ACTIONS: &[&str] = &[
    "build:run:acme/repo/main",
    "build:run:acme/repo/main",
    "build:run:acme/repo/main",
    "build:run:acme/repo/x",
    "build:run:acme/repo/main",
    "build:run:acme/repo/main",
    "build:run:acme/x",
    "build:run:acme/repo",
    "build:run:acme",
    "build:run:acme-evil",
    "build:run:acme-evil/x",
    "build:run.fast:acme/repo/main",
    "git:push:acme/repo",
    "git:push:acme/repo/x:y",
];
const BAD_ACTIONS: &[&str] = &[
    "build:run:*",
    "build:*:x",
    "*:run:x",
    "build:run:acme/*",
    "build:run:./x",
    "build:run:acme/.",
    "build:run:",
    "a:b",
];

/// A grant scope with one part at its longest (`over` = 0) or one byte
/// past it (`over` = 1).
fn long_scope(rng: &mut Rng, over: usize) -> String {
    match rng.below(4) {
        0 => format!("{}:run:*", "s".repeat(32 + over)),
        1 => format!("build:{}:*", "a".repeat(64 + over)),
        2 => format!("build:run:{}", "r".repeat(256 + over)),
        _ => format!("build:run:{}/*", "r".repeat(254 + over)),
    }
}

fn text(s: &str) -> Value {
    Value::Text(s.to_string())
}

fn texts(xs: &[String]) -> Value {
    Value::Array(xs.iter().map(|s| text(s)).collect())
}

/// Sign the map under `domain`, as hl-identity signs: over
/// `domain || 0x00 || map`, `sig` added after.
pub fn seal(mut entries: Vec<(Value, Value)>, key: &SigningKey, domain: &str) -> Vec<u8> {
    let mut msg = domain.as_bytes().to_vec();
    msg.push(0);
    msg.extend(cbor::encode(&Value::Map(entries.clone())));
    let sig = key.sign(&msg).to_bytes();
    entries.push((text("sig"), Value::Bytes(sig.to_vec())));
    cbor::encode(&Value::Map(entries))
}

/// Field defects applied before signing, so that only the fields are
/// wrong: each entry by itself removed, given another type, or changed in
/// place (a byte string one byte wider); then perhaps a key added.
fn defect_fields(d: &mut Draw, entries: &mut Vec<(Value, Value)>) {
    for i in (0..entries.len()).rev() {
        if !d.bad() {
            continue;
        }
        let v = &mut entries[i].1;
        match (d.rng.below(3), v) {
            (0, _) => {
                entries.remove(i);
            }
            (1, v @ Value::Text(_)) => *v = Value::Uint(0),
            (1, v) => *v = text("x"),
            (_, Value::Bytes(b)) => b.push(0),
            (_, Value::Uint(n)) => *n ^= 1,
            (_, Value::Text(t)) => t.push('a'),
            (_, v) => *v = text("x"),
        }
    }
    if d.bad() {
        match d.rng.below(3) {
            0 => entries.push((text(d.rng.pick(&["x", "Agent", "sigs"])), Value::Uint(0))),
            1 => entries.push((Value::Uint(0), Value::Uint(0))),
            _ => {
                if let Some(v) = entries.iter_mut().find(|(k, _)| *k == text("v")) {
                    v.1 = Value::Uint(d.rng.pick(&[0, 2]));
                }
            }
        }
    }
}

/// Defects in the sealed bytes: `sig`'s shape, canonical form, size.
fn defect_bytes(rng: &mut Rng, bytes: &mut Vec<u8>, bound: usize) {
    match rng.below(4) {
        0 => bytes.push(0),
        1 => *bytes = cbor::encode(&Value::Array(vec![])),
        2 => {
            let Value::Map(mut entries) = cbor::decode_canonical(bytes).unwrap() else {
                unreachable!()
            };
            let sig = entries.iter_mut().find(|(k, _)| *k == text("sig")).unwrap();
            sig.1 = Value::Bytes(vec![0; 63]);
            *bytes = cbor::encode(&Value::Map(entries));
        }
        _ => bytes.resize(bound + 1, 0),
    }
}

/// Each field draws a defect with probability 1 in `odds`, independently.
struct Draw<'a> {
    rng: &'a mut Rng,
    odds: usize,
}

impl Draw<'_> {
    fn bad(&mut self) -> bool {
        self.rng.below(self.odds) == 0
    }
}

pub fn case(rng: &mut Rng) -> Case {
    // Three cases in five are drawn with almost no defects, so that a
    // fair share is allowed; one with rare ones and one with frequent.
    let odds = [10_000, 10_000, 10_000, 100, 8][rng.below(5)];
    let d = &mut Draw { rng, odds };
    let aud = audience();

    // The clock's ends, and the grant's agent, aud, scopes, window and
    // encoding, are drawn at their own rates in every case, so that their steps
    // and saturation are reached often.
    let now = if d.rng.below(15) == 0 {
        d.rng.pick(&[100, u64::MAX - 60])
    } else {
        1_800_000_000
    };

    let mut keys = [0u8, 1, 2];
    let first = d.rng.below(3);
    keys.swap(0, first);
    let roots: Vec<Root> = keys[..1 + d.rng.below(2)]
        .iter()
        .map(|&i| Root {
            key: public(&identity(i)),
            scopes: (0..1 + d.rng.below(3))
                .map(|_| d.rng.pick(ROOT_SCOPES).to_string())
                .collect(),
        })
        .collect();
    let issuer_i = if d.bad() { (keys[0] + 1) % 3 } else { keys[0] };
    let issuer = if d.bad() {
        WEAK_KEY
    } else {
        public(&identity(issuer_i))
    };

    let agent_key = agent(0);
    let grant_agent = if d.rng.below(25) == 0 {
        d.rng.pick(&[public(&agent(1)), issuer])
    } else {
        public(&agent_key)
    };

    let mut grant_aud = vec![aud.clone()];
    match d.rng.below(6) {
        0 => grant_aud.push("other.x".to_string()),
        1 => grant_aud.extend(["a".repeat(128), "b".into(), "c".into()]),
        _ => {}
    }
    if d.rng.below(25) == 0 {
        grant_aud = match d.rng.below(5) {
            0 => vec!["other.x".to_string()],
            1 => vec![],
            2 => (0..5).map(|i| format!("a{i}")).collect(),
            3 => vec![aud.clone(), "a".repeat(129)],
            _ => vec![aud.clone(), aud.clone()],
        };
    }
    grant_aud.sort();

    let count = if d.rng.below(20) == 0 {
        8
    } else {
        1 + d.rng.below(2)
    };
    let mut scopes: Vec<String> = (0..count)
        .map(|i| match count {
            8 => GRANT_SCOPES[i + 4].to_string(),
            _ if d.rng.below(30) == 0 => long_scope(d.rng, 0),
            // Half the time the pool's first scope, which most roots
            // contain and which covers the commonest action.
            _ if d.rng.below(2) == 0 => GRANT_SCOPES[0].to_string(),
            _ => d.rng.pick(GRANT_SCOPES).to_string(),
        })
        .collect();
    scopes.sort();
    scopes.dedup();
    if d.rng.below(25) == 0 {
        match d.rng.below(5) {
            0 => scopes.push(d.rng.pick(BAD_SCOPES).to_string()),
            4 => scopes.push(long_scope(d.rng, 1)),
            1 => scopes = vec![],
            2 => scopes = (0..9).map(|i| format!("build:run:r{i}")).collect(),
            _ => scopes.insert(0, "zz:run:x".to_string()),
        }
    }

    let nbf = if d.rng.below(10) == 0 {
        now.saturating_add(d.rng.pick(&[120, 121]))
    } else {
        now.saturating_sub(d.rng.pick(&[0, 3600, 86400]))
    };
    let exp = if d.rng.below(10) == 0 {
        d.rng
            .pick(&[nbf, nbf.saturating_add(604801), now, now.saturating_add(1)])
    } else {
        nbf.saturating_add(d.rng.pick(&[90000, 604800]))
    };

    let mut grant_entries = vec![
        (text("issuer"), Value::Bytes(issuer.to_vec())),
        (text("agent"), Value::Bytes(grant_agent.to_vec())),
        (text("aud"), texts(&grant_aud)),
        (text("scopes"), texts(&scopes)),
        (text("nbf"), Value::Uint(nbf)),
        (text("exp"), Value::Uint(exp)),
        (text("v"), Value::Uint(1)),
    ];
    defect_fields(d, &mut grant_entries);
    let signer = if d.bad() {
        (issuer_i + 1) % 3
    } else {
        issuer_i
    };
    let domain = if d.bad() {
        REQUEST_DOMAIN
    } else {
        GRANT_DOMAIN
    };
    let mut grant = seal(grant_entries.clone(), &identity(signer), domain);
    if d.bad() {
        // An unknown key padding the grant to its bound, or one past it.
        let target = d.rng.pick(&[4096, 4097]);
        let pad = |n: usize| {
            let mut e = grant_entries.clone();
            e.push((text("pad"), Value::Bytes(vec![0; n])));
            seal(e, &identity(signer), domain)
        };
        let n = target - pad(0).len();
        grant = (n - 2..=n).map(pad).find(|b| b.len() == target).unwrap();
    }
    if d.rng.below(40) == 0 {
        defect_bytes(d.rng, &mut grant, 4096);
    }
    // Junk past the grant's bound, grown below to make the request
    // exactly as long as its bound or one byte longer.
    let fill = d.bad().then(|| d.rng.pick(&[0, 5120, 5121]));
    if fill.is_some() {
        grant = vec![0; 4097];
    }

    let req_agent = if d.bad() {
        d.rng.pick(&[public(&agent(1)), WEAK_KEY])
    } else {
        public(&agent_key)
    };
    let req_aud = if d.bad() {
        d.rng
            .pick(&["other.x", "", "bad aud", &"a".repeat(128), &"a".repeat(129)])
            .to_string()
    } else {
        aud.clone()
    };
    let action = if d.bad() {
        d.rng.pick(BAD_ACTIONS)
    } else if d.rng.below(2) == 0 {
        ACTIONS[0]
    } else {
        d.rng.pick(ACTIONS)
    };
    let expected_action = if d.bad() || !ACTIONS.contains(&action) {
        d.rng.pick(ACTIONS)
    } else {
        action
    };
    let len = d.rng.below(64);
    let payload = d.rng.bytes(len);
    let body: [u8; 32] = Sha256::digest(if d.bad() { &b"other"[..] } else { &payload }).into();
    let time = if d.bad() {
        d.rng
            .pick(&[now.saturating_add(121), now.saturating_sub(601)])
    } else {
        d.rng.pick(&[
            now,
            now.saturating_sub(60),
            now.saturating_sub(600),
            now.saturating_add(120),
        ])
    };
    let len = if d.bad() { 15 } else { 16 };
    let id = d.rng.bytes(len);

    let mut req_entries = vec![
        (text("agent"), Value::Bytes(req_agent.to_vec())),
        (text("aud"), text(&req_aud)),
        (text("action"), text(action)),
        (text("body"), Value::Bytes(body.to_vec())),
        (text("time"), Value::Uint(time)),
        (text("id"), Value::Bytes(id)),
        (text("grant"), Value::Bytes(grant)),
        (text("v"), Value::Uint(1)),
    ];
    defect_fields(d, &mut req_entries);
    let signer = if d.bad() { agent(1) } else { agent_key };
    let domain = if d.bad() {
        GRANT_DOMAIN
    } else {
        REQUEST_DOMAIN
    };
    let mut request = seal(req_entries.clone(), &signer, domain);
    if let (Some(target @ 1..), Some(i)) = (
        fill,
        req_entries.iter().position(|(k, _)| *k == text("grant")),
    ) {
        req_entries[i].1 = Value::Bytes(vec![0; 4097 + target - request.len()]);
        request = seal(req_entries, &signer, domain);
    }
    if d.bad() {
        defect_bytes(d.rng, &mut request, 5120);
    }

    Case {
        request,
        payload,
        expected_action: expected_action.to_string(),
        config: Config { aud, roots },
        now,
    }
}

/// When every sequence starts, and most of [`case`]'s requests are made.
pub const START: u64 = 1_800_000_000;

/// A well-formed request and the roots it is checked under, as terms a
/// test may change before they are signed.
#[derive(Debug, Clone)]
pub struct Draft {
    pub issuer: u8,
    pub agent: u8,
    pub grant_aud: Vec<String>,
    pub scopes: Vec<String>,
    pub nbf: u64,
    pub exp: u64,
    pub action: &'static str,
    pub id: [u8; 16],
    pub time: u64,
    pub roots: Vec<Root>,
}

impl Draft {
    fn grant(&self) -> Vec<u8> {
        let entries = vec![
            (
                text("issuer"),
                Value::Bytes(public(&identity(self.issuer)).to_vec()),
            ),
            (
                text("agent"),
                Value::Bytes(public(&agent(self.agent)).to_vec()),
            ),
            (text("aud"), texts(&self.grant_aud)),
            (text("scopes"), texts(&self.scopes)),
            (text("nbf"), Value::Uint(self.nbf)),
            (text("exp"), Value::Uint(self.exp)),
            (text("v"), Value::Uint(1)),
        ];
        seal(entries, &identity(self.issuer), GRANT_DOMAIN)
    }

    pub fn grant_hash(&self) -> [u8; 32] {
        Sha256::digest(self.grant()).into()
    }

    /// The fingerprints of the issuer's key and the agent's.
    pub fn fingerprints(&self) -> [[u8; 32]; 2] {
        [
            fingerprint(&identity(self.issuer)),
            fingerprint(&agent(self.agent)),
        ]
    }

    pub fn case(&self, now: u64) -> Case {
        let key = agent(self.agent);
        let payload = b"payload".to_vec();
        let entries = vec![
            (text("agent"), Value::Bytes(public(&key).to_vec())),
            (text("aud"), text(&audience())),
            (text("action"), text(self.action)),
            (
                text("body"),
                Value::Bytes(Sha256::digest(&payload).to_vec()),
            ),
            (text("time"), Value::Uint(self.time)),
            (text("id"), Value::Bytes(self.id.to_vec())),
            (text("grant"), Value::Bytes(self.grant())),
            (text("v"), Value::Uint(1)),
        ];
        Case {
            request: seal(entries, &key, REQUEST_DOMAIN),
            payload,
            expected_action: self.action.to_string(),
            config: Config {
                aud: audience(),
                roots: self.roots.clone(),
            },
            now,
        }
    }
}

fn fingerprint(key: &SigningKey) -> [u8; 32] {
    Sha256::digest(public(key)).into()
}

/// Two agents share three ids, each a near miss of the first, so ids meet
/// again from the same agent and from the other.
pub fn draft(rng: &mut Rng, now: u64) -> Draft {
    let id = [7; 16];
    let [first, last] = misses(id);
    let mut keys = [0u8, 1, 2];
    rng.shuffle(&mut keys);
    let listed = 1 + rng.below(2);
    let issuer = if rng.below(20) == 0 {
        keys[2]
    } else {
        keys[rng.below(listed)]
    };
    let roots = keys[..listed]
        .iter()
        .map(|&i| {
            let mut scopes: Vec<String> = (0..1 + rng.below(3))
                .map(|_| rng.pick(ROOT_SCOPES).to_string())
                .collect();
            // Every fifth root is left to whatever the pool gave it.
            if rng.below(5) != 0 {
                scopes.push("*:*:*".to_string());
            }
            rng.shuffle(&mut scopes);
            let key = public(&identity(i));
            Root { key, scopes }
        })
        .collect();
    let mut grant_aud = vec![audience()];
    let near = rng.pick(&audience_misses(&grant_aud[0]));
    match rng.below(20) {
        0 => grant_aud = vec![near],
        1..=6 => grant_aud.push(near),
        _ => {}
    }
    grant_aud.sort();
    let mut scopes: Vec<String> = (0..1 + rng.below(2))
        .map(|_| match rng.below(2) {
            0 => GRANT_SCOPES[0].to_string(),
            _ => rng.pick(GRANT_SCOPES).to_string(),
        })
        .collect();
    scopes.sort();
    scopes.dedup();
    let nbf = match rng.below(12) {
        0 => now + 121,
        _ => now - 3600,
    };
    Draft {
        issuer,
        agent: rng.below(2) as u8,
        grant_aud,
        scopes,
        nbf,
        exp: nbf + 604800,
        action: match rng.below(4) {
            0 => rng.pick(ACTIONS),
            _ => ACTIONS[0],
        },
        id: rng.pick(&[id, first, last]),
        time: rng.pick(&[now, now, now - 60, now - 600, now + 120]),
        roots,
    }
}

/// Lists that sometimes name the grant or a key a case may use. Most hold
/// entries that must not count: near misses of those, a hash in the wrong
/// list, and keys where their fingerprints belong. The rest start empty.
pub fn revoked(rng: &mut Rng, grant_hash: [u8; 32]) -> Revoked {
    let (i, a) = (identity(rng.below(3) as u8), agent(rng.below(2) as u8));
    let (mut grants, mut keys) = (vec![], vec![]);
    if rng.below(3) != 0 {
        grants.extend(misses(grant_hash));
        keys.extend([grant_hash, public(&i), public(&a)]);
        keys.extend(misses(fingerprint(&i)));
        keys.extend(misses(fingerprint(&a)));
    }
    if rng.below(15) == 0 {
        grants.push(grant_hash);
    }
    if rng.below(8) == 0 {
        keys.push(fingerprint(&i));
    }
    if rng.below(8) == 0 {
        keys.push(fingerprint(&a));
    }
    rng.shuffle(&mut grants);
    rng.shuffle(&mut keys);
    Revoked { grants, keys }
}

pub struct Event {
    pub case: Case,
    pub revoked: Revoked,
}

/// Requests for one store, in order: new ones, exact replays, and
/// [`case`]'s, by a clock that moves both ways and lands on the edges of
/// earlier requests' windows.
pub fn sequence(rng: &mut Rng, len: usize) -> Vec<Event> {
    let mut clock = START;
    let mut past: Vec<(Case, u64, [u8; 32])> = vec![];
    let recent = |rng: &mut Rng, past: &[(Case, u64, [u8; 32])]| {
        past[past.len() - 1 - rng.below(past.len().min(4))].clone()
    };
    (0..len)
        .map(|_| {
            match rng.below(8) {
                0 => clock += rng.pick(&[1, 60, 300]),
                1 => clock -= rng.pick(&[1, 419, 1100]),
                2 | 3 if !past.is_empty() => {
                    let time = recent(rng, &past).1;
                    clock = time + rng.pick(&[600, 601, 1020, 1021]);
                }
                _ => {}
            }
            let (mut case, grant_hash) = match rng.below(10) {
                0 => (case(rng), [0; 32]),
                // An old request, by a clock put back to its own time.
                1 | 2 if !past.is_empty() => {
                    let (case, time, hash) = rng.pick(&past);
                    let now = time + rng.pick(&[0, 600]);
                    (Case { now, ..case }, hash)
                }
                3 if !past.is_empty() => {
                    let (case, _, hash) = recent(rng, &past);
                    (Case { now: clock, ..case }, hash)
                }
                _ => {
                    let d = draft(rng, clock);
                    let (case, hash) = (d.case(clock), d.grant_hash());
                    past.push((case.clone(), d.time, hash));
                    (case, hash)
                }
            };
            if rng.below(25) == 0 {
                case.payload.push(0);
            }
            Event {
                revoked: revoked(rng, grant_hash),
                case,
            }
        })
        .collect()
}
