//! Requests built from editable parts around a base that is allowed, and
//! the named cases each test and vector is drawn from: each breaks one
//! check, or moves a bound to its last allowed value.

use hl_delegation::check::{check, Checked, Config, Refused};
use hl_delegation::scope::Action;
use hl_identity::cbor::{self, Value};
use hl_identity::{AgentKey, Fingerprint, IdentityKey, PublicKey};
use serde_json::{json, Value as Json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

use super::{hex, issuer, key_json, other, seal, text, with, Terms, AGENT_SEED, OTHER_SEED};

/// The verifier's audience id, `<name>.<fingerprint>`.
pub fn aud() -> String {
    format!("builds-x.{}", Fingerprint::of(&[0x77; 32]))
}

pub const NOW: u64 = 1_800_000_100;
const ACTION: &str = "github:pr.open:acme/repo";

pub struct World {
    pub grant: Terms,
    pub grant_signer: IdentityKey,
    pub grant_edits: Vec<(Value, Option<Value>)>,
    /// In place of the grant `grant`, `grant_signer` and `grant_edits` make.
    pub grant_bytes: Option<Vec<u8>>,
    pub agent: PublicKey,
    pub aud: String,
    pub action: String,
    pub payload: Vec<u8>,
    pub time: u64,
    pub edits: Vec<(Value, Option<Value>)>,
    pub signer: [u8; 32],
    /// Sign the request under the grant domain instead.
    pub grant_domain: bool,
    pub post: fn(Vec<u8>) -> Vec<u8>,
    pub expected: String,
    pub config_aud: String,
    pub roots: Vec<(PublicKey, Vec<String>)>,
    pub now: u64,
}

/// What `check` is given.
pub struct Built {
    pub request: Vec<u8>,
    pub payload: Vec<u8>,
    pub expected: String,
    pub config_aud: String,
    pub roots: Vec<(PublicKey, Vec<String>)>,
    pub now: u64,
}

impl Built {
    pub fn check(&self) -> Result<Checked, Refused> {
        let roots: Vec<_> = self
            .roots
            .iter()
            .map(|(k, s)| (*k, s.iter().map(String::as_str).collect()))
            .collect();
        let config = Config::new(&self.config_aud, &roots).unwrap();
        let expected = Action::parse(&self.expected).unwrap();
        check(&self.request, &self.payload, &expected, &config, self.now)
    }
}

impl World {
    pub fn base() -> World {
        World {
            grant: Terms {
                aud: vec![aud(), "review.b2".into()],
                ..Terms::base()
            },
            grant_signer: issuer(),
            grant_edits: vec![],
            grant_bytes: None,
            agent: AgentKey::from_seed(&AGENT_SEED).public(),
            aud: aud(),
            action: ACTION.into(),
            payload: b"payload".to_vec(),
            time: NOW,
            edits: vec![],
            signer: AGENT_SEED,
            grant_domain: false,
            post: |b| b,
            expected: ACTION.into(),
            config_aud: aud(),
            roots: vec![(
                issuer().public(),
                strings(&["github:*:acme/*", "queue:*:*"]),
            )],
            now: NOW,
        }
    }

    pub fn grant_bytes(&self) -> Vec<u8> {
        if let Some(b) = &self.grant_bytes {
            return b.clone();
        }
        let mut entries = self.grant.entries();
        for (k, v) in &self.grant_edits {
            entries = with(entries, k.clone(), v.clone());
        }
        seal(&self.grant_signer, entries)
    }

    /// The request's map before signing, edits applied.
    pub fn entries(&self) -> Vec<(Value, Value)> {
        let body: [u8; 32] = Sha256::digest(&self.payload).into();
        let Value::Map(mut entries) = cbor::map(vec![
            ("agent", Some(Value::Bytes(self.agent.to_vec()))),
            ("aud", Some(text(&self.aud))),
            ("action", Some(text(&self.action))),
            ("body", Some(Value::Bytes(body.to_vec()))),
            ("time", Some(Value::Uint(self.time))),
            ("id", Some(Value::Bytes(vec![9; 16]))),
            ("grant", Some(Value::Bytes(self.grant_bytes()))),
            ("v", Some(Value::Uint(1))),
        ]) else {
            unreachable!()
        };
        for (k, v) in &self.edits {
            entries = with(entries, k.clone(), v.clone());
        }
        entries
    }

    pub fn seal(&self, entries: Vec<(Value, Value)>) -> Vec<u8> {
        let map = Value::Map(entries);
        match self.grant_domain {
            false => AgentKey::from_seed(&self.signer).seal_delegation_request(map),
            true => IdentityKey::from_seed(&self.signer).seal_delegation_grant(map),
        }
        .unwrap()
    }

    pub fn build(&self) -> Built {
        Built {
            request: (self.post)(self.seal(self.entries())),
            payload: self.payload.clone(),
            expected: self.expected.clone(),
            config_aud: self.config_aud.clone(),
            roots: self.roots.clone(),
            now: self.now,
        }
    }

    /// Each part of the world a case can change, under the name of the
    /// request field it ends up in, so that two cases changing the same
    /// thing are seen to.
    fn parts(&self) -> BTreeMap<String, String> {
        let mut parts = BTreeMap::new();
        let g = &self.grant;
        for (name, part) in [
            ("grant", format!("{:?}", self.grant_bytes)),
            ("grant.agent", format!("{:?}", g.agent)),
            ("grant.aud", format!("{:?}", g.aud)),
            ("grant.scopes", format!("{:?}", g.scopes)),
            ("grant.nbf", g.nbf.to_string()),
            ("grant.exp", g.exp.to_string()),
            ("grant.sig", format!("{:?}", self.grant_signer)),
            ("agent", format!("{:?}", self.agent)),
            ("aud", self.aud.clone()),
            ("action", self.action.clone()),
            ("body", format!("{:?}", self.payload)),
            ("time", self.time.to_string()),
            (
                "sig",
                format!(
                    "{:?}{}{}",
                    self.signer, self.grant_domain, self.post as usize
                ),
            ),
            ("expected", self.expected.clone()),
            ("config_aud", self.config_aud.clone()),
            ("roots", format!("{:?}", self.roots)),
            ("now", self.now.to_string()),
        ] {
            parts.insert(name.to_string(), part);
        }
        for (k, v) in &self.grant_edits {
            let name = match k {
                Value::Text(t) => format!("grant.{t}"),
                _ => "grant.unknown".into(),
            };
            parts.entry(name).or_default().push_str(&format!("{v:?}"));
        }
        for (k, v) in &self.edits {
            let name = match k {
                Value::Text(t) => t.clone(),
                _ => "unknown".into(),
            };
            parts.entry(name).or_default().push_str(&format!("{v:?}"));
        }
        parts
    }

    /// The parts `change` makes differ from the base world's.
    pub fn footprint(change: fn(&mut World)) -> BTreeSet<String> {
        let base = World::base().parts();
        let mut w = World::base();
        change(&mut w);
        let changed = w.parts();
        let names: BTreeSet<_> = base.keys().chain(changed.keys()).cloned().collect();
        names
            .into_iter()
            .filter(|n| base.get(n) != changed.get(n))
            .collect()
    }

    /// Whether two footprints share a part. Replacing the grant's bytes
    /// (`grant`) changes every part of the grant (`grant.*`).
    pub fn overlap(a: &BTreeSet<String>, b: &BTreeSet<String>) -> bool {
        let within = |x: &str, y: &str| x == y || x == "grant" && y.starts_with("grant.");
        a.iter()
            .any(|x| b.iter().any(|y| within(x, y) || within(y, x)))
    }

    /// A grant of junk past its bound, sized so the request is `total`
    /// bytes: the request's own bound is then all that tells the steps
    /// apart.
    fn fit(&mut self, total: usize) {
        self.grant_bytes = Some(vec![0; 4097]);
        let len = self.build().request.len();
        self.grant_bytes = Some(vec![0; 4097 + total - len]);
    }
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

fn edit(w: &mut World, k: &str, v: Option<Value>) {
    w.edits.push((text(k), v));
}

/// Named changes to the base world, and the step that refuses each (0:
/// still allowed, a bound at its last allowed value).
#[allow(clippy::type_complexity)]
pub fn cases() -> Vec<(&'static str, fn(&mut World), u8)> {
    vec![
        ("base", |_| {}, 0),
        ("time at now - 600", |w| w.time = NOW - 600, 0),
        ("time at now + 120", |w| w.time = NOW + 120, 0),
        (
            "nbf at now + 120",
            |w| (w.grant.nbf, w.grant.exp) = (NOW + 120, NOW + 86400),
            0,
        ),
        ("exp at now + 1", |w| w.grant.exp = NOW + 1, 0),
        (
            "a seven-day grant",
            |w| w.grant.exp = w.grant.nbf + 604800,
            0,
        ),
        (
            "root scopes equal to the grant's",
            |w| w.roots[0].1 = w.grant.scopes.clone(),
            0,
        ),
        (
            "issuer is the second root",
            |w| w.roots.insert(0, (other().public(), strings(&["*:*:*"]))),
            0,
        ),
        ("request over 5120 bytes", |w| w.fit(5121), 1),
        (
            "trailing byte",
            |w| {
                w.post = |mut b| {
                    b.push(0);
                    b
                }
            },
            1,
        ),
        (
            "sig of 63 bytes",
            |w| {
                w.post = |b| {
                    let mut m = cbor::decode_canonical(&b).unwrap().without("sig");
                    let Value::Map(e) = &mut m else {
                        unreachable!()
                    };
                    e.push((text("sig"), Value::Bytes(vec![0; 63])));
                    cbor::encode(&m)
                }
            },
            1,
        ),
        ("v = 2", |w| edit(w, "v", Some(Value::Uint(2))), 1),
        ("unknown key", |w| edit(w, "x", Some(Value::Uint(0))), 1),
        (
            "unknown key that is not text",
            |w| w.edits.push((Value::Uint(0), Some(Value::Uint(0)))),
            1,
        ),
        ("agent missing", |w| edit(w, "agent", None), 1),
        (
            "agent of 31 bytes",
            |w| edit(w, "agent", Some(Value::Bytes(vec![1; 31]))),
            1,
        ),
        (
            "agent of 33 bytes",
            |w| {
                let mut agent = w.agent.to_vec();
                agent.push(0);
                edit(w, "agent", Some(Value::Bytes(agent)))
            },
            1,
        ),
        (
            "aud not text",
            |w| edit(w, "aud", Some(Value::Bytes(aud().into_bytes()))),
            1,
        ),
        (
            "aud outside the grammar",
            |w| w.aud = "builds x.a1".into(),
            1,
        ),
        ("aud of 129 bytes", |w| w.aud = "a".repeat(129), 1),
        (
            "action not text",
            |w| edit(w, "action", Some(Value::Uint(1))),
            1,
        ),
        (
            "action with a wildcard",
            |w| w.action = "github:pr.open:*".into(),
            1,
        ),
        (
            "action with a dot segment",
            |w| w.action = "github:pr.open:acme/./repo".into(),
            1,
        ),
        (
            "body of 31 bytes",
            |w| edit(w, "body", Some(Value::Bytes(vec![0; 31]))),
            1,
        ),
        (
            "body of 33 bytes",
            |w| {
                let mut body = Sha256::digest(&w.payload).to_vec();
                body.push(0);
                edit(w, "body", Some(Value::Bytes(body)))
            },
            1,
        ),
        ("time not a uint", |w| edit(w, "time", Some(text("1"))), 1),
        ("id missing", |w| edit(w, "id", None), 1),
        (
            "id of 15 bytes",
            |w| edit(w, "id", Some(Value::Bytes(vec![9; 15]))),
            1,
        ),
        (
            "id of 17 bytes",
            |w| edit(w, "id", Some(Value::Bytes(vec![9; 17]))),
            1,
        ),
        ("grant not bytes", |w| edit(w, "grant", Some(text("g"))), 1),
        ("signed by another agent", |w| w.signer = OTHER_SEED, 1),
        (
            "signed under the grant domain",
            |w| w.grant_domain = true,
            1,
        ),
        ("aud of another verifier", |w| w.aud = "review.b2".into(), 2),
        (
            "body of another payload",
            |w| {
                let body = Sha256::digest(b"other").to_vec();
                edit(w, "body", Some(Value::Bytes(body)))
            },
            2,
        ),
        (
            "action other than the adapter's",
            |w| w.expected = "github:pr.open:acme/other".into(),
            2,
        ),
        ("time at now - 601", |w| w.time = NOW - 601, 3),
        ("time at now + 121", |w| w.time = NOW + 121, 3),
        ("request of 5120 bytes, grant over 4096", |w| w.fit(5120), 4),
        ("grant not CBOR", |w| w.grant_bytes = Some(vec![0xff]), 4),
        (
            "grant with an unknown key",
            |w| w.grant_edits.push((text("x"), Some(Value::Uint(0)))),
            4,
        ),
        (
            "grant signed by another identity",
            |w| w.grant_signer = other(),
            4,
        ),
        (
            "grant issuer of 33 bytes",
            |w| {
                let mut issuer = issuer().public().to_vec();
                issuer.push(0);
                w.grant_edits
                    .push((text("issuer"), Some(Value::Bytes(issuer))))
            },
            4,
        ),
        (
            "grant agent of 33 bytes",
            |w| {
                let mut agent = w.grant.agent.to_vec();
                agent.push(0);
                w.grant_edits
                    .push((text("agent"), Some(Value::Bytes(agent))))
            },
            4,
        ),
        (
            "grant naming its issuer as agent",
            |w| w.grant.agent = issuer().public(),
            4,
        ),
        (
            "grant of seven days and a second",
            |w| w.grant.exp = w.grant.nbf + 604801,
            4,
        ),
        (
            "issuer not a root",
            |w| w.roots = vec![(other().public(), strings(&["*:*:*"]))],
            5,
        ),
        (
            "grant for another agent",
            |w| w.grant.agent = other().public(),
            5,
        ),
        (
            "grant without this audience",
            |w| w.grant.aud = strings(&["review.b2"]),
            5,
        ),
        (
            "nbf at now + 121",
            |w| (w.grant.nbf, w.grant.exp) = (NOW + 121, NOW + 86400),
            6,
        ),
        ("exp at now", |w| w.grant.exp = NOW, 6),
        (
            "a grant scope outside its root",
            |w| w.roots[0].1 = strings(&["github:*:acme/*"]),
            7,
        ),
        (
            "a grant scope only another root contains",
            |w| {
                w.roots = vec![
                    (issuer().public(), strings(&["github:*:acme/*"])),
                    (other().public(), strings(&["*:*:*"])),
                ]
            },
            7,
        ),
        (
            "a resource the prefix does not cover",
            |w| {
                (w.action, w.expected) =
                    ("github:pr.open:acme".into(), "github:pr.open:acme".into())
            },
            8,
        ),
        (
            "an action no scope names",
            |w| {
                let a = "github:pr.merge:acme/repo".to_string();
                (w.action, w.expected) = (a.clone(), a)
            },
            8,
        ),
    ]
}

/// The vector file's contents, from the fixed seeds and `cases`.
pub fn vectors_json() -> String {
    let cases: Vec<Json> = cases()
        .into_iter()
        .map(|(name, change, step)| {
            let mut w = World::base();
            change(&mut w);
            let b = w.build();
            let roots: Vec<Json> = b
                .roots
                .iter()
                .map(|(k, s)| json!({ "key_hex": hex(k), "scopes": s }))
                .collect();
            let mut v = json!({
                "name": name,
                "request_hex": hex(&b.request),
                "payload_hex": hex(&b.payload),
                "expected_action": b.expected,
                "aud": b.config_aud,
                "roots": roots,
                "now": b.now,
                "step": step,
            });
            if step == 0 {
                let grant = w.grant_bytes();
                v["principal_hex"] = json!(hex(&issuer().public()));
                v["agent_hex"] = json!(hex(&w.agent));
                v["grant_sha256_hex"] = json!(hex(&Sha256::digest(&grant)));
                v["id_hex"] = json!(hex(&[9; 16]));
                v["time"] = json!(w.time);
            }
            v
        })
        .collect();
    let file = json!({
        "note": "hl-delegation requests (docs/delegation.md sections 2.2 and 4). Each case \
                 is checked against its own aud, roots, expected_action, payload and now: \
                 step 0 is allowed, with the principal, agent, grant, id and time it \
                 names; any other step \
                 is the first of steps 1-8 to refuse it. Ed25519 signatures are \
                 deterministic, so the seeds reproduce every byte.",
        "keys": {
            "issuer": key_json(&super::ISSUER_SEED),
            "agent": key_json(&AGENT_SEED),
            "other": key_json(&OTHER_SEED),
        },
        "cases": cases,
    });
    serde_json::to_string_pretty(&file).unwrap() + "\n"
}
