//! Grants built by hand, around `Grant::sign`, so that what `Grant::parse`
//! refuses is shown on bytes `sign` had no say in. Shared by the grant
//! tests and the vector generator.

#![allow(dead_code)]

pub mod request;

use hl_delegation::grant::{Grant, GrantError};
use hl_delegation::scope::ScopeError;
use hl_identity::cbor::{self, Value};
use hl_identity::{Error, IdentityKey, PublicKey};
use serde_json::{json, Value as Json};

pub const ISSUER_SEED: [u8; 32] = [1; 32];
pub const AGENT_SEED: [u8; 32] = [2; 32];
pub const OTHER_SEED: [u8; 32] = [3; 32];

pub fn issuer() -> IdentityKey {
    IdentityKey::from_seed(&ISSUER_SEED)
}

pub fn agent() -> PublicKey {
    IdentityKey::from_seed(&AGENT_SEED).public()
}

pub fn other() -> IdentityKey {
    IdentityKey::from_seed(&OTHER_SEED)
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// A grant's terms, signed by [`issuer`].
#[derive(Debug, Clone)]
pub struct Terms {
    pub agent: PublicKey,
    pub aud: Vec<String>,
    pub scopes: Vec<String>,
    pub nbf: u64,
    pub exp: u64,
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

fn texts(items: &[String]) -> Value {
    Value::Array(items.iter().map(|s| Value::Text(s.clone())).collect())
}

impl Terms {
    pub fn base() -> Terms {
        Terms {
            agent: agent(),
            aud: strings(&["builds-x.a1", "review.b2"]),
            scopes: strings(&["github:pr.open:acme/*", "queue:build.run:acme/app"]),
            nbf: 1_800_000_000,
            exp: 1_800_086_400,
        }
    }

    /// The unsigned map, as a list of entries a test may change.
    pub fn entries(&self) -> Vec<(Value, Value)> {
        let Value::Map(entries) = cbor::map(vec![
            ("issuer", Some(Value::Bytes(issuer().public().to_vec()))),
            ("agent", Some(Value::Bytes(self.agent.to_vec()))),
            ("aud", Some(texts(&self.aud))),
            ("scopes", Some(texts(&self.scopes))),
            ("nbf", Some(Value::Uint(self.nbf))),
            ("exp", Some(Value::Uint(self.exp))),
            ("v", Some(Value::Uint(1))),
        ]) else {
            unreachable!()
        };
        entries
    }

    /// Signed without `Grant::sign`'s checks.
    pub fn seal(&self) -> Vec<u8> {
        seal(&issuer(), self.entries())
    }

    pub fn sign(&self) -> Result<Grant, GrantError> {
        let aud: Vec<&str> = self.aud.iter().map(String::as_str).collect();
        let scopes: Vec<&str> = self.scopes.iter().map(String::as_str).collect();
        Grant::sign(&issuer(), &self.agent, &aud, &scopes, self.nbf, self.exp)
    }
}

pub fn seal(key: &IdentityKey, entries: Vec<(Value, Value)>) -> Vec<u8> {
    key.seal_delegation_grant(Value::Map(entries)).unwrap()
}

/// `entries` with `key` set to `value`, or removed for `None`.
pub fn with(
    mut entries: Vec<(Value, Value)>,
    key: Value,
    value: Option<Value>,
) -> Vec<(Value, Value)> {
    entries.retain(|(k, _)| *k != key);
    entries.extend(value.map(|v| (key, v)));
    entries
}

pub fn text(k: &str) -> Value {
    Value::Text(k.into())
}

/// The base grant with an unknown key padding it to exactly `total` bytes.
fn padded(total: usize) -> Vec<u8> {
    let pad = |n| {
        let pad = Some(Value::Bytes(vec![0; n]));
        seal(&issuer(), with(Terms::base().entries(), text("pad"), pad))
    };
    // The pad's own length head grows by up to 2 bytes on the way.
    let n = total - pad(0).len();
    (n - 2..=n).map(pad).find(|b| b.len() == total).unwrap()
}

/// The longest grant: every list full, every entry at its longest.
pub fn widest() -> Terms {
    Terms {
        aud: ('A'..='D')
            .map(|c| format!("{c}{}", "x".repeat(127)))
            .collect(),
        scopes: ('a'..='h')
            .map(|c| {
                format!(
                    "{c}{}:{}:{}",
                    "s".repeat(31),
                    "a".repeat(64),
                    "r".repeat(256)
                )
            })
            .collect(),
        nbf: u64::MAX - 604_800,
        exp: u64::MAX,
        ..Terms::base()
    }
}

/// Grants that parse, by name.
pub fn valid() -> Vec<(&'static str, Terms)> {
    let mut one = Terms::base();
    one.aud.truncate(1);
    one.scopes = strings(&["*:*:*"]);
    (one.nbf, one.exp) = (0, 1);
    let bytewise = Terms {
        aud: strings(&["aa", "b"]),
        scopes: strings(&["a:b:cc", "b:b:c"]),
        nbf: 1_800_000_000,
        exp: 1_800_604_800,
        ..Terms::base()
    };
    vec![
        ("base", Terms::base()),
        ("fewest", one),
        ("widest", widest()),
        (
            "sorted by bytes, not by CBOR's length-first order",
            bytewise,
        ),
    ]
}

/// Terms `Grant::sign` and `Grant::parse` both refuse, each with one
/// thing wrong.
pub fn term_refusals() -> Vec<(&'static str, Terms, GrantError)> {
    let t = Terms::base;
    let aud = |a: &[&str]| Terms {
        aud: strings(a),
        ..t()
    };
    let scopes = |s: &[&str]| Terms {
        scopes: strings(s),
        ..t()
    };
    let window = |nbf, exp| Terms { nbf, exp, ..t() };
    let long = "x".repeat(129);
    let nine: Vec<String> = (1..=9).map(|i| format!("s:a:r{i}")).collect();
    let nine: Vec<&str> = nine.iter().map(String::as_str).collect();
    vec![
        ("aud empty", aud(&[]), GrantError::Count("aud")),
        (
            "aud of five",
            aud(&["a", "b", "c", "d", "e"]),
            GrantError::Count("aud"),
        ),
        ("aud entry empty", aud(&["", "a"]), GrantError::Audience),
        (
            "aud entry of 129 bytes",
            aud(&[&long]),
            GrantError::Audience,
        ),
        ("aud entry with _", aud(&["a_b"]), GrantError::Audience),
        (
            "aud entry not ASCII",
            aud(&["caf\u{e9}"]),
            GrantError::Audience,
        ),
        ("aud unsorted", aud(&["b", "aa"]), GrantError::Order("aud")),
        ("aud duplicate", aud(&["a", "a"]), GrantError::Order("aud")),
        ("scopes empty", scopes(&[]), GrantError::Count("scopes")),
        ("scopes of nine", scopes(&nine), GrantError::Count("scopes")),
        (
            "scope with an empty segment",
            scopes(&["s:a:x//y"]),
            GrantError::Scope(ScopeError::Resource),
        ),
        (
            "scope not a scope",
            scopes(&["s:a"]),
            GrantError::Scope(ScopeError::Shape),
        ),
        (
            "scopes unsorted",
            scopes(&["s:b:r", "s:a:r"]),
            GrantError::Order("scopes"),
        ),
        (
            "scopes duplicate",
            scopes(&["s:a:r", "s:a:r"]),
            GrantError::Order("scopes"),
        ),
        ("nbf equal to exp", window(5, 5), GrantError::Window),
        ("nbf after exp", window(6, 5), GrantError::Window),
        (
            "lifetime over seven days",
            window(0, 604_801),
            GrantError::Lifetime,
        ),
        (
            "agent is the issuer",
            Terms {
                agent: issuer().public(),
                ..t()
            },
            GrantError::SelfGrant,
        ),
    ]
}

/// Bytes `Grant::parse` refuses, each with one thing wrong: the term
/// refusals, and the ones no call to `Grant::sign` can express.
pub fn refusals() -> Vec<(&'static str, Vec<u8>, GrantError)> {
    let edit = |k: &str, v| seal(&issuer(), with(Terms::base().entries(), text(k), v));
    let raw = |k: &str, v| cbor::encode(&Value::Map(with(Terms::base().entries(), text(k), v)));
    let bytes = |n: usize| Some(Value::Bytes(vec![7; n]));
    let Value::Map(signed) = cbor::decode_canonical(&Terms::base().seal()).unwrap() else {
        unreachable!()
    };
    let Some(Value::Bytes(mut sig)) = Value::Map(signed.clone()).get("sig").cloned() else {
        unreachable!()
    };
    sig[0] ^= 1;
    let sig_flipped = cbor::encode(&Value::Map(with(
        signed,
        text("sig"),
        Some(Value::Bytes(sig)),
    )));
    let mut small_order = [0; 32];
    small_order[0] = 1;
    let mut out = vec![
        ("over 4096 bytes", padded(4097), GrantError::TooLarge),
        (
            "not canonical",
            reversed(&Terms::base().seal()),
            GrantError::Open(Error::Cbor(cbor::CborError::NotCanonical)),
        ),
        (
            "not a map",
            cbor::encode(&Value::Array(vec![])),
            GrantError::Open(Error::NotAMap),
        ),
        (
            "v is 2",
            edit("v", Some(Value::Uint(2))),
            GrantError::Open(Error::UnsupportedVersion(2)),
        ),
        (
            "v missing",
            edit("v", None),
            GrantError::Open(Error::MissingField("v")),
        ),
        (
            "sig of 63 bytes",
            raw("sig", bytes(63)),
            GrantError::Open(Error::BadField("sig")),
        ),
        (
            "4096 bytes, with an unknown key",
            padded(4096),
            GrantError::UnknownKey,
        ),
        (
            "unknown text key",
            edit("note", Some(text("hi"))),
            GrantError::UnknownKey,
        ),
        (
            "unknown integer key",
            seal(
                &issuer(),
                with(
                    Terms::base().entries(),
                    Value::Uint(7),
                    Some(Value::Uint(0)),
                ),
            ),
            GrantError::UnknownKey,
        ),
        (
            "issuer missing",
            edit("issuer", None),
            GrantError::Missing("issuer"),
        ),
        (
            "issuer of 31 bytes",
            edit("issuer", bytes(31)),
            GrantError::Bad("issuer"),
        ),
        (
            "issuer as text",
            edit("issuer", Some(text("me"))),
            GrantError::Bad("issuer"),
        ),
        (
            "agent missing",
            edit("agent", None),
            GrantError::Missing("agent"),
        ),
        (
            "agent of 33 bytes",
            edit("agent", bytes(33)),
            GrantError::Bad("agent"),
        ),
        ("aud missing", edit("aud", None), GrantError::Missing("aud")),
        (
            "aud as text",
            edit("aud", Some(text("a"))),
            GrantError::Bad("aud"),
        ),
        (
            "aud entry as bytes",
            edit("aud", Some(Value::Array(vec![Value::Bytes(b"a".to_vec())]))),
            GrantError::Bad("aud"),
        ),
        (
            "scopes missing",
            edit("scopes", None),
            GrantError::Missing("scopes"),
        ),
        (
            "scopes as text",
            edit("scopes", Some(text("*:*:*"))),
            GrantError::Bad("scopes"),
        ),
        (
            "scopes entry as integer",
            edit("scopes", Some(Value::Array(vec![Value::Uint(1)]))),
            GrantError::Bad("scopes"),
        ),
        ("nbf missing", edit("nbf", None), GrantError::Missing("nbf")),
        (
            "nbf as text",
            edit("nbf", Some(text("0"))),
            GrantError::Bad("nbf"),
        ),
        ("exp missing", edit("exp", None), GrantError::Missing("exp")),
        (
            "exp as bytes",
            edit("exp", bytes(8)),
            GrantError::Bad("exp"),
        ),
        (
            "signed by another key",
            seal(&other(), Terms::base().entries()),
            GrantError::Signature(Error::BadSignature),
        ),
        (
            "sig altered",
            sig_flipped,
            GrantError::Signature(Error::BadSignature),
        ),
        (
            "issuer a small-order point",
            edit("issuer", Some(Value::Bytes(small_order.to_vec()))),
            GrantError::Signature(Error::InvalidKey),
        ),
    ];
    out.extend(
        term_refusals()
            .into_iter()
            .map(|(n, t, e)| (n, t.seal(), e)),
    );
    out
}

/// Two things wrong: the one earlier in the order is reported.
pub fn precedence() -> Vec<(&'static str, Vec<u8>, GrantError)> {
    let two = |a: (&str, Option<Value>), b: (&str, Option<Value>), key: &IdentityKey| {
        let entries = with(Terms::base().entries(), text(a.0), a.1);
        seal(key, with(entries, text(b.0), b.1))
    };
    let v2 = with(Terms::base().entries(), text("v"), Some(Value::Uint(2)));
    let oversize_v2 = seal(
        &issuer(),
        with(v2, text("pad"), Some(Value::Bytes(vec![0; 4096]))),
    );
    let aud = |a: &[&str]| {
        Terms {
            aud: strings(a),
            ..Terms::base()
        }
        .seal()
    };
    let scopes = |s: &[&str]| {
        Terms {
            scopes: strings(s),
            ..Terms::base()
        }
        .seal()
    };
    let nine_bad: Vec<String> = (1..=9).map(|i| format!("s:a:r{i}/")).collect();
    let nine_bad: Vec<&str> = nine_bad.iter().map(String::as_str).collect();
    vec![
        ("size before v", oversize_v2, GrantError::TooLarge),
        (
            "aud count before entries",
            aud(&["a_", "b", "c", "d", "e"]),
            GrantError::Count("aud"),
        ),
        (
            "aud entries before order",
            aud(&["b", "a_"]),
            GrantError::Audience,
        ),
        (
            "scopes count before entries",
            scopes(&nine_bad),
            GrantError::Count("scopes"),
        ),
        (
            "scope entries before order",
            scopes(&["s:b:r", "bad"]),
            GrantError::Scope(ScopeError::Shape),
        ),
        (
            "v before unknown key",
            two(
                ("v", Some(Value::Uint(2))),
                ("x", Some(Value::Uint(0))),
                &issuer(),
            ),
            GrantError::Open(Error::UnsupportedVersion(2)),
        ),
        (
            "unknown key before fields",
            two(("x", Some(Value::Uint(0))), ("issuer", None), &issuer()),
            GrantError::UnknownKey,
        ),
        (
            "issuer before agent",
            two(("issuer", None), ("agent", None), &issuer()),
            GrantError::Missing("issuer"),
        ),
        (
            "aud before scopes",
            two(
                ("aud", Some(Value::Array(vec![]))),
                ("scopes", None),
                &issuer(),
            ),
            GrantError::Count("aud"),
        ),
        (
            "scopes before nbf",
            two(
                ("scopes", Some(Value::Array(vec![]))),
                ("nbf", None),
                &issuer(),
            ),
            GrantError::Count("scopes"),
        ),
        (
            "window before agent is the issuer",
            two(
                ("nbf", Some(Value::Uint(1_900_000_000))),
                ("agent", Some(Value::Bytes(issuer().public().to_vec()))),
                &issuer(),
            ),
            GrantError::Window,
        ),
        (
            "agent is the issuer before signature",
            two(
                ("agent", Some(Value::Bytes(other().public().to_vec()))),
                ("issuer", Some(Value::Bytes(other().public().to_vec()))),
                &issuer(),
            ),
            GrantError::SelfGrant,
        ),
    ]
}

/// The map's entries in reverse order: the same map, not canonical.
fn reversed(bytes: &[u8]) -> Vec<u8> {
    let Value::Map(entries) = cbor::decode_canonical(bytes).unwrap() else {
        unreachable!()
    };
    let mut out = vec![0xa0 | entries.len() as u8];
    for (k, v) in entries.iter().rev() {
        out.extend(cbor::encode(k));
        out.extend(cbor::encode(v));
    }
    out
}

/// Each refusal's name in the vector file: stable across implementations,
/// unlike the wording of `Display`.
pub fn code(e: &GrantError) -> String {
    match e {
        GrantError::TooLarge => "too_large".into(),
        GrantError::Open(_) => "open".into(),
        GrantError::UnknownKey => "unknown_key".into(),
        GrantError::Missing(k) => format!("missing:{k}"),
        GrantError::Bad(k) => format!("bad:{k}"),
        GrantError::Count(k) => format!("count:{k}"),
        GrantError::Audience => "audience".into(),
        GrantError::Scope(_) => "scope".into(),
        GrantError::Order(k) => format!("order:{k}"),
        GrantError::Window => "window".into(),
        GrantError::Lifetime => "lifetime".into(),
        GrantError::SelfGrant => "self_grant".into(),
        GrantError::Signature(_) => "signature".into(),
    }
}

fn key_json(seed: &[u8; 32]) -> Json {
    json!({ "seed_hex": hex(seed), "public_hex": hex(&IdentityKey::from_seed(seed).public()) })
}

/// The vector file's contents, from the fixed seeds above.
pub fn vectors_json() -> String {
    let valid: Vec<Json> = valid()
        .into_iter()
        .map(|(name, t)| {
            let g = t.sign().unwrap();
            json!({
                "name": name,
                "grant_hex": hex(g.bytes()),
                "sha256_hex": hex(&g.name()),
                "fields": {
                    "issuer_hex": hex(&issuer().public()),
                    "agent_hex": hex(&t.agent),
                    "aud": t.aud,
                    "scopes": t.scopes,
                    "nbf": t.nbf,
                    "exp": t.exp,
                },
            })
        })
        .collect();
    let refused: Vec<Json> = refusals()
        .into_iter()
        .chain(precedence())
        .map(|(name, bytes, e)| {
            let error = code(&e);
            json!({ "name": name, "grant_hex": hex(&bytes), "error": error })
        })
        .collect();
    let file = json!({
        "note": "hl-delegation grants (docs/delegation.md section 2.1). Each valid grant \
                 parses to its fields, re-signs to its exact bytes, and is named by \
                 sha256_hex. Each refused one fails with `error`, the first check it \
                 fails. Ed25519 signatures are deterministic, so the issuer seed \
                 reproduces every byte.",
        "keys": {
            "issuer": key_json(&ISSUER_SEED),
            "agent": key_json(&AGENT_SEED),
            "other": key_json(&OTHER_SEED),
        },
        "valid": valid,
        "refused": refused,
    });
    serde_json::to_string_pretty(&file).unwrap() + "\n"
}
