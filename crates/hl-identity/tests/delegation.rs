//! What hl-delegation takes from this crate: the identity key's grant
//! seal, the agent key's request seal, and the signed map its objects
//! are opened with.

use hl_identity::cbor::{self, map, Value};
use hl_identity::keys::{DELEGATION_GRANT_DOMAIN, DELEGATION_REQUEST_DOMAIN};
use hl_identity::{AgentKey, Error, IdentityKey, SignedMap};
use serde_json::Value as Json;

const VECTORS: &str = include_str!("../vectors/identity-test-vectors.json");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Every `pub const ...DOMAIN: &str` in this crate's source, read from
/// the source so a domain added later is checked without being listed.
fn exported_domains() -> Vec<String> {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut domains = Vec::new();
    for file in std::fs::read_dir(src).unwrap() {
        for line in std::fs::read_to_string(file.unwrap().path())
            .unwrap()
            .lines()
        {
            let line = line.trim();
            if line.starts_with("pub const ") && line.contains("DOMAIN: &str = \"") {
                let literal = line.split('"').nth(1).unwrap();
                domains.push(literal.to_owned());
            }
        }
    }
    domains
}

type Seal = Box<dyn Fn(Value) -> Result<Vec<u8>, Error>>;

/// Each key type's delegation seal, with its domain and public key.
fn seals() -> Vec<(Seal, &'static str, [u8; 32])> {
    let identity = IdentityKey::from_seed(&[1; 32]);
    let agent = AgentKey::from_seed(&[1; 32]);
    let (ip, ap) = (identity.public(), agent.public());
    vec![
        (
            Box::new(move |m| identity.seal_delegation_grant(m)),
            DELEGATION_GRANT_DOMAIN,
            ip,
        ),
        (
            Box::new(move |m| agent.seal_delegation_request(m)),
            DELEGATION_REQUEST_DOMAIN,
            ap,
        ),
    ]
}

#[test]
fn a_delegation_seal_verifies_under_its_own_domain_only() {
    let domains = exported_domains();
    assert!(domains.len() >= 27, "only {} domains found", domains.len());
    for (seal, own, public) in seals() {
        let unsigned = map(vec![
            ("v", Some(Value::Uint(1))),
            ("scopes", Some(Value::Text("a:b:c".into()))),
        ]);
        let bytes = seal(unsigned.clone()).unwrap();
        let decoded = cbor::decode_canonical(&bytes).unwrap();
        assert_eq!(
            cbor::encode(&decoded.without("sig")),
            cbor::encode(&unsigned)
        );
        let opened = SignedMap::open(&bytes).unwrap();
        assert_eq!(opened.verify(&public, own), Ok(()));
        for domain in domains
            .iter()
            .map(String::as_str)
            .filter(|d| d != &own)
            .chain(["", "hl-delegation/grant/v2", "hl-delegation/request/v2"])
        {
            assert_eq!(
                opened.verify(&public, domain),
                Err(Error::BadSignature),
                "{own} under {domain:?}"
            );
        }
    }
}

#[test]
fn a_delegation_seal_refuses_what_is_not_an_unsigned_map() {
    let signed = map(vec![
        ("v", Some(Value::Uint(1))),
        ("sig", Some(Value::Bytes(vec![0; 64]))),
    ]);
    for (seal, own, _) in seals() {
        for (unsigned, refusal) in [
            (Value::Uint(1), Error::NotAMap),
            (Value::Array(vec![]), Error::NotAMap),
            (signed.clone(), Error::BadField("sig")),
        ] {
            assert_eq!(seal(unsigned.clone()), Err(refusal), "{own}: {unsigned:?}");
        }
    }
}

#[test]
fn open_refuses_anything_but_a_v1_map_with_a_64_byte_sig() {
    let sig = || Some(Value::Bytes(vec![0; 64]));
    for (bytes, refusal) in [
        (
            map(vec![("v", Some(Value::Uint(0))), ("sig", sig())]),
            Error::UnsupportedVersion(0),
        ),
        (
            map(vec![("v", Some(Value::Uint(2))), ("sig", sig())]),
            Error::UnsupportedVersion(2),
        ),
        (map(vec![("sig", sig())]), Error::MissingField("v")),
        (
            map(vec![("v", Some(Value::Uint(1)))]),
            Error::MissingField("sig"),
        ),
        (
            map(vec![
                ("v", Some(Value::Uint(1))),
                ("sig", Some(Value::Bytes(vec![0; 63]))),
            ]),
            Error::BadField("sig"),
        ),
        (Value::Array(vec![Value::Uint(1)]), Error::NotAMap),
    ]
    .map(|(v, e)| (cbor::encode(&v), e))
    {
        assert_eq!(
            SignedMap::open(&bytes).err(),
            Some(refusal.clone()),
            "{refusal}"
        );
    }
}

#[test]
fn keys_lists_a_key_that_is_not_text() {
    let Value::Map(mut entries) = map(vec![
        ("v", Some(Value::Uint(1))),
        ("sig", Some(Value::Bytes(vec![0; 64]))),
    ]) else {
        unreachable!()
    };
    entries.push((Value::Uint(7), Value::Uint(0)));
    let opened = SignedMap::open(&cbor::encode(&Value::Map(entries))).unwrap();
    assert!(opened.keys().any(|k| *k == Value::Uint(7)));
    assert_eq!(opened.keys().count(), 3);
}

#[test]
fn every_vector_object_opens_to_its_map_and_verifies_by_one_key() {
    let v: Json = serde_json::from_str(VECTORS).unwrap();
    let keys: Vec<[u8; 32]> = v["keys"]
        .as_object()
        .unwrap()
        .values()
        .map(|k| unhex(k["public_hex"].as_str().unwrap()).try_into().unwrap())
        .collect();
    let mut opened = 0;
    for (name, obj) in v.as_object().unwrap() {
        let (Some(signed), Some(domain), None) = (
            obj.get("signed_hex").and_then(Json::as_str),
            obj.get("domain").and_then(Json::as_str),
            obj.get("ack_hex"),
        ) else {
            continue;
        };
        let bytes = unhex(signed);
        let env = SignedMap::open(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
        let Value::Map(entries) = cbor::decode_canonical(&bytes).unwrap() else {
            panic!("{name}: not a map")
        };
        assert!(env.keys().eq(entries.iter().map(|(k, _)| k)), "{name}");
        for (k, value) in &entries {
            let Value::Text(k) = k else { continue };
            assert_eq!(env.get(k), Some(value), "{name}.{k}");
        }
        let signers = keys
            .iter()
            .filter(|k| env.verify(k, domain).is_ok())
            .count();
        assert_eq!(signers, 1, "{name}");
        let other = format!("{domain}x");
        assert!(
            keys.iter().all(|k| env.verify(k, &other).is_err()),
            "{name}"
        );
        opened += 1;
    }
    assert!(opened >= 20, "only {opened} vector objects found");
}

#[test]
fn a_map_out_of_canonical_order_is_refused() {
    let v: Json = serde_json::from_str(VECTORS).unwrap();
    let bytes = unhex(v["card"]["signed_hex"].as_str().unwrap());
    let Value::Map(entries) = cbor::decode_canonical(&bytes).unwrap() else {
        panic!("a card is a map")
    };
    assert!(entries.len() < 24, "one-byte map head");
    let mut reversed = vec![0xa0 | entries.len() as u8];
    for (k, value) in entries.iter().rev() {
        reversed.extend(cbor::encode(k));
        reversed.extend(cbor::encode(value));
    }
    assert!(SignedMap::open(&bytes).is_ok());
    assert_eq!(
        SignedMap::open(&reversed).err(),
        Some(Error::Cbor(cbor::CborError::NotCanonical))
    );
}
