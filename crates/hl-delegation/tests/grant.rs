mod common;

use common::{hex, issuer, other, precedence, refusals, term_refusals, unhex, Terms};
use hl_delegation::grant::{Grant, GrantError};
use hl_delegation::request::Request;
use hl_identity::cbor::{self, Value};
use hl_identity::envelope::Kdf;
use hl_identity::friendship::Withdrawal;
use hl_identity::{
    Article, Attestation, Bundle, Card, ChatLine, DeviceCert, DeviceEpoch, DeviceProof,
    DeviceRevocation, EnrollRequest, EnvelopePut, Error, Handover, IdentityRevocation, KeyEnvelope,
    LoginProof, PrivateMessage, Record, RegisterRequest, Rotation, ServerChallenge, SessionClaim,
    Signed, SignedMap,
};
use serde_json::Value as Json;
use sha2::{Digest, Sha256};

const GRANT_VECTORS: &str = include_str!("../vectors/grant-vectors.json");
const REQUEST_VECTORS: &str = include_str!("../vectors/request-vectors.json");
const IDENTITY_VECTORS: &str = include_str!("../../hl-identity/vectors/identity-test-vectors.json");

#[test]
fn a_signed_grant_parses_to_its_terms_and_is_named_by_its_bytes() {
    let t = Terms::base();
    let signed = t.sign().unwrap();
    assert_eq!(
        signed.bytes(),
        t.seal(),
        "sign builds exactly the table's map"
    );
    let g = Grant::parse(signed.bytes()).unwrap();
    assert_eq!(g, signed);
    assert_eq!(*g.issuer(), issuer().public());
    assert_eq!(*g.agent(), t.agent);
    assert_eq!(g.aud(), t.aud);
    let scopes: Vec<String> = g.scopes().iter().map(|s| s.to_string()).collect();
    assert_eq!(scopes, t.scopes);
    assert_eq!((g.nbf(), g.exp()), (t.nbf, t.exp));
    assert_eq!(g.name(), <[u8; 32]>::from(Sha256::digest(signed.bytes())));
}

#[test]
fn each_check_broken_alone_is_refused_with_its_own_error() {
    assert!(Grant::parse(&Terms::base().seal()).is_ok());
    let cases = refusals();
    assert!(cases.len() >= 40, "{}", cases.len());
    for (name, bytes, want) in cases {
        assert_eq!(Grant::parse(&bytes), Err(want), "{name}");
    }
}

#[test]
fn sign_refuses_what_parse_refuses() {
    assert!(Terms::base().sign().is_ok());
    for (name, t, want) in term_refusals() {
        assert_eq!(t.sign(), Err(want), "{name}");
    }
}

#[test]
fn the_first_failing_check_is_reported() {
    for (name, bytes, want) in precedence() {
        assert_eq!(Grant::parse(&bytes), Err(want), "{name}");
    }
}

/// I3: each field changed to another value of its type, re-encoded
/// canonically under the old `sig`, is refused; so is an added key.
#[test]
fn a_tampered_grant_is_refused() {
    let Value::Map(entries) = cbor::decode_canonical(&Terms::base().seal()).unwrap() else {
        unreachable!()
    };
    let signature = Err(GrantError::Signature(Error::BadSignature));
    let swaps: Vec<(&str, Value, Result<Grant, GrantError>)> = vec![
        (
            "issuer",
            Value::Bytes(other().public().to_vec()),
            signature.clone(),
        ),
        (
            "agent",
            Value::Bytes(other().public().to_vec()),
            signature.clone(),
        ),
        (
            "aud",
            Value::Array(vec![Value::Text("builds.a1".into())]),
            signature.clone(),
        ),
        (
            "scopes",
            Value::Array(vec![Value::Text("*:*:*".into())]),
            signature.clone(),
        ),
        ("nbf", Value::Uint(1_800_000_001), signature.clone()),
        ("exp", Value::Uint(1_800_086_399), signature.clone()),
        (
            "v",
            Value::Uint(2),
            Err(GrantError::Open(Error::UnsupportedVersion(2))),
        ),
    ];
    let mut swapped: Vec<&str> = swaps.iter().map(|s| s.0).collect();
    let mut fields: Vec<&str> = entries
        .iter()
        .filter_map(|(k, _)| match k {
            Value::Text(t) if t != "sig" => Some(t.as_str()),
            _ => None,
        })
        .collect();
    swapped.sort();
    fields.sort();
    assert_eq!(swapped, fields, "every signed field is tampered with");
    for (k, value, want) in swaps {
        let tampered = common::with(entries.clone(), Value::Text(k.into()), Some(value));
        assert_eq!(
            Grant::parse(&cbor::encode(&Value::Map(tampered))),
            want,
            "{k}"
        );
    }
    for key in [
        Value::Text("note".into()),
        Value::Uint(7),
        Value::Bytes(vec![]),
    ] {
        let added = common::with(entries.clone(), key.clone(), Some(Value::Uint(0)));
        let bytes = cbor::encode(&Value::Map(added));
        assert_eq!(Grant::parse(&bytes), Err(GrantError::UnknownKey), "{key:?}");
    }
    let by_other = common::seal(&other(), Terms::base().entries());
    assert_eq!(Grant::parse(&by_other), signature);
}

/// Every hex string in the identity vectors: keys, signatures and whole
/// objects alike.
fn identity_byte_strings() -> Vec<Vec<u8>> {
    fn walk(j: &Json, out: &mut Vec<Vec<u8>>) {
        match j {
            Json::String(s) if s.len() % 2 == 0 && s.bytes().all(|b| b.is_ascii_hexdigit()) => {
                out.push(unhex(s))
            }
            Json::Array(items) => items.iter().for_each(|i| walk(i, out)),
            Json::Object(m) => m.values().for_each(|v| walk(v, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(&serde_json::from_str(IDENTITY_VECTORS).unwrap(), &mut out);
    out
}

/// I4: no grant or request vector, valid or not, parses as the other or
/// as an hl-identity object, and no byte string of the identity vectors
/// parses as either.
#[test]
fn grants_requests_and_identity_objects_are_never_confused() {
    let v: Json = serde_json::from_str(GRANT_VECTORS).unwrap();
    let grants: Vec<Vec<u8>> = ["valid", "refused"]
        .iter()
        .flat_map(|k| v[k].as_array().unwrap())
        .map(|g| unhex(g["grant_hex"].as_str().unwrap()))
        .collect();
    let v: Json = serde_json::from_str(REQUEST_VECTORS).unwrap();
    let requests: Vec<Vec<u8>> = v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| unhex(r["request_hex"].as_str().unwrap()))
        .collect();
    assert!(grants.iter().filter(|g| Grant::parse(g).is_ok()).count() >= 4);
    assert!(
        requests
            .iter()
            .filter(|r| Request::parse(r).is_ok())
            .count()
            >= 20
    );
    for g in &grants {
        assert!(Request::parse(g).is_err(), "{} parses as a request", hex(g));
    }
    for r in &requests {
        assert!(Grant::parse(r).is_err(), "{} parses as a grant", hex(r));
    }
    let at = 1_800_000_000;
    for g in grants.iter().chain(&requests) {
        let parsed = [
            Card::parse(g).is_ok(),
            DeviceCert::parse(g).is_ok(),
            Attestation::parse(g).is_ok(),
            Bundle::parse(g).is_ok(),
            LoginProof::parse(g).is_ok(),
            DeviceProof::parse(g).is_ok(),
            ServerChallenge::parse(g).is_ok(),
            ServerChallenge::parse_trtp(g).is_ok(),
            EnrollRequest::parse(g).is_ok(),
            SessionClaim::parse(g, &[0; 32]).is_ok(),
            Kdf::parse(g).is_ok(),
            KeyEnvelope::parse(g).is_ok(),
            EnvelopePut::parse(g).is_ok(),
            RegisterRequest::parse(g).is_ok(),
            DeviceRevocation::parse(g).is_ok(),
            IdentityRevocation::parse(g).is_ok(),
            Rotation::parse(g).is_ok(),
            DeviceEpoch::parse(g).is_ok(),
            Record::parse(g, None).is_ok(),
            Handover::parse(g).is_ok(),
            Signed::<PrivateMessage>::parse(g, at).is_ok(),
            Signed::<ChatLine>::parse(g, at).is_ok(),
            Signed::<Article>::parse(g, at).is_ok(),
            Withdrawal::parse(g, at, |_| 0).is_ok(),
        ];
        assert!(!parsed.contains(&true), "{} parses as {parsed:?}", hex(g));
    }

    let objects = identity_byte_strings();
    let maps = objects
        .iter()
        .filter(|b| SignedMap::open(b).is_ok())
        .count();
    assert!(
        maps >= 40,
        "only {maps} identity objects open as signed maps"
    );
    for b in &objects {
        assert!(Grant::parse(b).is_err(), "{} parses as a grant", hex(b));
        assert!(Request::parse(b).is_err(), "{} parses as a request", hex(b));
    }
}
