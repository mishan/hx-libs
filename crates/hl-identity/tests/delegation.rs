//! What hl-delegation takes from this crate: the identity key's grant
//! signature, and the signed-map envelope its objects are opened with.

use hl_identity::cbor::{self, Value};
use hl_identity::keys::{verify_domain, DELEGATION_GRANT_DOMAIN};
use hl_identity::signed::Envelope;
use hl_identity::{
    attestation, card, cert, enroll, envelope, friendship, handover, message, proof, registrar,
    Error, IdentityKey,
};
use serde_json::Value as Json;

const VECTORS: &str = include_str!("../vectors/identity-test-vectors.json");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn a_grant_signature_verifies_under_the_grant_domain_only() {
    let key = IdentityKey::from_seed(&[1; 32]);
    let body = b"a grant without its sig";
    let sig = key.sign_delegation_grant(body);
    assert_eq!(
        verify_domain(&key.public(), DELEGATION_GRANT_DOMAIN, body, &sig),
        Ok(())
    );

    let rotate_ack = format!("{}/ack", registrar::ROTATE_DOMAIN);
    let others = [
        card::DOMAIN,
        cert::DOMAIN,
        attestation::DOMAIN,
        enroll::DOMAIN,
        enroll::CLAIM_DOMAIN,
        proof::DOMAIN,
        proof::SERVER_DOMAIN,
        proof::TRTP_SERVER_DOMAIN,
        proof::DEVICE_DOMAIN,
        friendship::OFFER_DOMAIN,
        friendship::ACCEPT_DOMAIN,
        friendship::WITHDRAW_DOMAIN,
        friendship::PAIR_DOMAIN,
        envelope::DOMAIN,
        envelope::PUT_DOMAIN,
        registrar::REGISTER_DOMAIN,
        registrar::REVOKE_DEVICE_DOMAIN,
        registrar::REVOKE_IDENTITY_DOMAIN,
        registrar::ROTATE_DOMAIN,
        &rotate_ack,
        registrar::FREEZE_DOMAIN,
        registrar::REVOKE_ATTESTATION_DOMAIN,
        registrar::DEVICE_EPOCH_DOMAIN,
        registrar::RECORDS_DOMAIN,
        registrar::LOG_DOMAIN,
        registrar::STATS_DOMAIN,
        message::MESSAGE_DOMAIN,
        message::CHAT_DOMAIN,
        message::NEWS_DOMAIN,
        handover::DOMAIN,
        "hl-delegation/request/v1",
        "hl-delegation/grant/v2",
        "",
    ];
    for domain in others {
        assert_eq!(
            verify_domain(&key.public(), domain, body, &sig),
            Err(Error::BadSignature),
            "{domain:?}"
        );
    }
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
        let env = Envelope::open(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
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
    assert!(Envelope::open(&bytes).is_ok());
    assert_eq!(
        Envelope::open(&reversed).err(),
        Some(Error::Cbor(cbor::CborError::NotCanonical))
    );
}
