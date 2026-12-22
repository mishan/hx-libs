//! An object has one signature (P6).

use hl_identity::cbor::Value;
use hl_identity::{Error, Friendship};

use crate::catalog::{
    items, map_entries, members, readers, reseal, sealed_plaintext, with_key, world, Item, Kind,
};

/// The group order, little-endian (RFC 8032 §5.1).
const L: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

/// The same signature with `S + L` for `S`: as valid under a verifier
/// that reduces `S`, and different bytes.
fn s_plus_l(sig: &[u8]) -> Vec<u8> {
    let mut out = sig.to_vec();
    let mut carry = 0u16;
    for (s, l) in out[32..].iter_mut().zip(L) {
        let sum = u16::from(*s) + u16::from(l) + carry;
        *s = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0, "S < L, so S + L fits in 256 bits");
    out
}

/// `bytes`, a map, with each signature it carries altered in turn.
fn each_signature(bytes: &[u8]) -> Vec<Vec<u8>> {
    map_entries(bytes)
        .iter()
        .filter_map(|(k, v)| match (k, v) {
            (Value::Text(k), Value::Bytes(sig)) if k == "sig" || k == "ack" => {
                Some(with_key(bytes, k, Value::Bytes(s_plus_l(sig))))
            }
            _ => None,
        })
        .collect()
}

/// `item` with its other signatures. A friendship's offer is named by
/// the hash of its bytes in the acceptance, so only the acceptance's
/// signature is altered there: an altered offer is refused for its hash
/// first. A deniable box and a key envelope carry no signature.
fn malleated(item: &Item) -> Vec<Vec<u8>> {
    let w = world();
    match item.kind {
        Kind::Friendship => {
            let [offer, acceptance] = members(&item.bytes);
            each_signature(&acceptance)
                .iter()
                .map(|a| Friendship::encode(&offer, a))
                .collect()
        }
        Kind::Bundle => {
            let entries = map_entries(&item.bytes);
            ["cert", "card"]
                .into_iter()
                .flat_map(|member| {
                    let inner = entries
                        .iter()
                        .find_map(|(k, v)| match (k, v) {
                            (Value::Text(k), Value::Bytes(b)) if k == member => Some(b),
                            _ => None,
                        })
                        .unwrap();
                    each_signature(inner)
                        .into_iter()
                        .map(move |b| with_key(&item.bytes, member, Value::Bytes(b)))
                })
                .collect()
        }
        Kind::Sealed => match sealed_plaintext(w, &item.bytes) {
            (plaintext, false) => each_signature(&plaintext)
                .iter()
                .map(|p| reseal(w, p, false))
                .collect(),
            (_, true) => vec![],
        },
        Kind::KeyEnvelope | Kind::Kdf => vec![],
        _ => each_signature(&item.bytes),
    }
}

/// Objects are named by the hash of their bytes, so a second valid
/// encoding of one signature would be a second object: every signature
/// with `S + L` in place of `S` is refused as a bad signature.
#[test]
fn a_signature_has_one_encoding() {
    let w = world();
    let mut tried = 0;
    for item in items() {
        for bytes in malleated(item) {
            for parser in readers(item.kind) {
                assert_eq!(
                    parser.read(w, &item.input(&bytes, &item.texts)),
                    Err(Error::BadSignature),
                    "{} with S + L, by {}",
                    item.path,
                    parser.name
                );
                tried += 1;
            }
        }
    }
    assert!(tried > 0);
}
