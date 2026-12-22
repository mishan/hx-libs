//! No altered copy of an object is read (P3).

use hl_identity::message::canonicalize;

use crate::catalog::{
    catalog, in_rejects, items, object_paths, readers, world, Item, Kind, NOT_OBJECT_KEYS,
};

/// Where a box is altered: its form byte, each end of the sender key a
/// deniable box carries, of its encapsulated key and of its ciphertext.
/// The bytes between are the middle of a key or of the ciphertext, which
/// HPKE's key schedule and AES-GCM's tag bind as a whole: a box that
/// opened whatever they said would be broken HPKE, not this crate.
fn sealed_positions(bytes: &[u8]) -> Vec<usize> {
    let enc = if bytes[0] == hl_identity::sealed::DENIABLE_BOX {
        33
    } else {
        1
    };
    let mut at = vec![0, enc, enc + 31, enc + 32, bytes.len() - 1];
    if enc == 33 {
        at.extend([1, 32]);
    }
    at
}

fn read_by_all(item: &Item, bytes: &[u8], texts: &[String]) -> Vec<(&'static str, bool)> {
    let w = world();
    readers(item.kind)
        .map(|p| (p.name, p.read(w, &item.input(bytes, texts)).is_ok()))
        .collect()
}

/// Every object, read untouched with its real context, is accepted; with
/// any one bit of its low or high end flipped in any byte, it is
/// refused by every parser of its kind. A detached or link form's texts
/// are canonicalized before they are checked (`e2e-messages.md` §3.1),
/// so a text altered only in its line endings still reads.
///
/// Not here: a key envelope, which only its AEAD under an Argon2 key
/// protects, and a kdf, which is unsigned and any of whose salts is valid.
#[test]
fn no_altered_copy_is_read() {
    for item in items()
        .iter()
        .filter(|i| !matches!(i.kind, Kind::KeyEnvelope | Kind::Kdf))
    {
        let name = &item.path;
        for (parser, ok) in read_by_all(item, &item.bytes, &item.texts) {
            assert!(ok, "{name} untouched is not read by {parser}");
        }
        let positions = match item.kind {
            Kind::Sealed => sealed_positions(&item.bytes),
            _ => (0..item.bytes.len()).collect(),
        };
        let mut tried = 0;
        for at in positions {
            for mask in [0x01, 0x80] {
                let mut bytes = item.bytes.clone();
                bytes[at] ^= mask;
                for (parser, ok) in read_by_all(item, &bytes, &item.texts) {
                    assert!(
                        !ok,
                        "{name} with byte {at} ^ {mask:#04x} is read by {parser}"
                    );
                }
                tried += 1;
            }
        }
        for (t, text) in item.texts.iter().enumerate() {
            for at in 0..text.len() {
                for mask in [0x01, 0x80] {
                    let mut altered = text.clone().into_bytes();
                    altered[at] ^= mask;
                    let Ok(altered) = String::from_utf8(altered) else {
                        continue;
                    };
                    // Whether parsers canonicalize the texts they are
                    // handed; canonicalize itself is tested in message.rs.
                    let same = canonicalize(&altered) == canonicalize(text);
                    let mut texts = item.texts.clone();
                    texts[t] = altered;
                    for (parser, ok) in read_by_all(item, &item.bytes, &texts) {
                        assert_eq!(
                            ok, same,
                            "{name} with text {t} byte {at} ^ {mask:#04x}, by {parser}"
                        );
                    }
                    tried += 1;
                }
            }
        }
        assert!(tried > 0, "{name} was never altered");
    }
}

/// The tamper property is only as wide as the catalog: every object in
/// the vector files is in it, a case refused by design, under a reject
/// list, or under a key [`NOT_OBJECT_KEYS`] names, and every one is of a
/// kind some parser reads. An object nested in another's `fields` is
/// claimed by an object in the catalog with its bytes.
#[test]
fn every_vector_object_is_in_the_catalog() {
    let w = world();
    let mut paths = Vec::new();
    object_paths("identity", &w.identity, "", false, &mut paths);
    object_paths("handover", &w.handover, "", false, &mut paths);
    let (items, refused) = catalog();
    for i in items {
        assert!(readers(i.kind).next().is_some(), "nothing reads {}", i.path);
    }
    let key = |p: &str| p.rsplit('.').next().unwrap().to_owned();
    let unclaimed: Vec<&String> = paths
        .iter()
        .filter(|(p, bytes)| {
            let nested = p.contains(".fields.");
            !items
                .iter()
                .any(|i| &i.path == p || (nested && &i.bytes == bytes))
                && !refused.contains(p)
                && !in_rejects(p)
                && !NOT_OBJECT_KEYS.contains(&key(p).as_str())
        })
        .map(|(p, _)| p)
        .collect();
    assert!(
        unclaimed.is_empty(),
        "objects no property reads: {unclaimed:#?}"
    );
    for k in NOT_OBJECT_KEYS {
        assert!(paths.iter().any(|(p, _)| key(p) == *k), "{k} names nothing");
    }
}
