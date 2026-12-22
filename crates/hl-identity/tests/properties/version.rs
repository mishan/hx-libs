//! A version nobody defined is refused (P5).

use hl_identity::cbor::Value;
use hl_identity::{Error, Friendship};

use crate::catalog::{
    items, members, readers, reseal, sealed_plaintext, with_key, world, Item, Kind,
};

/// `item` at version `v`, every way its kind carries one: its own `v`,
/// each member's for a friendship, and for a sealed box both its form
/// byte and the `v` of the map inside it.
fn at_version(item: &Item, v: u64) -> Vec<Vec<u8>> {
    let w = world();
    match item.kind {
        Kind::Friendship => {
            let [offer, acceptance] = members(&item.bytes);
            vec![
                Friendship::encode(&with_key(&offer, "v", Value::Uint(v)), &acceptance),
                Friendship::encode(&offer, &with_key(&acceptance, "v", Value::Uint(v))),
            ]
        }
        Kind::Sealed => {
            let mut form = item.bytes.clone();
            form[0] = v as u8;
            let (plaintext, deniable) = sealed_plaintext(w, &item.bytes);
            let inner = with_key(&plaintext, "v", Value::Uint(v));
            vec![form, reseal(w, &inner, deniable)]
        }
        // A closed map with no `v`: its key envelope's covers it.
        Kind::Kdf => vec![],
        _ => vec![with_key(&item.bytes, "v", Value::Uint(v))],
    }
}

/// Every object rewritten to `v = 0`, which no document defines, or to
/// one past the newest its reader knows, is refused as that version
/// (`hotline-ng-identity.md` §3.1), by every parser of its kind,
/// including those that read no signed envelope: the bundle, the key
/// envelope, a sealed box's form byte and a deniable box's plaintext.
#[test]
fn unknown_versions_are_refused() {
    let w = world();
    for item in items() {
        for v in [0, item.kind.newest() + 1] {
            let variants = at_version(item, v);
            assert!(
                !variants.is_empty() || item.kind == Kind::Kdf,
                "{} has no version to change",
                item.path
            );
            for (n, bytes) in variants.iter().enumerate() {
                for parser in readers(item.kind) {
                    assert_eq!(
                        parser.read(w, &item.input(bytes, &item.texts)),
                        Err(Error::UnsupportedVersion(v)),
                        "{} at v = {v} ({n}), by {}",
                        item.path,
                        parser.name
                    );
                }
            }
        }
    }
}
