//! Each size bound is where it says (P8).

use hl_identity::cbor::{self, Value};
use hl_identity::message::{Article, ChatLine, Object, PrivateMessage, PAD_SIZES};
use hl_identity::registrar::{
    LIST_MAX_BYTES, REGISTER_MAX_BYTES, REVOKE_DEVICE_MAX_BYTES, SMALL_RECORD_MAX_BYTES,
    STATS_MAX_BYTES,
};
use hl_identity::sealed::{self, DENIABLE_BOX, OVERHEAD, SIGNED_BOX};
use hl_identity::{attestation, bundle, card, cert, enroll, envelope, friendship, message};
use hl_identity::{Error, Friendship};
use sha2::{Digest, Sha256};

use crate::catalog::{
    domain_of, in_form, item, map_entries, members, readers, seal, seed, with_key, world, Form,
    Item, Kind,
};

/// How a valid object of a given size is made from a row's object.
enum Make {
    /// Padded and signed again under its domain by these keys, into `sig`
    /// and `ack`.
    Signed(&'static [&'static str]),
    Unsigned,
    /// A message's whole map, padded and signed, in this form.
    Message(Form),
    Friendship,
    /// Nothing: the type is closed and its fields fixed in size.
    None,
}

use Make::{Message, Signed, Unsigned};

#[rustfmt::skip]
const BOUNDS: &[(&str, usize, Make)] = &[
    ("identity:device_cert.signed_hex", cert::MAX_BYTES, Signed(&["identity"])),
    ("identity:card.signed_hex", card::MAX_BYTES, Signed(&["identity"])),
    ("identity:attestation.signed_hex", attestation::MAX_BYTES, Signed(&["registrar"])),
    ("identity:enroll_request.signed_hex", enroll::MAX_BYTES, Signed(&["device"])),
    ("identity:enroll_session_claim.signed_hex", enroll::MAX_CLAIM_BYTES, Signed(&["identity"])),
    ("identity:register.signed_hex", REGISTER_MAX_BYTES, Signed(&["identity"])),
    ("identity:revoke_device.signed_hex", REVOKE_DEVICE_MAX_BYTES, Signed(&["identity"])),
    ("identity:revoke_identity.signed_hex", SMALL_RECORD_MAX_BYTES, Signed(&["other"])),
    ("identity:device_epoch.signed_hex", SMALL_RECORD_MAX_BYTES, Signed(&["identity"])),
    ("identity:freeze.signed_hex", SMALL_RECORD_MAX_BYTES, Signed(&["registrar"])),
    ("identity:revoke_attestation.signed_hex", SMALL_RECORD_MAX_BYTES, Signed(&["registrar"])),
    ("identity:rotate.signed_hex", SMALL_RECORD_MAX_BYTES, Signed(&["identity", "successor"])),
    ("identity:records.signed_hex", LIST_MAX_BYTES, Signed(&["registrar"])),
    ("built:log", LIST_MAX_BYTES, Signed(&["registrar"])),
    ("built:stats", STATS_MAX_BYTES, Signed(&["registrar"])),
    ("identity:envelope.cases[0].delete_signed_hex", envelope::PUT_MAX_BYTES, Signed(&["identity"])),
    ("identity:envelope.cases[0].envelope_hex", envelope::MAX_BYTES, Unsigned),
    ("identity:envelope.cases[0].kdf_hex", envelope::KDF_MAX_BYTES, Make::None),
    ("identity:bundle.encoded_hex", bundle::MAX_BYTES, Unsigned),
    ("identity:friend_objects.offer.signed_hex", friendship::MAX_BYTES, Signed(&["device"])),
    ("identity:friend_objects.acceptance.signed_hex", friendship::MAX_BYTES, Signed(&["other_device"])),
    ("identity:friend_objects.withdrawal_by_offerer.signed_hex", friendship::MAX_BYTES, Signed(&["device"])),
    ("identity:friend_objects.friendship.array_hex", friendship::FRIENDSHIP_MAX_BYTES, Make::Friendship),
    ("identity:chat_lobby.signed_hex", ChatLine::WHOLE_MAX_BYTES, Message(Form::Whole)),
    ("identity:chat_lobby.signed_hex", message::DETACHED_MAX_BYTES, Message(Form::Detached)),
    ("identity:chat_lobby.signed_hex", message::LINK_MAX_BYTES, Message(Form::Link)),
    ("identity:private_message.signed_hex", PrivateMessage::WHOLE_MAX_BYTES, Message(Form::Whole)),
    ("identity:private_message.signed_hex", message::DETACHED_MAX_BYTES, Message(Form::Detached)),
    ("identity:private_message.signed_hex", message::LINK_MAX_BYTES, Message(Form::Link)),
    ("identity:article_signed_parent.signed_hex", Article::WHOLE_MAX_BYTES, Message(Form::Whole)),
    ("identity:article_signed_parent.signed_hex", message::DETACHED_MAX_BYTES, Message(Form::Detached)),
    ("identity:article_signed_parent.signed_hex", message::LINK_MAX_BYTES, Message(Form::Link)),
];

type Entries = Vec<(Value, Value)>;

/// `base`, a map, with a pad of `len` bytes and a one- or two-byte
/// `pad2`, signed again under `domain` by `signers`; without signers it
/// stays unsigned.
fn padded(base: &[u8], domain: &str, signers: &[&str], len: usize, wide: bool) -> Vec<u8> {
    let mut entries = map_entries(base);
    entries.retain(|(k, _)| !matches!(k, Value::Text(k) if k == "sig" || k == "ack"));
    entries.push((Value::Text("pad".into()), Value::Bytes(vec![0x70; len])));
    let pad2 = Value::Uint(if wide { 24 } else { 0 });
    entries.push((Value::Text("pad2".into()), pad2));
    let ack = format!("{domain}/ack");
    let keys: Vec<_> = [domain, &ack]
        .into_iter()
        .zip(signers)
        .map(|(d, k)| (d, seed(k)))
        .collect();
    match signers {
        [] => cbor::encode(&Value::Map(entries)),
        _ => seal(entries, &keys),
    }
}

/// What `make` builds that is exactly `n` bytes, from a pad and a
/// second pad one byte wider or not, which covers the lengths a pad's
/// head skips as it widens.
fn exactly(n: usize, make: impl Fn(usize, bool) -> Vec<u8>) -> Vec<u8> {
    let base = make(0, false).len();
    let room = n
        .checked_sub(base)
        .unwrap_or_else(|| panic!("{base} bytes unpadded, over {n}"));
    [0, 1, 2, 4]
        .into_iter()
        .filter_map(|head| room.checked_sub(head))
        .flat_map(|len| [(len, false), (len, true)])
        .map(|(len, wide)| make(len, wide))
        .find(|b| b.len() == n)
        .unwrap_or_else(|| panic!("no pad makes {n} bytes"))
}

fn without(mut entries: Entries, keys: &[&str]) -> Entries {
    entries.retain(|(k, _)| !keys.iter().any(|key| *k == Value::Text((*key).into())));
    entries
}

/// A message's whole map in `form`: without its texts, and as a link
/// with its certificate's hash in place of the certificate.
fn in_message_form(kind: Kind, form: Form, entries: Entries) -> Entries {
    let texts: &[&str] = match kind {
        Kind::Article(_) => &Article::TEXT_KEYS,
        Kind::Private(_) => &PrivateMessage::TEXT_KEYS,
        _ => &ChatLine::TEXT_KEYS,
    };
    let cert = entries.iter().find_map(|(k, v)| match (k, v) {
        (Value::Text(k), Value::Bytes(c)) if k == "cert" => Some(Sha256::digest(c).to_vec()),
        _ => None,
    });
    match form {
        Form::Whole => entries,
        Form::Detached => without(entries, texts),
        Form::Link => {
            let mut entries = without(entries, &[texts, &["cert"]].concat());
            entries.push((
                Value::Text("cert_sha256".into()),
                Value::Bytes(cert.unwrap()),
            ));
            entries
        }
    }
}

/// A valid object of exactly `n` bytes, from `item`.
fn object(make: &Make, item: &Item, n: usize) -> Option<Vec<u8>> {
    let signed = |base: &[u8], domain, signers: &[&str], n| {
        exactly(n, |len, wide| padded(base, domain, signers, len, wide))
    };
    Some(match make {
        Signed(signers) => signed(&item.bytes, domain_of(item.kind), signers, n),
        Unsigned => signed(&item.bytes, "", &[], n),
        Message(form) => exactly(n, |len, wide| {
            // An article with a parent has no link form within the bound.
            let parentless = without(map_entries(&item.bytes), &["parent"]);
            let base = match form {
                Form::Link => cbor::encode(&Value::Map(parentless)),
                _ => item.bytes.clone(),
            };
            let whole = padded(&base, domain_of(item.kind), &["device"], len, wide);
            let entries = in_message_form(item.kind, *form, map_entries(&whole));
            cbor::encode(&Value::Map(entries))
        }),
        // Two members at most a friend object's bound each: an acceptance
        // at the bound naming an offer of whatever size makes `n`.
        Make::Friendship => {
            let [offer, acceptance] = members(&item.bytes);
            let accept_len = friendship::MAX_BYTES;
            let offer = signed(
                &offer,
                friendship::OFFER_DOMAIN,
                &["device"],
                n - 7 - accept_len,
            );
            let hash = Value::Bytes(Sha256::digest(&offer).to_vec());
            let named = with_key(&acceptance, "offer", hash);
            let acceptance = signed(
                &named,
                friendship::ACCEPT_DOMAIN,
                &["other_device"],
                accept_len,
            );
            Friendship::encode(&offer, &acceptance)
        }
        Make::None => return None,
    })
}

/// Every bounded parser reads an object of exactly its bound, and refuses
/// one byte more as too large, before reading anything else of it: a
/// valid object one byte over, and one of nothing but empty-map heads.
///
/// `LoginProof`, `DeviceProof`, `ServerChallenge` and `Handover` have no
/// bound to check: hxd-ng#541.
#[test]
fn each_bound_is_where_it_says() {
    let w = world();
    for (path, max, make) in BOUNDS {
        let item = item(path);
        let (kind, context) = match make {
            Message(form) => (
                in_form(item.kind, *form),
                crate::catalog::item(&path.replace("signed_hex", "detached_hex")),
            ),
            _ => (item.kind, item),
        };
        let parsers: Vec<_> = readers(kind).collect();
        assert!(!parsers.is_empty(), "nothing reads {path} as {kind:?}");
        let at = object(make, item, *max);
        let over = object(make, item, max + 1);
        for p in parsers {
            let read = |bytes: &[u8]| p.read(w, &context.input(bytes, &context.texts));
            let name = format!("{} at {path}", p.name);
            // `Record::parse` learns a record's kind, and so its bound,
            // only by decoding it; before, it holds any to the largest
            // kind's.
            let before = match p.name {
                "Record::parse" => REVOKE_DEVICE_MAX_BYTES,
                _ => *max,
            };
            assert_eq!(
                read(&vec![0xa0; before + 1]),
                Err(Error::TooLarge),
                "{name}"
            );
            match (&at, &over) {
                (Some(at), Some(over)) => {
                    assert_eq!((at.len(), over.len()), (*max, max + 1), "{name}");
                    assert_eq!(read(at), Ok(()), "{name}: {max} bytes");
                    assert_eq!(
                        read(over),
                        Err(Error::TooLarge),
                        "{name}: {} bytes",
                        max + 1
                    );
                }
                _ => assert_ne!(read(&vec![0xa0; *max]), Err(Error::TooLarge), "{name}"),
            }
        }
    }
}

/// A sealed box is as long as a padded plaintext and its overhead, for
/// each size a plaintext is padded to, and a reader refuses any other
/// length before it opens one (`e2e-messages.md` §3.7).
#[test]
fn a_sealed_box_is_a_padded_size() {
    let open = readers(Kind::Sealed).next().unwrap();
    let context = item("identity:sealed_message.sealed_hex");
    let read = |bytes: &[u8]| open.read(world(), &context.input(bytes, &[]));
    for (form, size) in [SIGNED_BOX, DENIABLE_BOX]
        .into_iter()
        .flat_map(|f| PAD_SIZES.map(|s| (f, s)))
    {
        let len = size + OVERHEAD;
        let sized = |n| [&[form][..], &vec![0; n - 1]].concat();
        assert_eq!(sealed::check_len(form, len), Ok(()), "{len}");
        assert_eq!(read(&sized(len)), Err(Error::OpenFailed), "{len}");
        for n in [len - 1, len + 1] {
            assert_eq!(
                sealed::check_len(form, n),
                Err(Error::BadField("padding")),
                "{n}"
            );
            assert_eq!(read(&sized(n)), Err(Error::BadField("padding")), "{n}");
        }
    }
}
