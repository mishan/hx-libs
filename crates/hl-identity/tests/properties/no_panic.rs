//! Every entry point answers whatever it is handed (P10).

use hl_identity::friendship::{Pair, Withdrawal};
use hl_identity::handover::{self, Pinned};
use hl_identity::message::{self, Article, ChatLine, PrivateMessage, Signed};
use hl_identity::{
    names, proof, registrar, sealed, verify_login, verify_presented, DeviceCert, EnrollRequest,
    Fingerprint, IdentityKey, LoginContext, RecoveryCode, ServerChallenge, SuccessorCode,
};
use proptest::collection::vec;
use proptest::prelude::*;
use proptest::sample::Index;

use crate::catalog::{hex_at, items, str_at, unhex32, world, Input, Item, PARSERS};

/// Everything public that reads bytes or text from outside, handed
/// `bytes`; a panic anywhere fails the property. Results are not looked
/// at: which inputs are refused is the other properties' to say.
fn every_entry_point(bytes: &[u8], context: &Item) {
    let w = world();
    let input = Input {
        bytes,
        texts: &context.texts,
        at: context.at,
        offer: &context.offer,
    };
    for p in PARSERS {
        let _ = p.read(w, &input);
    }

    let _ = hl_identity::cbor::decode_canonical(bytes);
    if let Ok(map) = hl_identity::SignedMap::open(bytes) {
        let _ = (map.keys().count(), map.get("v"));
        let key = IdentityKey::from_seed(&crate::catalog::seed("identity")).public();
        let _ = map.verify(&key, hl_identity::card::DOMAIN);
    }
    for deniable in [false, true] {
        let _ = message::unpad(bytes, deniable);
        // At a pad size, so that the map inside is read.
        let mut padded = bytes.to_vec();
        padded.resize(message::PAD_SIZES[0] - if deniable { 32 } else { 0 }, 0);
        let _ = message::unpad(&padded, deniable);
    }
    let _ = message::link_cert_sha256(bytes);
    let _ = Signed::<ChatLine>::link_content_sha256(bytes, ["x"]);
    let _ = Signed::<PrivateMessage>::link_content_sha256(bytes, ["x"]);
    let _ = Signed::<Article>::link_content_sha256(bytes, ["x", "y"]);
    let _ = sealed::check_len(bytes.first().copied().unwrap_or(0), bytes.len());
    let _ = sealed::sender_enc(bytes);
    if let Ok(r) = EnrollRequest::parse(bytes) {
        let _ = r.prev_cert();
    }

    // The fixture's own context, under which the untouched login verifies,
    // so a substituted input is read rather than refused at a key check.
    let v = &w.identity;
    let challenge = unhex32(str_at(v, "login_proof.challenge_hex"));
    let server_key = unhex32(str_at(v, "login_proof.server_key_hex"));
    let ctx = LoginContext {
        challenge: &challenge,
        server_key: &server_key,
        host: None,
        now: v["login"]["now"].as_u64().unwrap(),
        skew: v["login"]["skew"].as_u64().unwrap(),
    };
    let card = hex_at(v, "card.signed_hex");
    let cert = hex_at(v, "device_cert.signed_hex");
    let proof = hex_at(v, "login_proof.object.signed_hex");
    let key = DeviceCert::parse(&cert).unwrap().device;
    assert!(verify_login(&card, &cert, &proof, ctx).is_ok());
    assert!(verify_presented(&card, &cert, &key, ctx.now, ctx.skew).is_ok());
    let _ = verify_login(bytes, &cert, &proof, ctx);
    let _ = verify_login(&card, bytes, &proof, ctx);
    let _ = verify_login(&card, &cert, bytes, ctx);
    let _ = verify_presented(bytes, &cert, &key, ctx.now, ctx.skew);
    let _ = verify_presented(&card, bytes, &key, ctx.now, ctx.skew);

    let h = &w.handover;
    let served = ServerChallenge::parse(&hex_at(h, "challenges.c2.signed_hex")).unwrap();
    let first = hex_at(h, "handovers.h0_1.signed_hex");
    let h0 = handover::Handover::parse(&first).unwrap();
    let now = 1_759_708_800;
    // Pinned at the chain's first key with its commitment and no history,
    // under which the untouched chain is followed, so a substituted link
    // is walked rather than refused at the pin.
    let pinned = Pinned {
        key: h0.old,
        commitment: Some(handover::commitment(&h0.new)),
        followed: &[],
        dismissed: &[],
    };
    let untouched = [first.clone(), hex_at(h, "handovers.h1_2.signed_hex")];
    assert!(matches!(
        handover::check(&pinned, &untouched, &served, now),
        handover::Verdict::Follow { .. }
    ));
    let chain = [first, bytes.to_vec()];
    let followed = handover::pin(&chain, &served, now);
    let _ = handover::repin(&chain, &followed, &[]);
    let _ = handover::check(&pinned, &chain, &served, now);

    let pair = Pair::new(Fingerprint([1; 32]), Fingerprint([2; 32]));
    let _ = Withdrawal::check(bytes, now, &pair, &[], |_| 0);
    if let Ok(kept) = Withdrawal::parse(bytes, now, |_| 0) {
        let _ = kept.check_pair(&pair, &[]);
    }

    let text = String::from_utf8_lossy(bytes);
    let _ = Fingerprint::parse(&text);
    let _ = proof::canonical_host(&text);
    let _ = SuccessorCode::parse(&text);
    let _ = RecoveryCode::parse(&text);
    let _ = registrar::handle_is_canonical(&text, 1, 64);
    let _ = names::is_shown_name(&text);
    let _ = message::canonicalize(&text);
}

/// One edit of an object's bytes: a byte set, put in, taken out, or the
/// rest cut off.
fn edit(bytes: &mut Vec<u8>, (at, byte, op): (Index, u8, u8)) {
    if bytes.is_empty() {
        bytes.push(byte);
        return;
    }
    let i = at.index(bytes.len());
    match op {
        0 => bytes[i] = byte,
        1 => bytes.insert(i, byte),
        2 => drop(bytes.remove(i)),
        _ => bytes.truncate(i),
    }
}

/// Bytes that read as CBOR heads more often than chance: each a head
/// of any major type with a one- to eight-byte argument, and whatever
/// bytes follow, so that inputs end inside an argument or a string.
fn heads() -> impl Strategy<Value = Vec<u8>> {
    let token = (0..8u8, 24..28u8, vec(any::<u8>(), 0..10))
        .prop_map(|(major, ai, rest)| [&[major << 5 | ai][..], &rest].concat());
    vec(token, 0..40).prop_map(|t| t.concat())
}

proptest! {
    #[test]
    fn random_bytes_get_an_answer(
        bytes in prop_oneof![vec(any::<u8>(), 0..1200), heads()],
        pick in any::<Index>(),
    ) {
        every_entry_point(&bytes, pick.get(items()));
    }

    /// Bytes most of the way to a valid object, which reach the checks
    /// behind the decoder that random bytes do not.
    #[test]
    fn altered_objects_get_an_answer(
        pick in any::<Index>(),
        edits in vec((any::<Index>(), any::<u8>(), 0..4u8), 1..6),
    ) {
        let item = pick.get(items());
        let mut bytes = item.bytes.clone();
        for e in edits {
            edit(&mut bytes, e);
        }
        every_entry_point(&bytes, item);
    }

    /// An object cut short ends inside a head's argument or a string as
    /// often as between items.
    #[test]
    fn cut_objects_get_an_answer(pick in any::<Index>(), cut in any::<Index>()) {
        let item = pick.get(items());
        every_entry_point(&item.bytes[..cut.index(item.bytes.len())], item);
    }
}
