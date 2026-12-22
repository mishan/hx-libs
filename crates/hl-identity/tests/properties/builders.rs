//! Builders and parsers agree (P7), and a card reads an attestation as it
//! reads alone (P9).

use std::sync::atomic::{AtomicUsize, Ordering};

use ed25519_dalek::SigningKey;
use hl_identity::cbor::{self, Value};
use hl_identity::registrar::{
    DEVICE_EPOCH_DOMAIN, FREEZE_DOMAIN, REVOKE_ATTESTATION_DOMAIN, REVOKE_DEVICE_DOMAIN,
    REVOKE_IDENTITY_DOMAIN, ROTATE_DOMAIN,
};
use hl_identity::{
    attestation, card, cert, handover, proof, Attestation, AttestationRevocation, Card, DeviceCert,
    DeviceEpoch, DeviceKey, DeviceRevocation, Error, Freeze, Handover, IdentityKey,
    IdentityRevocation, LoginProof, Record, RegistrarKeys, Rotation, ServerKey,
};
use proptest::collection::{btree_map, vec};
use proptest::option;
use proptest::prelude::*;
use proptest::sample::select;
use proptest::test_runner::{Config, TestRunner};

use crate::catalog::{map_entries, seal};

const ID: [u8; 32] = [1; 32];
const DEV: [u8; 32] = [2; 32];
const SUCC: [u8; 32] = [3; 32];
const REG: [u8; 32] = [4; 32];

/// Times at the ends of the range and where a signed and an unsigned
/// reading of them part.
fn time() -> impl Strategy<Value = u64> {
    prop_oneof![
        select(vec![
            0,
            1,
            2,
            i64::MAX as u64,
            i64::MAX as u64 + 1,
            u64::MAX
        ]),
        1_700_000_000..1_800_000_000u64,
        any::<u64>(),
    ]
}

/// A name a card or certificate shows, at most `max` characters.
fn shown_name(max: usize) -> impl Strategy<Value = String> {
    let inner = format!("[A-Za-z0-9\u{e9}][A-Za-z0-9\u{e9} ._-]{{0,{}}}x", max - 2);
    prop_oneof![
        proptest::string::string_regex("[A-Za-z0-9\u{e9}]").unwrap(),
        proptest::string::string_regex(&inner).unwrap(),
    ]
}

/// A host as `canonical_host` writes one: lowercase labels, and a port
/// unless it is 443.
fn host() -> impl Strategy<Value = String> {
    (
        "[a-wyz][a-z0-9]{0,8}(\\.[a-wyz][a-z0-9]{0,6}){0,2}",
        option::of((1..=u16::MAX).prop_filter("443 is left off", |p| *p != 443)),
    )
        .prop_map(|(h, port)| match port {
            Some(p) => format!("{h}:{p}"),
            None => h,
        })
}

fn registrar_host() -> impl Strategy<Value = String> {
    "[a-z0-9][a-z0-9.-]{0,30}"
}

fn handle() -> impl Strategy<Value = String> {
    "[a-z0-9_.-]{1,64}"
}

/// A registrar's host, mostly the one records are read for, or not a
/// host.
fn any_registrar() -> impl Strategy<Value = String> {
    prop_oneof![
        4 => Just("hl.example".to_owned()),
        4 => registrar_host(),
        2 => host(),
        1 => select(vec![String::new(), "HL.example".into(), "a/b".into(), "a b".into(), "x:443".into(), "h".repeat(254)]),
    ]
}

fn any_handle() -> impl Strategy<Value = String> {
    prop_oneof![
        4 => handle(),
        1 => select(vec![String::new(), "a@b".into(), "a b".into(), "a\u{200b}b".into(), "h".repeat(65)]),
    ]
}

fn attestation(identity: [u8; 32], reg: [u8; 32]) -> impl Strategy<Value = Attestation> {
    (
        registrar_host(),
        handle(),
        1..u64::MAX - 1,
        any::<u64>(),
        option::of(0..=3u64),
    )
        .prop_map(move |(registrar, handle, registered, span, level)| {
            let issued = registered + span % (u64::MAX - registered - 1);
            Attestation {
                identity,
                registrar,
                registrar_key: reg,
                handle,
                registered,
                issued,
                expires: issued + 1 + span % (u64::MAX - issued),
                level,
            }
        })
}

/// An attestation of any fields, in any order of its times, valid or
/// not.
fn any_attestation(identity: [u8; 32], reg: [u8; 32]) -> impl Strategy<Value = Attestation> {
    (
        any_registrar(),
        any_handle(),
        (time(), time(), time()),
        option::of(0..6u64),
    )
        .prop_map(
            move |(registrar, handle, (registered, issued, expires), level)| Attestation {
                identity,
                registrar,
                registrar_key: reg,
                handle,
                registered,
                issued,
                expires,
                level,
            },
        )
}

/// `v` as a parser hands it back, its maps' keys in encoded order.
fn canonical(v: Value) -> Value {
    cbor::decode_canonical(&cbor::encode(&v)).unwrap()
}

/// A card's vouch entry, and whether it has a signed vouch's shape:
/// mostly one, else another value or a map short of one.
fn vouch() -> BoxedStrategy<(Value, bool)> {
    let key = || {
        any::<[u8; 32]>()
            .prop_map(|k| Value::Bytes(k.to_vec()))
            .boxed()
    };
    let shaped = (key(), key(), time(), vec(any::<u8>(), 64))
        .prop_map(|(voucher, subject, t, sig)| {
            vec![
                ("v", Value::Uint(1)),
                ("voucher", voucher),
                ("subject", subject),
                ("time", Value::Uint(t)),
                ("sig", Value::Bytes(sig)),
            ]
        })
        .boxed();
    let map = |e: Vec<(&str, Value)>| {
        canonical(cbor::map(
            e.into_iter().map(|(k, v)| (k, Some(v))).collect(),
        ))
    };
    prop_oneof![
        12 => shaped.clone().prop_map(move |e| (map(e), true)),
        1 => (shaped, select(vec![1usize, 2, 4]), any::<bool>()).prop_map(move |(mut e, k, cut)| {
            if cut {
                e.remove(k);
            } else {
                e[k].1 = Value::Bytes(vec![0; 31]);
            }
            (map(e), false)
        }),
        1 => leaf().prop_map(|v| (v, false)),
    ]
    .boxed()
}

fn leaf() -> BoxedStrategy<Value> {
    prop_oneof![
        any::<u64>().prop_map(Value::Uint),
        any::<bool>().prop_map(Value::Bool),
        "\\PC{0,4}".prop_map(Value::Text),
        vec(any::<u8>(), 0..4).prop_map(Value::Bytes),
    ]
    .boxed()
}

/// What an unknown key of a card may hold: any value.
fn unknown() -> BoxedStrategy<Value> {
    leaf()
        .prop_recursive(2, 8, 3, |inner| {
            prop_oneof![
                vec(inner.clone(), 0..3).prop_map(Value::Array),
                btree_map("[a-z]{1,3}", inner, 0..3).prop_map(|m| {
                    Value::Map(m.into_iter().map(|(k, v)| (Value::Text(k), v)).collect())
                }),
            ]
        })
        .prop_map(canonical)
        .boxed()
}

/// Up to one past a card's bound on attestations and on vouches, mostly
/// a few.
fn count() -> impl Strategy<Value = usize> {
    prop_oneof![4 => 0..=2usize, 1 => 3..=card::MAX_ATTESTATIONS + 1]
}

/// A record signed by the key its kind is signed with.
fn sign(record: &Record) -> Result<Vec<u8>, Error> {
    let id = IdentityKey::from_seed(&ID);
    let reg = ServerKey::from_seed(&REG);
    match record {
        Record::RevokeDevice(r) => r.sign(&id),
        Record::RevokeIdentity(r) => r.sign(&id),
        Record::Rotate(r) => r.sign(&id, &IdentityKey::from_seed(&SUCC)),
        Record::Freeze(r) => Ok(r.sign(&reg)),
        Record::RevokeAttestation(r) => Ok(r.sign(&reg)),
        Record::DeviceEpoch(r) => r.sign(&id),
    }
}

proptest! {
    /// What a builder signs, its parser reads back as it was built, for
    /// every value its fields can take, optional ones present or not.
    #[test]
    fn a_device_cert_reads_back(
        id in any::<[u8; 32]>(),
        device in any::<[u8; 32]>(),
        device_enc in any::<[u8; 32]>(),
        (issued, expires) in (time(), time()),
        caps in option::of(any::<u64>()),
        name in option::of(shown_name(cert::NAME_MAX_CHARS)),
        epoch in prop_oneof![Just(0), Just(cert::EPOCH_MAX), 1..=cert::EPOCH_MAX],
    ) {
        let id = IdentityKey::from_seed(&id);
        let c = DeviceCert {
            identity: id.public(),
            device,
            device_enc,
            issued,
            expires,
            caps,
            name,
            epoch,
        };
        prop_assert_eq!(DeviceCert::parse(&c.sign(&id)), Ok(c));
    }

    /// A card is signed exactly when its attestations and vouches are
    /// within their bounds, each vouch shaped as a signed one
    /// (`identity-vouch.md` §4.2), and reads back unless an attestation
    /// it carries reads alone as refused.
    #[test]
    fn a_card_reads_back(
        (id, reg, attestations) in (any::<[u8; 32]>(), any::<[u8; 32]>()).prop_flat_map(|(id, reg)| {
            let identity = IdentityKey::from_seed(&id).public();
            let registrar = ServerKey::from_seed(&reg).public();
            let one = prop_oneof![3 => attestation(identity, registrar), 1 => any_attestation(identity, registrar)];
            (Just(id), Just(reg), count().prop_flat_map(move |n| vec(one.clone(), n)))
        }),
        name in shown_name(card::NAME_MAX_CHARS),
        updated in time(),
        icon in option::of(any::<u64>()),
        profile in option::of(prop_oneof!["\\PC{0,40}", (0..=card::PROFILE_MAX_BYTES).prop_map(|n| "p".repeat(n))]),
        links in vec("\\PC{0,30}", 0..3),
        vouches in count().prop_flat_map(|n| vec(vouch(), n)),
        successor in option::of(any::<[u8; 32]>()),
        extra in btree_map("x_[a-z]{1,6}", unknown(), 0..3),
    ) {
        let id = IdentityKey::from_seed(&id);
        let reg = ServerKey::from_seed(&reg);
        let embedded: Vec<Value> = attestations.iter().map(|a| a.signed_value(&reg)).collect();
        let within = attestations.len() <= card::MAX_ATTESTATIONS
            && vouches.len() <= card::MAX_VOUCHES
            && vouches.iter().all(|(_, shaped)| *shaped);
        let c = Card {
            identity: id.public(),
            updated,
            name,
            icon,
            profile,
            attestations: attestations.clone(),
            embedded_attestations: embedded.clone(),
            vouches: vouches.into_iter().map(|(v, _)| v).collect(),
            links,
            successor,
            extra,
        };
        match c.sign(&id, embedded) {
            Ok(bytes) => {
                prop_assert!(within, "signed out of bounds");
                let alone: Result<Vec<Attestation>, Error> =
                    attestations.iter().map(|a| Attestation::parse(&a.sign(&reg))).collect();
                prop_assert_eq!(Card::parse(&bytes), alone.map(|_| c));
            }
            Err(e) => {
                prop_assert!(!within, "{:?}", e);
                prop_assert!(matches!(e, Error::BadField("attestations" | "vouches")), "{:?}", e);
            }
        }
    }

    #[test]
    fn a_login_proof_reads_back(
        dev in any::<[u8; 32]>(),
        challenge in any::<[u8; 32]>(),
        server_key in any::<[u8; 32]>(),
        host in option::of(host()),
        time in time(),
    ) {
        let dev = DeviceKey::from_seed(&dev);
        let bytes = match &host {
            Some(h) => LoginProof::sign(&dev, &challenge, &server_key, h, time),
            None => Ok(LoginProof::sign_v1(&dev, &challenge, &server_key, time)),
        };
        prop_assert!(bytes.is_ok(), "{:?}", bytes);
        let p = LoginProof { challenge, server_key, host, device: dev.public(), time };
        prop_assert_eq!(LoginProof::parse(&bytes.unwrap()), Ok(p));
    }

    #[test]
    fn records_read_back(
        key in any::<[u8; 32]>(),
        (time, until) in (time(), time()).prop_map(|(a, b)| (a.min(b), a.max(b))),
        reason in option::of(0..=2u64),
        next in option::of(any::<[u8; 32]>()),
        host in registrar_host(),
        handle in handle(),
        frozen in any::<bool>(),
        epoch in prop_oneof![Just(1), Just(cert::EPOCH_MAX), 1..=cert::EPOCH_MAX],
    ) {
        let id = IdentityKey::from_seed(&ID).public();
        let records = [
            Record::RevokeDevice(DeviceRevocation {
                identity: id, device: key, time, until, reason,
                signer: None, signer_cert: None,
            }),
            Record::RevokeIdentity(IdentityRevocation { identity: id, time, reason }),
            Record::Rotate(Rotation {
                identity: id, successor: IdentityKey::from_seed(&SUCC).public(), time, next,
            }),
            Record::Freeze(Freeze { identity: key, registrar: host.clone(), frozen, time }),
            Record::RevokeAttestation(AttestationRevocation {
                identity: key, registrar: host.clone(), handle, time, reason,
            }),
            Record::DeviceEpoch(DeviceEpoch { identity: id, epoch, time }),
        ];
        for record in records {
            let bytes = sign(&record);
            prop_assert!(bytes.is_ok(), "{:?}: {:?}", record, bytes);
            let keys = [ServerKey::from_seed(&REG).public()];
            let keys = RegistrarKeys { host: record.registrar().unwrap_or("hl.example"), keys: &keys };
            prop_assert_eq!(Record::parse(&bytes.unwrap(), Some(keys)), Ok(record));
        }
    }

    #[test]
    fn a_handover_reads_back(
        (old, new) in (any::<[u8; 32]>(), any::<[u8; 32]>()).prop_filter("two keys", |(a, b)| a != b),
        next in option::of(any::<[u8; 32]>()),
        time in time(),
    ) {
        let old = ServerKey::from_seed(&old);
        let h = Handover { old: old.public(), new: ServerKey::from_seed(&new).public(), next, time };
        let bytes = h.sign(&old);
        prop_assert!(bytes.is_ok(), "{:?}", bytes);
        prop_assert_eq!(Handover::parse(&bytes.unwrap()), Ok(h));
    }

    /// A card reads each attestation it embeds, within an attestation's
    /// own size bound, as that attestation reads lifted out: accepted as
    /// the same value or refused with the same error. The checks a card
    /// skipped for one would let it carry what no registrar could hand
    /// out alone.
    #[test]
    fn an_embedded_attestation_reads_as_one_lifted_out(
        (id, a) in any::<[u8; 32]>().prop_flat_map(|id| {
            let identity = IdentityKey::from_seed(&id).public();
            (Just(id), any_attestation(identity, ServerKey::from_seed(&REG).public()))
        }),
    ) {
        let id = IdentityKey::from_seed(&id);
        let reg = ServerKey::from_seed(&REG);
        let alone = a.sign(&reg);
        prop_assert!(alone.len() <= attestation::MAX_BYTES);
        let card = Card::new(&id, "Alice", 1).sign(&id, vec![a.signed_value(&reg)]).unwrap();
        prop_assert_eq!(
            Card::parse(&card).map(|c| c.attestations),
            Attestation::parse(&alone).map(|a| vec![a])
        );
    }
}

/// Where a card and a lone attestation read one differently, by design:
/// at `v = 0` it is one no document defines, which a card carries along
/// uncounted (`hotline-ng-identity.md` §3.1, §5.2 step 5); over 1 KiB
/// it is the card's own bound that applies (§3.5); and one for another
/// identity is not the card's to carry.
#[test]
fn where_a_card_reads_an_attestation_differently() {
    let id = IdentityKey::from_seed(&ID);
    let reg = ServerKey::from_seed(&REG);
    let a = |identity| Attestation {
        identity,
        registrar: "hl.example".into(),
        registrar_key: reg.public(),
        handle: "alice".into(),
        registered: 1,
        issued: 2,
        expires: 3,
        level: None,
    };
    let mine = a(id.public());
    let resealed = |key: &str, value: Value| {
        let mut entries = map_entries(&mine.sign(&reg));
        entries.retain(|(k, _)| !matches!(k, Value::Text(k) if k == "sig" || k == key));
        entries.push((Value::Text(key.into()), value));
        cbor::decode_canonical(&seal(entries, &[(attestation::DOMAIN, REG)])).unwrap()
    };
    let other = a(IdentityKey::from_seed(&SUCC).public());
    let large = resealed("x_pad", Value::Bytes(vec![0; attestation::MAX_BYTES]));
    let unsupported = resealed("v", Value::Uint(0));
    for (embedded, alone, in_card) in [
        (large.clone(), Err(Error::TooLarge), Ok(vec![mine.clone()])),
        (
            unsupported.clone(),
            Err(Error::UnsupportedVersion(0)),
            Ok(vec![]),
        ),
        (
            other.signed_value(&reg),
            Ok(other.clone()),
            Err(Error::KeyMismatch),
        ),
    ] {
        assert_eq!(Attestation::parse(&cbor::encode(&embedded)), alone);
        let card = Card::new(&id, "Alice", 1)
            .sign(&id, vec![embedded.clone()])
            .unwrap();
        let read = Card::parse(&card);
        assert_eq!(
            read.as_ref()
                .map(|c| c.attestations.clone())
                .map_err(|e| e.clone()),
            in_card
        );
        if let Ok(c) = read {
            assert_eq!(c.embedded_attestations, vec![embedded]);
        }
    }
}

// --- The reverse: whatever a parser accepts, its builder writes ----------

/// What a field of a generated map holds.
#[derive(Clone, Copy)]
enum Field {
    /// The public key of this seed, always: a signer's own.
    Public([u8; 32]),
    Uint,
    /// Mostly a small number: a reason code, or a time before most
    /// others.
    Small,
    Key,
    Bool,
    Name(usize),
    Host,
    Handle,
    Profile,
    Links,
    Vouches,
    Attestations,
    Unknown,
}

/// Values that sit on each side of what the crate checks.
fn uint() -> BoxedStrategy<Value> {
    prop_oneof![
        select(vec![
            0,
            1,
            2,
            3,
            4,
            cert::EPOCH_MAX,
            cert::EPOCH_MAX + 1,
            u64::MAX
        ]),
        any::<u64>(),
    ]
    .prop_map(Value::Uint)
    .boxed()
}

fn text(s: impl Strategy<Value = String> + 'static) -> BoxedStrategy<Value> {
    s.prop_map(Value::Text).boxed()
}

fn public(seed: [u8; 32]) -> Value {
    Value::Bytes(
        SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes()
            .to_vec(),
    )
}

fn right(field: Field) -> BoxedStrategy<Value> {
    match field {
        Field::Public(seed) => Just(public(seed)).boxed(),
        Field::Uint => uint(),
        Field::Small => prop_oneof![4 => (0..=3u64).prop_map(Value::Uint), 1 => uint()].boxed(),
        Field::Key => prop_oneof![
            8 => any::<[u8; 32]>().prop_map(|k| k.to_vec()),
            1 => vec(any::<u8>(), 31..=33),
        ]
        .prop_map(Value::Bytes)
        .boxed(),
        Field::Bool => any::<bool>().prop_map(Value::Bool).boxed(),
        Field::Name(max) => text(prop_oneof![
            12 => shown_name(max),
            1 => select(vec![String::new(), " ".into(), " a".into(), "a ".into(), "a\u{200b}".into(), "a\tb".into()]),
            1 => Just("n".repeat(max + 1)),
        ]),
        // Mostly the one host the registrar reads records for.
        Field::Host => text(prop_oneof![2 => Just("hl.example".to_owned()), 1 => any_registrar()]),
        Field::Handle => text(any_handle()),
        Field::Profile => text(prop_oneof![
            4 => "\\PC{0,20}".boxed(),
            1 => select(vec![card::PROFILE_MAX_BYTES, card::PROFILE_MAX_BYTES + 1])
                .prop_map(|n| "p".repeat(n))
                .boxed(),
        ]),
        // Never empty, nor in `Vouches` and `Attestations`: a card with
        // `links: []` reads as one with no links, which its builder signs
        // without the key. The spec doesn't yet give an empty array one
        // encoding.
        Field::Links => prop_oneof![
            8 => vec("\\PC{0,10}".prop_map(Value::Text), 1..3),
            1 => vec(uint(), 1..2),
        ]
        .prop_map(Value::Array)
        .boxed(),
        Field::Vouches => count()
            .prop_flat_map(|n| vec(vouch().prop_map(|(v, _)| v), n.max(1)))
            .prop_map(Value::Array)
            .boxed(),
        Field::Attestations => {
            let id = IdentityKey::from_seed(&ID).public();
            let reg = ServerKey::from_seed(&REG);
            let key = reg.public();
            let one = prop_oneof![6 => attestation(id, key), 1 => any_attestation(id, key)];
            count()
                .prop_flat_map(move |n| vec(one.clone(), n.max(1)))
                .prop_map(move |a| Value::Array(a.iter().map(|a| a.signed_value(&reg)).collect()))
                .boxed()
        }
        Field::Unknown => unknown(),
    }
}

/// How often a generated map leaves a field out.
#[derive(Clone, Copy)]
enum Absent {
    /// Never: the field names the record's kind, or is a signer's key.
    Never,
    Rarely,
    Often,
}

use Absent::{Never, Often, Rarely};

/// A field's value: mostly of its type, sometimes of another, and as
/// often absent as `absent` says.
fn field(f: Field, absent: Absent) -> BoxedStrategy<Option<Value>> {
    let present = match f {
        Field::Public(_) => right(f),
        _ => prop_oneof![24 => right(f), 1 => leaf()].boxed(),
    }
    .prop_map(Some);
    match absent {
        Never => present.boxed(),
        Rarely => prop_oneof![24 => present, 1 => Just(None)].boxed(),
        Often => prop_oneof![2 => present, 1 => Just(None)].boxed(),
    }
}

/// A parsed object signed again by its builder; `None` if the parser
/// refused it.
type Rebuild = fn(&[u8]) -> Option<Result<Vec<u8>, Error>>;

struct Reverse {
    name: &'static str,
    /// The domains signed under, in turn into `sig` and `ack`, and by
    /// whose key.
    signers: &'static [(&'static str, [u8; 32])],
    /// The versions generated.
    newest: u64,
    fields: &'static [(&'static str, Field, Absent)],
    /// Keys a version reads past: unknown to it, so ignored on read and
    /// never written.
    ignored: &'static [(u64, &'static str)],
    rebuild: Rebuild,
}

fn record(bytes: &[u8]) -> Option<Result<Vec<u8>, Error>> {
    let keys = [ServerKey::from_seed(&REG).public()];
    let reg = RegistrarKeys {
        host: "hl.example",
        keys: &keys,
    };
    Some(sign(&Record::parse(bytes, Some(reg)).ok()?))
}

/// `ROTATE_DOMAIN`'s, as the crate's private `ack_domain` makes it.
const ROTATE_ACK_DOMAIN: &str = "hl-identity/rotate/v1/ack";

const REVERSE: &[Reverse] = &[
    Reverse {
        name: "DeviceCert",
        signers: &[(cert::DOMAIN, ID)],
        newest: 1,
        fields: &[
            ("identity", Field::Public(ID), Never),
            ("device", Field::Key, Rarely),
            ("device_enc", Field::Key, Rarely),
            ("issued", Field::Uint, Rarely),
            ("expires", Field::Uint, Rarely),
            ("caps", Field::Uint, Often),
            ("name", Field::Name(cert::NAME_MAX_CHARS), Often),
            ("epoch", Field::Uint, Often),
        ],
        ignored: &[],
        rebuild: |b| {
            Some(Ok(DeviceCert::parse(b)
                .ok()?
                .sign(&IdentityKey::from_seed(&ID))))
        },
    },
    Reverse {
        name: "Card",
        signers: &[(card::DOMAIN, ID)],
        newest: 1,
        fields: &[
            ("identity", Field::Public(ID), Never),
            ("updated", Field::Uint, Rarely),
            ("name", Field::Name(card::NAME_MAX_CHARS), Rarely),
            ("icon", Field::Uint, Often),
            ("profile", Field::Profile, Often),
            ("attestations", Field::Attestations, Often),
            ("vouches", Field::Vouches, Often),
            ("links", Field::Links, Often),
            ("successor", Field::Key, Often),
            ("x_a", Field::Unknown, Often),
            ("x_bc", Field::Unknown, Often),
        ],
        ignored: &[],
        rebuild: |b| {
            let c = Card::parse(b).ok()?;
            Some(c.sign(
                &IdentityKey::from_seed(&ID),
                c.embedded_attestations.clone(),
            ))
        },
    },
    Reverse {
        name: "LoginProof",
        signers: &[(proof::DOMAIN, DEV)],
        newest: proof::HOST_VERSION,
        fields: &[
            ("device", Field::Public(DEV), Never),
            ("challenge", Field::Key, Rarely),
            ("server_key", Field::Key, Rarely),
            ("time", Field::Uint, Rarely),
            ("host", Field::Host, Rarely),
        ],
        ignored: &[(1, "host")],
        rebuild: |b| {
            let p = LoginProof::parse(b).ok()?;
            let dev = DeviceKey::from_seed(&DEV);
            Some(match &p.host {
                Some(h) => LoginProof::sign(&dev, &p.challenge, &p.server_key, h, p.time),
                None => Ok(LoginProof::sign_v1(
                    &dev,
                    &p.challenge,
                    &p.server_key,
                    p.time,
                )),
            })
        },
    },
    Reverse {
        name: "DeviceRevocation",
        signers: &[(REVOKE_DEVICE_DOMAIN, ID)],
        newest: 1,
        fields: &[
            ("identity", Field::Public(ID), Never),
            ("device", Field::Key, Rarely),
            ("time", Field::Small, Rarely),
            ("until", Field::Uint, Rarely),
            ("reason", Field::Small, Often),
        ],
        ignored: &[],
        rebuild: record,
    },
    Reverse {
        name: "IdentityRevocation",
        signers: &[(REVOKE_IDENTITY_DOMAIN, ID)],
        newest: 1,
        fields: &[
            ("identity", Field::Public(ID), Never),
            ("time", Field::Uint, Rarely),
            ("reason", Field::Small, Often),
        ],
        ignored: &[],
        rebuild: record,
    },
    Reverse {
        name: "Rotation",
        signers: &[(ROTATE_DOMAIN, ID), (ROTATE_ACK_DOMAIN, SUCC)],
        newest: 1,
        fields: &[
            ("identity", Field::Public(ID), Never),
            ("successor", Field::Public(SUCC), Never),
            ("time", Field::Uint, Rarely),
            ("next", Field::Key, Often),
        ],
        ignored: &[],
        rebuild: record,
    },
    Reverse {
        name: "Freeze",
        signers: &[(FREEZE_DOMAIN, REG)],
        newest: 1,
        fields: &[
            ("identity", Field::Key, Rarely),
            ("registrar", Field::Host, Rarely),
            ("frozen", Field::Bool, Never),
            ("time", Field::Uint, Rarely),
        ],
        ignored: &[],
        rebuild: record,
    },
    Reverse {
        name: "AttestationRevocation",
        signers: &[(REVOKE_ATTESTATION_DOMAIN, REG)],
        newest: 1,
        fields: &[
            ("identity", Field::Key, Rarely),
            ("registrar", Field::Host, Rarely),
            ("handle", Field::Handle, Never),
            ("time", Field::Uint, Rarely),
            ("reason", Field::Small, Often),
        ],
        ignored: &[],
        rebuild: record,
    },
    Reverse {
        name: "DeviceEpoch",
        signers: &[(DEVICE_EPOCH_DOMAIN, ID)],
        newest: 1,
        fields: &[
            ("identity", Field::Public(ID), Never),
            ("epoch", Field::Uint, Never),
            ("time", Field::Uint, Rarely),
        ],
        ignored: &[],
        rebuild: record,
    },
    Reverse {
        name: "Handover",
        signers: &[(handover::DOMAIN, ID)],
        newest: 1,
        fields: &[
            ("old", Field::Public(ID), Never),
            ("new", Field::Key, Rarely),
            ("next", Field::Key, Often),
            ("time", Field::Uint, Rarely),
        ],
        ignored: &[],
        rebuild: |b| Some(Handover::parse(b).ok()?.sign(&ServerKey::from_seed(&ID))),
    },
];

/// A map of `r`'s fields at a version it reads, each generated as
/// [`field`] does.
fn objects(r: &'static Reverse) -> BoxedStrategy<(u64, Vec<(Value, Value)>)> {
    let fields: Vec<_> = r
        .fields
        .iter()
        .map(|&(name, f, absent)| field(f, absent).prop_map(move |v| (name, v)))
        .collect();
    (1..=r.newest, fields)
        .prop_map(|(v, fields)| {
            let entries = std::iter::once(("v", Some(Value::Uint(v))))
                .chain(fields)
                .filter_map(|(k, v)| Some((Value::Text(k.into()), v?)))
                .collect();
            (v, entries)
        })
        .boxed()
}

/// Whatever a parser accepts of a map of its type's fields, signed with
/// the right key under its domain, its builder signs back to the same
/// bytes, less only the keys its version ignores: a parser laxer than its
/// builder, past the signature, would accept objects nobody can write,
/// and two encodings of one value.
///
/// Each type is accepted in at least a quarter of its cases, so that
/// refusals don't stand in for the property.
#[test]
fn what_a_parser_accepts_its_builder_writes() {
    let config = Config {
        source_file: Some(file!()),
        ..Config::default()
    };
    for r in REVERSE {
        let accepted = AtomicUsize::new(0);
        TestRunner::new(config.clone())
            .run(&objects(r), |(v, entries)| {
                let bytes = seal(entries.clone(), r.signers);
                if let Some(rebuilt) = (r.rebuild)(&bytes) {
                    accepted.fetch_add(1, Ordering::Relaxed);
                    let mut written = entries;
                    written.retain(|(k, _)| {
                        !r.ignored
                            .iter()
                            .any(|&(at, key)| at == v && *k == Value::Text(key.into()))
                    });
                    prop_assert_eq!(rebuilt, Ok(seal(written, r.signers)), "{}", r.name);
                }
                Ok(())
            })
            .unwrap_or_else(|e| panic!("{}: {e}", r.name));
        let accepted = accepted.into_inner();
        assert!(
            accepted * 4 >= config.cases as usize,
            "{}: {accepted} of {} read",
            r.name,
            config.cases
        );
    }
}
