//! Builders and parsers agree (P7), and a card reads an attestation as it
//! reads alone (P9).

use std::sync::atomic::{AtomicUsize, Ordering};

use ed25519_dalek::SigningKey;
use hl_identity::cbor::{self, Value};
use hl_identity::registrar::{
    attestation_reason, device_reason, identity_reason, DEVICE_EPOCH_DOMAIN, FREEZE_DOMAIN,
    REVOKE_ATTESTATION_DOMAIN, REVOKE_DEVICE_DOMAIN, REVOKE_IDENTITY_DOMAIN, ROTATE_DOMAIN,
};
use hl_identity::{
    attestation, caps, card, cert, handover, proof, Attestation, AttestationRevocation, Card,
    DeviceCert, DeviceEpoch, DeviceKey, DeviceRevocation, Error, Freeze, Handover, IdentityKey,
    IdentityRevocation, LoginProof, Record, RegistrarKeys, Rotation, ServerKey,
};
use proptest::collection::{btree_map, vec};
use proptest::option;
use proptest::prelude::*;
use proptest::sample::select;
use proptest::test_runner::{Config, TestRunner};

use crate::catalog::seal;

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
/// unless it is 80 or 443.
fn host() -> impl Strategy<Value = String> {
    (
        "[a-wyz][a-z0-9]{0,8}(\\.[a-wyz][a-z0-9]{0,6}){0,2}",
        option::of(
            (1..=u16::MAX).prop_filter("80 and 443 are left off", |p| ![80, 443].contains(p)),
        ),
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

/// A card's name, and whether it is one (§3.4): one to 32 characters,
/// with something visible and no space at either end.
fn card_name() -> impl Strategy<Value = (String, bool)> {
    let max = card::NAME_MAX_CHARS;
    let bad = vec![
        String::new(),
        " ".into(),
        " a".into(),
        "a ".into(),
        "a\u{200b}".into(),
        "\u{200b}".into(),
        "a\tb".into(),
    ];
    prop_oneof![
        6 => shown_name(max).prop_map(|n| (n, true)),
        1 => Just(("\u{e9}".repeat(max), true)),
        1 => Just(("\u{e9}".repeat(max + 1), false)),
        2 => select(bad).prop_map(|n| (n, false)),
    ]
}

/// A card's profile, and whether it is one: at most 2 KiB (§3.4).
fn profile() -> impl Strategy<Value = (Option<String>, bool)> {
    let max = card::PROFILE_MAX_BYTES;
    prop_oneof![
        Just(None),
        "\\PC{0,40}".prop_map(Some),
        (max - 4..=max + 4).prop_map(|n| Some("p".repeat(n))),
    ]
    .prop_map(move |p| {
        let ok = p.as_ref().is_none_or(|p| p.len() <= max);
        (p, ok)
    })
}

/// A device certificate for `DEV`, from `ID`, mostly one that lets it
/// sign a revocation at the small times `Field::Small` makes.
fn signer_cert() -> impl Strategy<Value = DeviceCert> {
    (
        prop_oneof![3 => Just(0), 1 => time()],
        prop_oneof![3 => Just(u64::MAX), 1 => time()],
        prop_oneof![3 => Just(None), 1 => option::of(any::<u64>())],
    )
        .prop_map(|(issued, expires, caps)| DeviceCert {
            identity: IdentityKey::from_seed(&ID).public(),
            device: DeviceKey::from_seed(&DEV).public(),
            device_enc: [0; 32],
            issued,
            expires,
            caps,
            name: None,
            epoch: 0,
        })
}

/// Up to one past a card's bound on attestations and on vouches, mostly
/// a few.
fn count() -> impl Strategy<Value = usize> {
    let most = card::MAX_ATTESTATIONS.max(card::MAX_VOUCHES);
    prop_oneof![4 => 0..=2usize, 1 => 3..=most + 1]
}

/// A record signed by the key its kind is signed with.
fn sign(record: &Record) -> Result<Vec<u8>, Error> {
    let id = IdentityKey::from_seed(&ID);
    let reg = ServerKey::from_seed(&REG);
    match record {
        Record::RevokeDevice(r) => match &r.signer_cert {
            Some(cert) => r.sign_as_device(&DeviceKey::from_seed(&DEV), cert.clone()),
            None => r.sign(&id),
        },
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

    /// A card is signed exactly when its name, profile, attestations and
    /// vouches are within their bounds (§3.4), and reads back unless an
    /// attestation it carries reads alone as refused.
    #[test]
    fn a_card_reads_back(
        (id, reg, attestations) in (any::<[u8; 32]>(), any::<[u8; 32]>()).prop_flat_map(|(id, reg)| {
            let identity = IdentityKey::from_seed(&id).public();
            let registrar = ServerKey::from_seed(&reg).public();
            let one = prop_oneof![3 => attestation(identity, registrar), 1 => any_attestation(identity, registrar)];
            (Just(id), Just(reg), count().prop_flat_map(move |n| vec(one.clone(), n)))
        }),
        (name, name_ok) in card_name(),
        updated in time(),
        icon in option::of(any::<u64>()),
        (profile, profile_ok) in profile(),
        links in vec("\\PC{0,30}", 0..3),
        vouches in count().prop_flat_map(|n| vec(unknown(), n)),
        successor in option::of(any::<[u8; 32]>()),
        extra in btree_map("x_[a-z]{1,6}", unknown(), 0..3),
    ) {
        let id = IdentityKey::from_seed(&id);
        let reg = ServerKey::from_seed(&reg);
        let embedded: Vec<Value> = attestations.iter().map(|a| a.signed_value(&reg)).collect();
        let within = name_ok
            && profile_ok
            && attestations.len() <= card::MAX_ATTESTATIONS
            && vouches.len() <= card::MAX_VOUCHES;
        let c = Card {
            identity: id.public(),
            updated,
            name,
            icon,
            profile,
            attestations: attestations.clone(),
            embedded_attestations: embedded.clone(),
            vouches,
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
                let bounded = matches!(e, Error::BadField("name" | "profile" | "attestations" | "vouches"));
                prop_assert!(bounded, "{:?}", e);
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
        // Each kind's codes, up to the highest it defines.
        device_reason in option::of(0..=device_reason::RETIRED),
        identity_reason in option::of(0..=identity_reason::COMPROMISED),
        attestation_reason in option::of(0..=attestation_reason::ABUSE),
        next in option::of(any::<[u8; 32]>()),
        host in registrar_host(),
        handle in handle(),
        frozen in any::<bool>(),
        epoch in prop_oneof![Just(1), Just(cert::EPOCH_MAX), 1..=cert::EPOCH_MAX],
        signer in signer_cert(),
    ) {
        let id = IdentityKey::from_seed(&ID).public();
        // A device signs one only with `manage`, and while its
        // certificate is good (`identity-registrar.md` §4.4).
        let may_sign = signer.caps.is_none_or(|c| c & caps::MANAGE != 0)
            && (signer.issued..=signer.expires).contains(&time);
        let by_device = DeviceRevocation {
            identity: id, device: key, time, until, reason: device_reason,
            signer: Some(DeviceKey::from_seed(&DEV).public()),
            signer_cert: Some(signer.sign(&IdentityKey::from_seed(&ID))),
        };
        match sign(&Record::RevokeDevice(by_device.clone())) {
            Ok(bytes) => {
                prop_assert!(may_sign, "a device without standing signed");
                prop_assert_eq!(DeviceRevocation::parse(&bytes), Ok(by_device));
            }
            Err(e) => prop_assert!(!may_sign, "{:?}", e),
        }
        let records = [
            Record::RevokeDevice(DeviceRevocation {
                identity: id, device: key, time, until, reason: device_reason,
                signer: None, signer_cert: None,
            }),
            Record::RevokeIdentity(IdentityRevocation { identity: id, time, reason: identity_reason }),
            Record::Rotate(Rotation {
                identity: id, successor: IdentityKey::from_seed(&SUCC).public(), time, next,
            }),
            Record::Freeze(Freeze { identity: key, registrar: host.clone(), frozen, time }),
            Record::RevokeAttestation(AttestationRevocation {
                identity: key, registrar: host.clone(), handle, time, reason: attestation_reason,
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
    /// `DEV`'s certificate, as [`signer_cert`] makes it.
    Cert,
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
            .prop_flat_map(|n| vec(unknown(), n.max(1)))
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
        Field::Cert => signer_cert()
            .prop_map(|c| Value::Bytes(c.sign(&IdentityKey::from_seed(&ID))))
            .boxed(),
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
        name: "DeviceRevocation by a device",
        signers: &[(REVOKE_DEVICE_DOMAIN, DEV)],
        newest: 1,
        fields: &[
            ("identity", Field::Public(ID), Never),
            ("device", Field::Key, Rarely),
            ("time", Field::Small, Rarely),
            ("until", Field::Uint, Rarely),
            ("reason", Field::Small, Often),
            ("signer", Field::Public(DEV), Never),
            ("signer_cert", Field::Cert, Rarely),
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
/// Two kinds of map are not generated, as the spec doesn't yet give them
/// one encoding: a present but empty array (`links: []`, and the same
/// for `vouches` and `attestations`), and a card key that is not text.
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
