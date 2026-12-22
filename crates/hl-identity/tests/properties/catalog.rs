//! Every object the vector files hold, with the context it is read in
//! (the clock, the registrar's keys, the session, the certificate a link
//! form names, the texts a detached form is carried beside), and every
//! parser of a type of object the crate exposes, each with the kinds of
//! object it reads. The untyped readers (`SignedMap::open`, the codec)
//! are in `no_panic.rs`.

use std::sync::OnceLock;

use hl_identity::cbor::{self, Value};
use hl_identity::envelope::Kdf;
use hl_identity::friendship::{Friendship, Offer, Refused, Withdrawal};
use hl_identity::message::{Article, ChatLine, PrivateMessage, Sender, Signed};
use hl_identity::sealed::{self, Opened, Opening, Replay};
use hl_identity::{
    enroll, Attestation, Bundle, Card, DeviceCert, DeviceEpoch, DeviceKey, DeviceProof,
    DeviceRevocation, EnrollRequest, EnvelopePut, Error, Fingerprint, Handover, IdentityRevocation,
    KeyEnvelope, ListKind, LoginProof, PublicKey, Record, RegisterRequest, RegistrarKeys, Rotation,
    ServerChallenge, SessionClaim, SignedList, Stats,
};
use serde_json::Value as Json;
use sha2::{Digest, Sha256};

const IDENTITY: &str = include_str!("../../vectors/identity-test-vectors.json");
const HANDOVER: &str = include_str!("../../vectors/server-handover-vectors.json");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    Whole,
    Detached,
    Link,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    DeviceCert,
    Card,
    Attestation,
    LoginProof,
    DeviceProof,
    Challenge,
    TrtpChallenge,
    EnrollRequest,
    SessionClaim,
    Bundle,
    Register,
    RevokeDevice,
    RevokeIdentity,
    Rotate,
    Freeze,
    RevokeAttestation,
    DeviceEpoch,
    RecordList,
    LogList,
    Stats,
    EnvelopePut,
    KeyEnvelope,
    Kdf,
    Handover,
    Offer,
    /// Read only inside the friendship it makes with its offer.
    Acceptance,
    Friendship,
    Withdrawal,
    Chat(Form),
    Private(Form),
    Article(Form),
    Sealed,
}

impl Kind {
    /// The newest `v` a reader of this kind knows. A sealed box's form
    /// byte is its version, and two forms are defined.
    pub fn newest(self) -> u64 {
        match self {
            Kind::LoginProof => hl_identity::proof::HOST_VERSION,
            Kind::Sealed => sealed::DENIABLE_BOX.into(),
            _ => hl_identity::VERSION,
        }
    }
}

/// One object from a vector file, as a reader is handed it.
pub struct Item {
    /// The file and the JSON path of its bytes.
    pub path: String,
    pub kind: Kind,
    pub bytes: Vec<u8>,
    /// The texts a detached or link form is carried beside.
    pub texts: Vec<String>,
    /// When a message's server received it.
    pub at: u64,
    /// The offer an acceptance answers; for any other object the vector
    /// offer, for the parser of acceptances to be handed it beside.
    pub offer: Vec<u8>,
}

impl Item {
    pub fn input<'a>(&'a self, bytes: &'a [u8], texts: &'a [String]) -> Input<'a> {
        Input {
            bytes,
            texts,
            at: self.at,
            offer: &self.offer,
        }
    }
}

pub struct Input<'a> {
    pub bytes: &'a [u8],
    pub texts: &'a [String],
    pub at: u64,
    pub offer: &'a [u8],
}

/// What a reader knows, from the vector files.
pub struct World {
    pub identity: Json,
    pub handover: Json,
    registrar: [PublicKey; 1],
    session: [u8; 32],
    message_cert: Vec<u8>,
    friends_now: u64,
    reader: DeviceKey,
    opening: Opening,
}

impl World {
    fn rk(&self) -> RegistrarKeys<'_> {
        RegistrarKeys {
            host: "hl.example",
            keys: &self.registrar,
        }
    }
}

pub fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "hex string of odd length: {s:?}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

pub fn unhex32(s: &str) -> [u8; 32] {
    unhex(s).try_into().expect("32 bytes")
}

pub fn str_at<'a>(j: &'a Json, path: &str) -> &'a str {
    path.split('.')
        .fold(j, |j, k| &j[k])
        .as_str()
        .unwrap_or_else(|| panic!("no string at {path}"))
}

pub fn hex_at(j: &Json, path: &str) -> Vec<u8> {
    unhex(str_at(j, path))
}

fn u64_at(j: &Json, path: &str) -> u64 {
    path.split('.')
        .fold(j, |j, k| &j[k])
        .as_u64()
        .unwrap_or_else(|| panic!("no number at {path}"))
}

pub fn world() -> &'static World {
    static WORLD: OnceLock<World> = OnceLock::new();
    WORLD.get_or_init(|| {
        let identity: Json = serde_json::from_str(IDENTITY).unwrap();
        let handover: Json = serde_json::from_str(HANDOVER).unwrap();
        let v = &identity;
        let seed = |path: &str| unhex32(str_at(v, path));
        let reader = DeviceKey::from_seed(&seed("sealed.recipient.seed_hex"));
        let opening = Opening {
            now: u64_at(v, "sealed.now"),
            at: u64_at(v, "sealed.at"),
            reader: Fingerprint::parse(str_at(v, "sealed.recipient.identity_fingerprint")).unwrap(),
            sender: Sender::Named(
                Fingerprint::parse(str_at(v, "keys.identity.fingerprint")).unwrap(),
            ),
        };
        World {
            registrar: [unhex32(str_at(v, "keys.registrar.public_hex"))],
            session: enroll::session_key(str_at(v, "enroll_session_claim.session_secret")),
            message_cert: hex_at(v, "message_cert.signed_hex"),
            friends_now: u64_at(v, "friends.now"),
            reader,
            opening,
            identity,
            handover,
        }
    })
}

/// A replay memory that has seen nothing: each reading here is a first.
struct Fresh;

impl Replay for Fresh {
    fn latest(&mut self, now: u64) -> u64 {
        now
    }

    fn accepted(&self, _: &Fingerprint, _: &[u8; 16]) -> bool {
        false
    }

    fn accept(&mut self, _: Fingerprint, _: [u8; 16], _: u64) -> bool {
        true
    }
}

// --- The parsers ----------------------------------------------------------

pub struct Parser {
    pub name: &'static str,
    /// The kinds of object it accepts; every other kind it must refuse.
    pub reads: &'static [Kind],
    pub parse: fn(&World, &Input) -> Result<(), Error>,
}

impl Parser {
    pub fn read(&self, w: &World, input: &Input) -> Result<(), Error> {
        (self.parse)(w, input)
    }
}

/// The texts a form takes, in order; a parser handed an object with
/// fewer gets placeholders, so that what it refuses is the object.
fn texts<const N: usize>(t: &[String]) -> [&str; N] {
    std::array::from_fn(|i| t.get(i).map_or("x", String::as_str))
}

fn step<T>(r: Result<T, Refused>) -> Result<(), Error> {
    r.map(drop).map_err(|r| r.error)
}

const RECORDS: &[Kind] = &[
    Kind::RevokeDevice,
    Kind::RevokeIdentity,
    Kind::Rotate,
    Kind::Freeze,
    Kind::RevokeAttestation,
    Kind::DeviceEpoch,
];

pub const PARSERS: &[Parser] = &[
    Parser {
        name: "DeviceCert::parse",
        reads: &[Kind::DeviceCert],
        parse: |_, i| DeviceCert::parse(i.bytes).map(drop),
    },
    Parser {
        name: "Card::parse",
        reads: &[Kind::Card],
        parse: |_, i| Card::parse(i.bytes).map(drop),
    },
    Parser {
        name: "Attestation::parse",
        reads: &[Kind::Attestation],
        parse: |_, i| Attestation::parse(i.bytes).map(drop),
    },
    Parser {
        name: "LoginProof::parse",
        reads: &[Kind::LoginProof],
        parse: |_, i| LoginProof::parse(i.bytes).map(drop),
    },
    Parser {
        name: "DeviceProof::parse",
        reads: &[Kind::DeviceProof],
        parse: |_, i| DeviceProof::parse(i.bytes).map(drop),
    },
    Parser {
        name: "ServerChallenge::parse",
        reads: &[Kind::Challenge],
        parse: |_, i| ServerChallenge::parse(i.bytes).map(drop),
    },
    Parser {
        name: "ServerChallenge::parse_trtp",
        reads: &[Kind::TrtpChallenge],
        parse: |_, i| ServerChallenge::parse_trtp(i.bytes).map(drop),
    },
    Parser {
        name: "EnrollRequest::parse",
        reads: &[Kind::EnrollRequest],
        parse: |_, i| EnrollRequest::parse(i.bytes).map(drop),
    },
    Parser {
        name: "SessionClaim::parse",
        reads: &[Kind::SessionClaim],
        parse: |w, i| SessionClaim::parse(i.bytes, &w.session).map(drop),
    },
    // `parse` alone reads only the wrapper; what makes it a bundle is
    // `open`.
    Parser {
        name: "Bundle::parse then open",
        reads: &[Kind::Bundle],
        parse: |_, i| Bundle::parse(i.bytes)?.open().map(drop),
    },
    Parser {
        name: "RegisterRequest::parse",
        reads: &[Kind::Register],
        parse: |_, i| RegisterRequest::parse(i.bytes).map(drop),
    },
    // The one union by design: a record list's entries are read by it.
    Parser {
        name: "Record::parse",
        reads: RECORDS,
        parse: |w, i| Record::parse(i.bytes, Some(w.rk())).map(drop),
    },
    Parser {
        name: "DeviceRevocation::parse",
        reads: &[Kind::RevokeDevice],
        parse: |_, i| DeviceRevocation::parse(i.bytes).map(drop),
    },
    Parser {
        name: "IdentityRevocation::parse",
        reads: &[Kind::RevokeIdentity],
        parse: |_, i| IdentityRevocation::parse(i.bytes).map(drop),
    },
    Parser {
        name: "Rotation::parse",
        reads: &[Kind::Rotate],
        parse: |_, i| Rotation::parse(i.bytes).map(drop),
    },
    Parser {
        name: "DeviceEpoch::parse",
        reads: &[Kind::DeviceEpoch],
        parse: |_, i| DeviceEpoch::parse(i.bytes).map(drop),
    },
    Parser {
        name: "SignedList::parse (records)",
        reads: &[Kind::RecordList],
        parse: |w, i| SignedList::parse(i.bytes, ListKind::Records, w.rk()).map(drop),
    },
    Parser {
        name: "SignedList::parse (log)",
        reads: &[Kind::LogList],
        parse: |w, i| SignedList::parse(i.bytes, ListKind::Log, w.rk()).map(drop),
    },
    Parser {
        name: "Stats::parse",
        reads: &[Kind::Stats],
        parse: |w, i| Stats::parse(i.bytes, w.rk()).map(drop),
    },
    Parser {
        name: "EnvelopePut::parse",
        reads: &[Kind::EnvelopePut],
        parse: |_, i| EnvelopePut::parse(i.bytes).map(drop),
    },
    Parser {
        name: "KeyEnvelope::parse",
        reads: &[Kind::KeyEnvelope],
        parse: |_, i| KeyEnvelope::parse(i.bytes).map(drop),
    },
    Parser {
        name: "Kdf::parse",
        reads: &[Kind::Kdf],
        parse: |_, i| Kdf::parse(i.bytes).map(drop),
    },
    Parser {
        name: "Handover::parse",
        reads: &[Kind::Handover],
        parse: |_, i| Handover::parse(i.bytes).map(drop),
    },
    Parser {
        name: "Offer::check",
        reads: &[Kind::Offer],
        parse: |w, i| step(Offer::check(i.bytes, w.friends_now, &[], |_| 0)),
    },
    Parser {
        name: "Friendship::check of an acceptance and its offer",
        reads: &[Kind::Acceptance],
        parse: |w, i| {
            let whole = Friendship::encode(i.offer, i.bytes);
            step(Friendship::check(&whole, w.friends_now, &[], |_| 0))
        },
    },
    Parser {
        name: "Friendship::check",
        reads: &[Kind::Friendship],
        parse: |w, i| step(Friendship::check(i.bytes, w.friends_now, &[], |_| 0)),
    },
    Parser {
        name: "Withdrawal::parse",
        reads: &[Kind::Withdrawal],
        parse: |w, i| step(Withdrawal::parse(i.bytes, w.friends_now, |_| 0)),
    },
    Parser {
        name: "Signed<ChatLine>::parse",
        reads: &[Kind::Chat(Form::Whole)],
        parse: |_, i| Signed::<ChatLine>::parse(i.bytes, i.at).map(drop),
    },
    Parser {
        name: "Signed<ChatLine>::parse_detached",
        reads: &[Kind::Chat(Form::Detached)],
        parse: |_, i| Signed::<ChatLine>::parse_detached(i.bytes, texts(i.texts), i.at).map(drop),
    },
    Parser {
        name: "Signed<ChatLine>::parse_link",
        reads: &[Kind::Chat(Form::Link)],
        parse: |w, i| {
            Signed::<ChatLine>::parse_link(i.bytes, texts(i.texts), &w.message_cert, i.at).map(drop)
        },
    },
    Parser {
        name: "Signed<PrivateMessage>::parse",
        reads: &[Kind::Private(Form::Whole)],
        parse: |_, i| Signed::<PrivateMessage>::parse(i.bytes, i.at).map(drop),
    },
    Parser {
        name: "Signed<PrivateMessage>::parse_detached",
        reads: &[Kind::Private(Form::Detached)],
        parse: |_, i| {
            Signed::<PrivateMessage>::parse_detached(i.bytes, texts(i.texts), i.at).map(drop)
        },
    },
    Parser {
        name: "Signed<PrivateMessage>::parse_link",
        reads: &[Kind::Private(Form::Link)],
        parse: |w, i| {
            Signed::<PrivateMessage>::parse_link(i.bytes, texts(i.texts), &w.message_cert, i.at)
                .map(drop)
        },
    },
    Parser {
        name: "Signed<Article>::parse",
        reads: &[Kind::Article(Form::Whole)],
        parse: |_, i| Signed::<Article>::parse(i.bytes, i.at).map(drop),
    },
    Parser {
        name: "Signed<Article>::parse_detached",
        reads: &[Kind::Article(Form::Detached)],
        parse: |_, i| Signed::<Article>::parse_detached(i.bytes, texts(i.texts), i.at).map(drop),
    },
    Parser {
        name: "Signed<Article>::parse_link",
        reads: &[Kind::Article(Form::Link)],
        parse: |w, i| {
            Signed::<Article>::parse_link(i.bytes, texts(i.texts), &w.message_cert, i.at).map(drop)
        },
    },
    // A box is shown, and so accepted, in the three states that show
    // its message; every other is a refusal.
    Parser {
        name: "sealed::open",
        reads: &[Kind::Sealed],
        parse: |w, i| match sealed::open(i.bytes, &w.reader, &w.opening, &mut Fresh) {
            Opened::Verified { .. } | Opened::Deniable { .. } | Opened::Unverified { .. } => Ok(()),
            Opened::Invalid { error, .. } | Opened::Dropped(error) | Opened::Unopened(error) => {
                Err(error)
            }
        },
    },
];

/// Every parser that reads `kind`.
pub fn readers(kind: Kind) -> impl Iterator<Item = &'static Parser> {
    PARSERS.iter().filter(move |p| p.reads.contains(&kind))
}

// --- The objects ----------------------------------------------------------

/// Each kind's domain; a message's, its whole form's.
const DOMAINS: &[(&str, Kind)] = {
    use hl_identity::registrar as r;
    use hl_identity::{attestation, card, cert, envelope, friendship, handover, message, proof};
    &[
        (cert::DOMAIN, Kind::DeviceCert),
        (card::DOMAIN, Kind::Card),
        (attestation::DOMAIN, Kind::Attestation),
        (proof::DOMAIN, Kind::LoginProof),
        (proof::DEVICE_DOMAIN, Kind::DeviceProof),
        (proof::SERVER_DOMAIN, Kind::Challenge),
        (proof::TRTP_SERVER_DOMAIN, Kind::TrtpChallenge),
        (enroll::DOMAIN, Kind::EnrollRequest),
        (enroll::CLAIM_DOMAIN, Kind::SessionClaim),
        (r::REGISTER_DOMAIN, Kind::Register),
        (r::REVOKE_DEVICE_DOMAIN, Kind::RevokeDevice),
        (r::REVOKE_IDENTITY_DOMAIN, Kind::RevokeIdentity),
        (r::ROTATE_DOMAIN, Kind::Rotate),
        (r::FREEZE_DOMAIN, Kind::Freeze),
        (r::REVOKE_ATTESTATION_DOMAIN, Kind::RevokeAttestation),
        (r::DEVICE_EPOCH_DOMAIN, Kind::DeviceEpoch),
        (r::RECORDS_DOMAIN, Kind::RecordList),
        (r::LOG_DOMAIN, Kind::LogList),
        (r::STATS_DOMAIN, Kind::Stats),
        (envelope::PUT_DOMAIN, Kind::EnvelopePut),
        (handover::DOMAIN, Kind::Handover),
        (friendship::OFFER_DOMAIN, Kind::Offer),
        (friendship::ACCEPT_DOMAIN, Kind::Acceptance),
        (friendship::WITHDRAW_DOMAIN, Kind::Withdrawal),
        (message::CHAT_DOMAIN, Kind::Chat(Form::Whole)),
        (message::MESSAGE_DOMAIN, Kind::Private(Form::Whole)),
        (message::NEWS_DOMAIN, Kind::Article(Form::Whole)),
    ]
};

/// `kind` in `form`; only a message has a form other than whole.
pub fn in_form(kind: Kind, form: Form) -> Kind {
    match kind {
        Kind::Chat(_) => Kind::Chat(form),
        Kind::Private(_) => Kind::Private(form),
        Kind::Article(_) => Kind::Article(form),
        k => {
            assert_eq!(form, Form::Whole, "{k:?}");
            k
        }
    }
}

/// The kind of a vector object by its `domain`, in the form it is in.
fn kind_of(domain: &str, form: Form) -> Kind {
    let (_, kind) = DOMAINS.iter().find(|(d, _)| *d == domain).expect(domain);
    in_form(*kind, form)
}

/// The domain `kind` is signed under.
pub fn domain_of(kind: Kind) -> &'static str {
    let whole = in_form(kind, Form::Whole);
    DOMAINS
        .iter()
        .find(|(_, k)| *k == whole)
        .expect("a signed kind")
        .0
}

/// Keys whose hex is not an object a parser reads: keys, secrets,
/// values derived from an object, and parts of one read whole.
pub const NOT_OBJECT_KEYS: &[&str] = &[
    "unsigned_hex",
    "signature_hex",
    "signature_input_hex",
    "ack_hex",
    "ack_input_hex",
    "hash_hex",
    "seed_hex",
    "public_hex",
    "public_enc_hex",
    "device_hex",
    "challenge_hex",
    "server_key_hex",
    "exporter_hex",
    "pairing_secret_hex",
    "secret_hex",
    "commitment_hex",
    "input_hex",
    "pair_hex",
    "offerer_fingerprint_hex",
    "offeree_fingerprint_hex",
    "auth_hash_hex",
    "auth_key_hex",
    "derived_from_hex",
    "enc_key_hex",
    "nonce_hex",
    "salt_hex",
    "associated_data_hex",
    "password_hex",
    "tag_hex",
    "enc_hex",
    "ephemeral_secret_hex",
    "ikm_e_hex",
    "padded_hex",
    "plaintext_hex",
    "sender_enc_hex",
];

/// Objects with a domain that are refused by design, as a reject list
/// says.
const REFUSED_OBJECTS: &[&str] = &[
    // Signed by the key it hands over to, not the one it hands over from.
    "handover:handovers.h1_2_by_new.signed_hex",
];

/// Whether a reject list, or a case of one, holds `path`.
pub fn in_rejects(path: &str) -> bool {
    path.split(['.', '['])
        .any(|k| k.ends_with("rejects") || k == "rejected")
}

/// Every object in the vector files a parser accepts, and the paths of
/// those refused by design: a case whose `expect` says so, and
/// [`REFUSED_OBJECTS`].
pub fn catalog() -> &'static (Vec<Item>, Vec<String>) {
    static CATALOG: OnceLock<(Vec<Item>, Vec<String>)> = OnceLock::new();
    CATALOG.get_or_init(|| build(world()))
}

pub fn items() -> &'static [Item] {
    &catalog().0
}

/// Every JSON object under `j` with a `domain` and a `signed_hex`.
fn signed<'a>(j: &'a Json, path: String, out: &mut Vec<(String, &'a Json)>) {
    let join = |k: &str| {
        if path.is_empty() {
            k.to_owned()
        } else {
            format!("{path}.{k}")
        }
    };
    match j {
        Json::Object(m) => {
            if m.contains_key("domain") && m.contains_key("signed_hex") {
                out.push((path.clone(), j));
            }
            for (k, v) in m {
                signed(v, join(k), out);
            }
        }
        Json::Array(a) => {
            for (i, v) in a.iter().enumerate() {
                signed(v, format!("{path}[{i}]"), out);
            }
        }
        _ => {}
    }
}

fn build(w: &World) -> (Vec<Item>, Vec<String>) {
    let v = &w.identity;
    let at = u64_at(v, "messages.at");
    let offer = hex_at(v, "friend_objects.offer.signed_hex");
    let mut items = Vec::new();
    let mut refused = Vec::new();
    let mut add = |path: String, kind, bytes, texts: Vec<String>, at| {
        items.push(Item {
            path,
            kind,
            bytes,
            texts,
            at,
            offer: offer.clone(),
        })
    };

    for (file, j) in [("identity", v), ("handover", &w.handover)] {
        let mut objects = Vec::new();
        signed(j, String::new(), &mut objects);
        for (path, o) in objects {
            let domain = str_at(o, "domain");
            let texts: Vec<String> = o["texts"].as_array().map_or(vec![], |t| {
                t.iter().map(|t| t.as_str().unwrap().to_owned()).collect()
            });
            for (key, form) in [
                ("signed_hex", Form::Whole),
                ("detached_hex", Form::Detached),
                ("link_hex", Form::Link),
            ] {
                if let Some(hex) = o[key].as_str() {
                    let t = if form == Form::Whole {
                        vec![]
                    } else {
                        texts.clone()
                    };
                    let path = format!("{file}:{path}.{key}");
                    add(path, kind_of(domain, form), unhex(hex), t, at);
                }
            }
        }
    }

    for (path, kind) in [
        ("bundle.encoded_hex", Kind::Bundle),
        ("sealed_message.sealed_hex", Kind::Sealed),
        ("deniable_box.sealed_hex", Kind::Sealed),
        (
            "mixed_order_key.accepted.signed_hex",
            Kind::Chat(Form::Whole),
        ),
        ("mixed_order_key.accepted.cert_hex", Kind::DeviceCert),
        (
            "revoke_device_by_device.fields.signer_cert",
            Kind::DeviceCert,
        ),
        (
            "revoke_device_by_epoch_device.fields.signer_cert",
            Kind::DeviceCert,
        ),
        ("envelope.decoy.kdf_hex", Kind::Kdf),
        ("friend_objects.friendship.array_hex", Kind::Friendship),
        (
            "friend_objects.friendship_again.array_hex",
            Kind::Friendship,
        ),
        (
            "friend_objects.friendship_reaccepted.array_hex",
            Kind::Friendship,
        ),
    ] {
        add(
            format!("identity:{path}"),
            kind,
            hex_at(v, path),
            vec![],
            at,
        );
    }
    for (i, c) in v["envelope"]["cases"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        for (key, kind) in [
            ("store_signed_hex", Kind::EnvelopePut),
            ("delete_signed_hex", Kind::EnvelopePut),
            ("envelope_hex", Kind::KeyEnvelope),
            ("kdf_hex", Kind::Kdf),
        ] {
            let path = format!("identity:envelope.cases[{i}].{key}");
            add(path, kind, hex_at(c, key), vec![], at);
        }
    }
    for (cases, kind, ok) in [
        ("cert_window.cases", Kind::Chat(Form::Whole), "ok"),
        ("friend_cert_window", Kind::Offer, "accepted"),
    ] {
        let list = cases.split('.').fold(v, |j, k| &j[k]);
        for (i, c) in list.as_array().unwrap().iter().enumerate() {
            let path = format!("identity:{cases}[{i}].signed_hex");
            match c["expect"].as_str() {
                Some(e) if e == ok => {
                    let at = c["sent"].as_u64().unwrap_or(at);
                    add(path, kind, hex_at(c, "signed_hex"), vec![], at)
                }
                _ => refused.push(path),
            }
        }
    }
    // No vector holds a stats object or a page of the issuance log, so
    // each is sealed here with the registrar's key.
    let reg = [(domain_of(Kind::Stats), seed("registrar"))];
    let stats = [
        "at",
        "identities",
        "issued_24h",
        "issued_7d",
        "issued_total",
    ]
    .into_iter()
    .chain(["revoked_total", "frozen", "log_seq"])
    .map(|k| (Value::Text(k.into()), Value::Uint(7)))
    .chain([(Value::Text("v".into()), Value::Uint(1))])
    .chain([(
        Value::Text("registrar".into()),
        Value::Text("hl.example".into()),
    )])
    .collect();
    add(
        "built:stats".into(),
        Kind::Stats,
        seal(stats, &reg),
        vec![],
        at,
    );
    let mut log = map_entries(&hex_at(v, "records.signed_hex"));
    log.retain(|(k, _)| *k != Value::Text("sig".into()) && *k != Value::Text("fingerprint".into()));
    let reg = [(domain_of(Kind::LogList), seed("registrar"))];
    add(
        "built:log".into(),
        Kind::LogList,
        seal(log, &reg),
        vec![],
        at,
    );

    // An acceptance is read beside the offer it names.
    let by_hash = |hash: &[u8]| {
        items
            .iter()
            .find(|i| i.kind == Kind::Offer && Sha256::digest(&i.bytes).as_slice() == hash)
            .map(|i| i.bytes.clone())
            .expect("an acceptance's offer is a vector")
    };
    let offers: Vec<Vec<u8>> = items
        .iter()
        .map(|i| match i.kind {
            Kind::Acceptance => by_hash(
                &map_entries(&i.bytes)
                    .into_iter()
                    .find_map(|(k, v)| match (k, v) {
                        (Value::Text(k), Value::Bytes(b)) if k == "offer" => Some(b),
                        _ => None,
                    })
                    .unwrap(),
            ),
            _ => i.offer.clone(),
        })
        .collect();
    for (i, o) in items.iter_mut().zip(offers) {
        i.offer = o;
    }

    let (by_design, items): (Vec<Item>, Vec<Item>) = items
        .into_iter()
        .partition(|i| REFUSED_OBJECTS.contains(&i.path.as_str()));
    refused.extend(by_design.into_iter().map(|i| i.path));
    (items, refused)
}

/// Every object a vector file holds, by path: each string under a key
/// ending in `hex`, and each signed object nested under a `fields`.
pub fn object_paths(
    file: &str,
    j: &Json,
    path: &str,
    fields: bool,
    out: &mut Vec<(String, Vec<u8>)>,
) {
    match j {
        Json::Object(m) => {
            for (k, v) in m {
                let p = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                match v.as_str() {
                    Some(hex) if k.ends_with("hex") => {
                        out.push((format!("{file}:{p}"), unhex(hex)))
                    }
                    Some(s) if fields && nested_object(s) => {
                        out.push((format!("{file}:{p}"), unhex(s)))
                    }
                    _ => object_paths(file, v, &p, fields || k == "fields", out),
                }
            }
        }
        Json::Array(a) => {
            for (i, v) in a.iter().enumerate() {
                let p = format!("{path}[{i}]");
                match v.as_str() {
                    Some(s) if fields && nested_object(s) => {
                        out.push((format!("{file}:{p}"), unhex(s)))
                    }
                    _ => object_paths(file, v, &p, fields, out),
                }
            }
        }
        _ => {}
    }
}

/// Hex of a canonical CBOR map with a `sig`.
fn nested_object(s: &str) -> bool {
    s.len() % 2 == 0
        && s.bytes().all(|b| b.is_ascii_hexdigit())
        && matches!(cbor::decode_canonical(&unhex(s)), Ok(v) if v.get("sig").is_some())
}

/// `entries` signed as the crate's `seal` would, under each of `signers`
/// in turn into `sig` and then `ack`, every signature over the map
/// without either.
pub fn seal(mut entries: Vec<(Value, Value)>, signers: &[(&str, [u8; 32])]) -> Vec<u8> {
    use ed25519_dalek::{Signer, SigningKey};
    let body = cbor::encode(&Value::Map(entries.clone()));
    for ((domain, seed), key) in signers.iter().zip(["sig", "ack"]) {
        let msg = [domain.as_bytes(), &[0], &body].concat();
        let sig = SigningKey::from_bytes(seed).sign(&msg).to_bytes();
        entries.push((Value::Text(key.into()), Value::Bytes(sig.to_vec())));
    }
    cbor::encode(&Value::Map(entries))
}

// --- Rewriting objects ----------------------------------------------------

pub fn map_entries(bytes: &[u8]) -> Vec<(Value, Value)> {
    match cbor::decode_canonical(bytes).expect("a vector is canonical") {
        Value::Map(entries) => entries,
        other => panic!("not a map: {other:?}"),
    }
}

/// `bytes`, a map, with `key` set to `value`.
pub fn with_key(bytes: &[u8], key: &str, value: Value) -> Vec<u8> {
    let mut entries = map_entries(bytes);
    entries.retain(|(k, _)| *k != Value::Text(key.into()));
    entries.push((Value::Text(key.into()), value));
    cbor::encode(&Value::Map(entries))
}

/// A friendship's two members.
pub fn members(bytes: &[u8]) -> [Vec<u8>; 2] {
    match cbor::decode_canonical(bytes) {
        Ok(Value::Array(items)) => match <[Value; 2]>::try_from(items) {
            Ok([Value::Bytes(a), Value::Bytes(b)]) => [a, b],
            _ => panic!("not a friendship"),
        },
        _ => panic!("not a friendship"),
    }
}

/// The plaintext a sealed vector box holds, and whether it is deniable.
pub fn sealed_plaintext(w: &World, bytes: &[u8]) -> (Vec<u8>, bool) {
    match bytes[0] {
        sealed::SIGNED_BOX => (hex_at(&w.identity, "private_message.signed_hex"), false),
        _ => (hex_at(&w.identity, "deniable_box.plaintext_hex"), true),
    }
}

/// `plaintext` sealed to the vector reader as a box of its form would
/// be, so that what a test changes inside a box is read.
pub fn reseal(w: &World, plaintext: &[u8], deniable: bool) -> Vec<u8> {
    use hpke::aead::AesGcm256;
    use hpke::kdf::HkdfSha256;
    use hpke::kem::X25519HkdfSha256 as Kem;
    use hpke::{Deserializable, OpModeS, Serializable};

    let padded = hl_identity::message::pad(plaintext, deniable).unwrap();
    let pk = |k: &[u8; 32]| <Kem as hpke::Kem>::PublicKey::from_bytes(k).unwrap();
    let (form, info, mode, pk_s) = if deniable {
        let device = seed("device");
        // The device's X25519 secret, as `DeviceKey::from_seed` derives it.
        let mut h = Sha256::new();
        h.update(b"hl-identity/device-enc/v1");
        h.update(device);
        let sk = <Kem as hpke::Kem>::PrivateKey::from_bytes(&h.finalize()).unwrap();
        let pk_s = DeviceKey::from_seed(&device).public_enc();
        let mode = OpModeS::Auth((sk, pk(&pk_s)));
        (
            sealed::DENIABLE_BOX,
            sealed::DENIABLE_INFO,
            mode,
            pk_s.to_vec(),
        )
    } else {
        (
            sealed::SIGNED_BOX,
            sealed::SIGNED_INFO,
            OpModeS::Base,
            vec![],
        )
    };
    let mut rng = fixed_draw();
    let (enc, ct) = hpke::single_shot_seal::<AesGcm256, HkdfSha256, Kem, _>(
        &mode,
        &pk(&w.reader.public_enc()),
        info,
        &padded,
        &[form],
        &mut rng,
    )
    .unwrap();
    [&[form][..], &pk_s, &enc.to_bytes(), &ct].concat()
}

/// HPKE's one draw, fixed: a test box needs no fresh key.
fn fixed_draw() -> impl hpke::rand_core::CryptoRng {
    struct Ikm;
    impl hpke::rand_core::RngCore for Ikm {
        fn next_u32(&mut self) -> u32 {
            0
        }
        fn next_u64(&mut self) -> u64 {
            0
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            dest.fill(0xe3);
        }
    }
    impl hpke::rand_core::CryptoRng for Ikm {}
    Ikm
}

/// The catalog's object at `path`.
pub fn item(path: &str) -> &'static Item {
    items()
        .iter()
        .find(|i| i.path == path)
        .unwrap_or_else(|| panic!("no object at {path}"))
}

/// The seed of `keys.{name}` in the identity file.
pub fn seed(name: &str) -> [u8; 32] {
    unhex32(str_at(&world().identity, &format!("keys.{name}.seed_hex")))
}
