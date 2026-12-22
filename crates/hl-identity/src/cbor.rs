//! The CBOR subset the identity objects use, with deterministic encoding.
//!
//! Identity objects are maps of text keys to unsigned integers, byte
//! strings, text strings, arrays, nested maps and the two booleans — five
//! major types and two simple values. That is
//! small enough that a purpose-built codec is shorter than the glue around a
//! general one, and it lets the crate own the property that matters most:
//! every object has exactly one valid encoding (RFC 8949 §4.2.1), so a
//! signature over "the bytes" is unambiguous.
//!
//! Canonical form is enforced on the way in by decode-then-re-encode:
//! [`decode_canonical`] rejects any input whose re-encoding differs from the
//! input. Shortest integer heads, definite lengths, sorted map keys and the
//! absence of duplicates all fall out of that one comparison.

use std::fmt;

/// A decoded CBOR value from the supported subset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Uint(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    /// Entries in encoded order. [`encode`] sorts them; [`decode_canonical`]
    /// guarantees they arrived sorted.
    Map(Vec<(Value, Value)>),
    /// `false` and `true`, simple values 20 and 21 — the registrar's
    /// freeze and a record list's `more` are the objects that need them.
    Bool(bool),
}

/// Why a byte string failed to decode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CborError {
    /// Input ended inside an item.
    Truncated,
    /// Trailing bytes after the top-level item.
    Trailing,
    /// A major type or additional-information value outside the subset
    /// (negative integers, floats, tags, indefinite lengths, and every
    /// simple value but the two booleans).
    Unsupported(u8),
    /// A text string that wasn't UTF-8.
    Utf8,
    /// Nesting deeper than the codec is willing to follow.
    TooDeep,
    /// The input was well-formed but not the deterministic encoding.
    NotCanonical,
}

impl fmt::Display for CborError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CborError::Truncated => write!(f, "truncated CBOR"),
            CborError::Trailing => write!(f, "trailing bytes after CBOR item"),
            CborError::Unsupported(b) => write!(f, "unsupported CBOR head byte 0x{b:02x}"),
            CborError::Utf8 => write!(f, "CBOR text string is not UTF-8"),
            CborError::TooDeep => write!(f, "CBOR nesting too deep"),
            CborError::NotCanonical => write!(f, "CBOR is not in deterministic encoding"),
        }
    }
}

impl std::error::Error for CborError {}

const MAX_DEPTH: usize = 8;

fn put_head(out: &mut Vec<u8>, major: u8, n: u64) {
    let mt = major << 5;
    if n < 24 {
        out.push(mt | n as u8);
    } else if n <= 0xff {
        out.push(mt | 24);
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(mt | 25);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else if n <= 0xffff_ffff {
        out.push(mt | 26);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    } else {
        out.push(mt | 27);
        out.extend_from_slice(&n.to_be_bytes());
    }
}

fn encode_into(v: &Value, out: &mut Vec<u8>) {
    match v {
        Value::Uint(n) => put_head(out, 0, *n),
        Value::Bytes(b) => {
            put_head(out, 2, b.len() as u64);
            out.extend_from_slice(b);
        }
        Value::Text(s) => {
            put_head(out, 3, s.len() as u64);
            out.extend_from_slice(s.as_bytes());
        }
        Value::Array(items) => {
            put_head(out, 4, items.len() as u64);
            for item in items {
                encode_into(item, out);
            }
        }
        Value::Map(entries) => {
            // Sort by the encoded key bytes — the §4.2.1 rule. Keys are
            // encoded once here and reused, so sorting doesn't re-encode.
            let mut encoded: Vec<(Vec<u8>, &Value)> = entries
                .iter()
                .map(|(k, v)| {
                    let mut kb = Vec::new();
                    encode_into(k, &mut kb);
                    (kb, v)
                })
                .collect();
            encoded.sort_by(|a, b| a.0.cmp(&b.0));
            put_head(out, 5, encoded.len() as u64);
            for (kb, v) in encoded {
                out.extend_from_slice(&kb);
                encode_into(v, out);
            }
        }
        Value::Bool(b) => out.push(if *b { 0xf5 } else { 0xf4 }),
    }
}

/// Encode a value in deterministic form.
pub fn encode(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(v, &mut out);
    out
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Result<u8, CborError> {
        let b = *self.buf.get(self.pos).ok_or(CborError::Truncated)?;
        self.pos += 1;
        Ok(b)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], CborError> {
        let end = self.pos.checked_add(n).ok_or(CborError::Truncated)?;
        let s = self.buf.get(self.pos..end).ok_or(CborError::Truncated)?;
        self.pos = end;
        Ok(s)
    }

    fn head(&mut self) -> Result<(u8, u64), CborError> {
        let b = self.byte()?;
        let major = b >> 5;
        let ai = b & 0x1f;
        let n = match ai {
            0..=23 => ai as u64,
            24 => self.byte()? as u64,
            25 => u16::from_be_bytes(self.take(2)?.try_into().unwrap()) as u64,
            26 => u32::from_be_bytes(self.take(4)?.try_into().unwrap()) as u64,
            27 => u64::from_be_bytes(self.take(8)?.try_into().unwrap()),
            _ => return Err(CborError::Unsupported(b)),
        };
        Ok((major, n))
    }

    fn item(&mut self, depth: usize) -> Result<Value, CborError> {
        if depth > MAX_DEPTH {
            return Err(CborError::TooDeep);
        }
        let start = self.pos;
        // The booleans are one byte each, and are read before `head`
        // because major type 7's additional information means something
        // else there: 25–27 are floats, not lengths.
        match self.buf.get(self.pos) {
            Some(0xf4) => {
                self.pos += 1;
                return Ok(Value::Bool(false));
            }
            Some(0xf5) => {
                self.pos += 1;
                return Ok(Value::Bool(true));
            }
            _ => {}
        }
        let (major, n) = self.head()?;
        let len = |n: u64| usize::try_from(n).map_err(|_| CborError::Truncated);
        match major {
            0 => Ok(Value::Uint(n)),
            2 => Ok(Value::Bytes(self.take(len(n)?)?.to_vec())),
            3 => {
                let s = std::str::from_utf8(self.take(len(n)?)?).map_err(|_| CborError::Utf8)?;
                Ok(Value::Text(s.to_owned()))
            }
            4 => {
                let count = len(n)?;
                // A count larger than the remaining input can't be honest;
                // refuse before allocating.
                if count > self.buf.len() - self.pos {
                    return Err(CborError::Truncated);
                }
                let mut items = Vec::with_capacity(count);
                for _ in 0..count {
                    items.push(self.item(depth + 1)?);
                }
                Ok(Value::Array(items))
            }
            5 => {
                let count = len(n)?;
                if count > (self.buf.len() - self.pos) / 2 {
                    return Err(CborError::Truncated);
                }
                let mut entries = Vec::with_capacity(count);
                for _ in 0..count {
                    let k = self.item(depth + 1)?;
                    let v = self.item(depth + 1)?;
                    entries.push((k, v));
                }
                Ok(Value::Map(entries))
            }
            _ => Err(CborError::Unsupported(self.buf[start])),
        }
    }
}

/// Decode one item, requiring the input to be exactly its deterministic
/// encoding. This is the only decoder the crate exposes: an object that
/// isn't canonical has no signature worth checking.
pub fn decode_canonical(bytes: &[u8]) -> Result<Value, CborError> {
    let mut r = Reader { buf: bytes, pos: 0 };
    let v = r.item(0)?;
    if r.pos != bytes.len() {
        return Err(CborError::Trailing);
    }
    if encode(&v) != bytes {
        return Err(CborError::NotCanonical);
    }
    if has_duplicate_keys(&v) {
        return Err(CborError::NotCanonical);
    }
    Ok(v)
}

/// The length of the one item at the start of `bytes`, whatever follows
/// it: a padded plaintext's map (`e2e-messages.md` §3.7). Whether the
/// item is canonical is [`decode_canonical`]'s to say.
pub(crate) fn item_len(bytes: &[u8]) -> Result<usize, CborError> {
    let mut r = Reader { buf: bytes, pos: 0 };
    r.item(0)?;
    Ok(r.pos)
}

/// Sorted maps put duplicates side by side, so one pass over each map's
/// adjacent key pairs finds them. Re-encoding alone can't: a duplicated
/// key re-encodes to the same duplicated bytes.
fn has_duplicate_keys(v: &Value) -> bool {
    match v {
        Value::Map(entries) => {
            entries.windows(2).any(|w| w[0].0 == w[1].0)
                || entries
                    .iter()
                    .any(|(k, v)| has_duplicate_keys(k) || has_duplicate_keys(v))
        }
        Value::Array(items) => items.iter().any(has_duplicate_keys),
        _ => false,
    }
}

impl Value {
    /// Look up a text key in a map. `None` for a missing key *or* a
    /// non-map; callers treat both as "field absent".
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Map(entries) => entries
                .iter()
                .find(|(k, _)| matches!(k, Value::Text(t) if t == key))
                .map(|(_, v)| v),
            _ => None,
        }
    }

    /// The same map with one text key removed. Used to produce the
    /// signed bytes (the object without its `sig`).
    pub fn without(&self, key: &str) -> Value {
        match self {
            Value::Map(entries) => Value::Map(
                entries
                    .iter()
                    .filter(|(k, _)| !matches!(k, Value::Text(t) if t == key))
                    .cloned()
                    .collect(),
            ),
            other => other.clone(),
        }
    }
}

/// Build a map value from text keys. `None` values are omitted, which is
/// how optional fields stay out of the encoding.
pub fn map(entries: Vec<(&str, Option<Value>)>) -> Value {
    Value::Map(
        entries
            .into_iter()
            .filter_map(|(k, v)| v.map(|v| (Value::Text(k.to_owned()), v)))
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heads_are_shortest() {
        assert_eq!(encode(&Value::Uint(0)), [0x00]);
        assert_eq!(encode(&Value::Uint(23)), [0x17]);
        assert_eq!(encode(&Value::Uint(24)), [0x18, 0x18]);
        assert_eq!(encode(&Value::Uint(256)), [0x19, 0x01, 0x00]);
        assert_eq!(
            encode(&Value::Uint(1 << 32)),
            [0x1b, 0, 0, 0, 1, 0, 0, 0, 0]
        );
    }

    #[test]
    fn map_keys_sort_by_encoded_bytes() {
        // Length-first: "z" (0x61 'z') sorts before "aa" (0x62 'a' 'a').
        let v = map(vec![
            ("aa", Some(Value::Uint(1))),
            ("z", Some(Value::Uint(2))),
        ]);
        assert_eq!(encode(&v), [0xa2, 0x61, b'z', 0x02, 0x62, b'a', b'a', 0x01]);
    }

    #[test]
    fn non_canonical_is_rejected() {
        // uint 1 encoded with a one-byte argument.
        assert_eq!(
            decode_canonical(&[0x18, 0x01]),
            Err(CborError::NotCanonical)
        );
        // Map with keys out of order.
        assert_eq!(
            decode_canonical(&[0xa2, 0x62, b'a', b'a', 0x01, 0x61, b'z', 0x02]),
            Err(CborError::NotCanonical)
        );
        // Duplicate keys re-encode to the same bytes, so they need their
        // own guard.
        assert_eq!(
            decode_canonical(&[0xa2, 0x61, b'a', 0x01, 0x61, b'a', 0x02]),
            Err(CborError::NotCanonical)
        );
    }

    #[test]
    fn unsupported_types_are_rejected() {
        assert_eq!(decode_canonical(&[0x20]), Err(CborError::Unsupported(0x20))); // -1
        assert_eq!(decode_canonical(&[0xf6]), Err(CborError::Unsupported(0xf6))); // null
        assert_eq!(decode_canonical(&[0xf7]), Err(CborError::Unsupported(0xf7))); // undefined
        assert_eq!(
            decode_canonical(&[0xf9, 0x3c, 0x00]),
            Err(CborError::Unsupported(0xf9))
        ); // half-float 1.0
        assert_eq!(
            decode_canonical(&[0x5f, 0xff]),
            Err(CborError::Unsupported(0x5f))
        ); // indefinite
        assert_eq!(
            decode_canonical(&[0xc0, 0x00]),
            Err(CborError::Unsupported(0xc0))
        ); // tag
    }

    #[test]
    fn booleans_are_one_byte_each() {
        assert_eq!(encode(&Value::Bool(false)), [0xf4]);
        assert_eq!(encode(&Value::Bool(true)), [0xf5]);
        assert_eq!(decode_canonical(&[0xf5]), Ok(Value::Bool(true)));
        // The two-byte simple-value form of 21 is not the deterministic
        // encoding, and is not one this codec reads at all.
        assert_eq!(
            decode_canonical(&[0xf8, 0x15]),
            Err(CborError::Unsupported(0xf8))
        );
    }

    #[test]
    fn round_trip() {
        let v = map(vec![
            ("v", Some(Value::Uint(1))),
            ("b", Some(Value::Bytes(vec![1, 2, 3]))),
            ("t", Some(Value::Text("hi".into()))),
            (
                "a",
                Some(Value::Array(vec![
                    Value::Uint(7),
                    map(vec![("x", Some(Value::Uint(0)))]),
                ])),
            ),
            ("skip", None),
        ]);
        let bytes = encode(&v);
        let back = decode_canonical(&bytes).unwrap();
        assert_eq!(encode(&back), bytes);
        assert_eq!(back.get("t"), Some(&Value::Text("hi".into())));
        assert!(back.get("skip").is_none());
        assert!(back.without("v").get("v").is_none());
    }
}

/// The codec against inputs nobody wrote by hand: every value encodes to
/// the one form an independent encoder here gives it, decodes back to
/// itself with its map keys in bytewise order, and every other form of
/// it is refused with the error that names what is wrong.
#[cfg(test)]
mod props {
    use super::*;
    use proptest::collection::vec;
    use proptest::prelude::*;
    use proptest::sample::select;

    /// Each side of every change of head width (RFC 8949 §3), where a
    /// shortest-form encoder goes wrong if it does.
    const EDGES: [u64; 10] = [
        0,
        23,
        24,
        255,
        256,
        65_535,
        65_536,
        0xffff_ffff,
        1 << 32,
        u64::MAX,
    ];

    fn uint() -> impl Strategy<Value = u64> {
        prop_oneof![select(EDGES.to_vec()), 0..300u64, any::<u64>()]
    }

    /// Lengths at the same edges as far as memory allows: a 4 GiB string
    /// is not a test input.
    fn len() -> impl Strategy<Value = usize> {
        prop_oneof![
            8 => 0..30usize,
            2 => select(vec![255, 256]),
            1 => select(vec![65_535, 65_536]),
        ]
    }

    fn leaf() -> impl Strategy<Value = Value> {
        prop_oneof![
            uint().prop_map(Value::Uint),
            vec(any::<u8>(), 0..40).prop_map(Value::Bytes),
            (len(), any::<u8>()).prop_map(|(n, b)| Value::Bytes(vec![b; n])),
            "\\PC{0,12}".prop_map(Value::Text),
            (len(), select(vec!["a", "\u{e9}", "\u{1f600}"]))
                .prop_map(|(n, c)| Value::Text(c.repeat(n / c.len()) + &"a".repeat(n % c.len()))),
            any::<bool>().prop_map(Value::Bool),
        ]
    }

    /// Any value, with keys of every kind, including containers.
    fn value() -> impl Strategy<Value = Value> {
        leaf().prop_recursive(3, 24, 4, |inner| {
            prop_oneof![
                vec(inner.clone(), 0..4).prop_map(Value::Array),
                vec((inner.clone(), inner), 0..4).prop_map(unique_keys),
            ]
        })
    }

    /// A value buried under up to `MAX_DEPTH + 1` more levels, each an
    /// array, a map's key or a map's value, so that both sides of the
    /// depth limit come up.
    fn deep() -> impl Strategy<Value = Value> {
        (value(), vec(0..3u8, 0..=MAX_DEPTH + 1)).prop_map(|(v, layers)| {
            layers.into_iter().fold(v, |v, layer| match layer {
                0 => Value::Array(vec![v]),
                1 => Value::Map(vec![(v, Value::Uint(0))]),
                _ => Value::Map(vec![(Value::Uint(0), v)]),
            })
        })
    }

    fn unique_keys(entries: Vec<(Value, Value)>) -> Value {
        let mut seen = Vec::new();
        Value::Map(
            entries
                .into_iter()
                .filter(|(k, _)| {
                    let key = Writer::plain(k);
                    let new = !seen.contains(&key);
                    seen.push(key);
                    new
                })
                .collect(),
        )
    }

    /// Levels of nesting below the top item: what the decoder's depth
    /// limit counts.
    fn nesting(v: &Value) -> usize {
        let below = match v {
            Value::Array(items) => items.iter().map(nesting).max(),
            Value::Map(entries) => entries
                .iter()
                .map(|(k, v)| nesting(k).max(nesting(v)))
                .max(),
            _ => None,
        };
        below.map_or(0, |n| n + 1)
    }

    /// `v` with every map's entries in the order of their keys' bytes.
    fn sorted(v: &Value) -> Value {
        match v {
            Value::Array(items) => Value::Array(items.iter().map(sorted).collect()),
            Value::Map(entries) => {
                let mut entries: Vec<(Value, Value)> = entries
                    .iter()
                    .map(|(k, v)| (sorted(k), sorted(v)))
                    .collect();
                entries.sort_by_key(|(k, _)| Writer::plain(k));
                Value::Map(entries)
            }
            other => other.clone(),
        }
    }

    /// One way of writing a value other than its deterministic form.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Twist {
        /// A head one width longer than its argument needs.
        LongHead,
        /// A map's entries in descending key order.
        Unsorted,
        /// A map's first entry written twice.
        Duplicate,
        /// A string, array or map of indefinite length.
        Indefinite,
    }

    /// An encoder written apart from the crate's, so that neither is
    /// the other's oracle. It numbers the items it writes in order and
    /// can write the one numbered `twist.1` another way.
    struct Writer {
        out: Vec<u8>,
        next: usize,
        twist: Option<(Twist, usize)>,
        /// Which twist each item written could have taken.
        could: Vec<(Twist, usize)>,
    }

    impl Writer {
        fn new(twist: Option<(Twist, usize)>) -> Writer {
            Writer {
                out: Vec::new(),
                next: 0,
                twist,
                could: Vec::new(),
            }
        }

        fn plain(v: &Value) -> Vec<u8> {
            let mut w = Writer::new(None);
            w.item(v);
            w.out
        }

        fn head(&mut self, major: u8, n: u64, long: bool) {
            let shortest = match n {
                0..=23 => 0,
                24..=0xff => 1,
                0x100..=0xffff => 2,
                0x1_0000..=0xffff_ffff => 4,
                _ => 8,
            };
            let width = match (long, shortest) {
                (false, w) => w,
                (true, 0) => 1,
                (true, w) => w * 2,
            };
            let (ai, arg) = match width {
                0 => (n as u8, &[][..]),
                1 => (24, &n.to_be_bytes()[7..]),
                2 => (25, &n.to_be_bytes()[6..]),
                4 => (26, &n.to_be_bytes()[4..]),
                _ => (27, &n.to_be_bytes()[..]),
            };
            self.out.push(major << 5 | ai);
            self.out.extend_from_slice(arg);
        }

        fn item(&mut self, v: &Value) {
            let me = self.next;
            self.next += 1;
            let twist = self.twist.filter(|&(_, at)| at == me).map(|(t, _)| t);
            let long = twist == Some(Twist::LongHead);
            let indefinite = twist == Some(Twist::Indefinite);
            let arg = match v {
                Value::Uint(n) => Some(*n),
                Value::Bytes(b) => Some(b.len() as u64),
                Value::Text(s) => Some(s.len() as u64),
                Value::Array(items) => Some(items.len() as u64),
                Value::Map(entries) => Some(entries.len() as u64),
                Value::Bool(_) => None,
            };
            if arg.is_some_and(|n| n <= 0xffff_ffff) {
                self.could.push((Twist::LongHead, me));
            }
            if !matches!(v, Value::Uint(_) | Value::Bool(_)) {
                self.could.push((Twist::Indefinite, me));
            }
            if let Value::Map(entries) = v {
                if !entries.is_empty() {
                    self.could.push((Twist::Duplicate, me));
                }
                if entries.len() >= 2 {
                    self.could.push((Twist::Unsorted, me));
                }
            }
            match v {
                Value::Uint(n) => self.head(0, *n, long),
                Value::Bytes(b) => self.string(2, b, long, indefinite),
                Value::Text(s) => self.string(3, s.as_bytes(), long, indefinite),
                Value::Array(items) => {
                    self.open(4, items.len(), long, indefinite);
                    for item in items {
                        self.item(item);
                    }
                    self.close(indefinite);
                }
                Value::Map(entries) => {
                    let mut entries: Vec<&(Value, Value)> = entries.iter().collect();
                    entries.sort_by_key(|(k, _)| Writer::plain(k));
                    match twist {
                        Some(Twist::Unsorted) => entries.reverse(),
                        Some(Twist::Duplicate) => entries.insert(0, entries[0]),
                        _ => {}
                    }
                    self.open(5, entries.len(), long, indefinite);
                    for (k, v) in entries {
                        self.item(k);
                        self.item(v);
                    }
                    self.close(indefinite);
                }
                Value::Bool(b) => self.out.push(if *b { 0xf5 } else { 0xf4 }),
            }
        }

        fn string(&mut self, major: u8, b: &[u8], long: bool, indefinite: bool) {
            self.open(major, 0, false, indefinite);
            self.head(major, b.len() as u64, long);
            self.out.extend_from_slice(b);
            self.close(indefinite);
        }

        fn open(&mut self, major: u8, n: usize, long: bool, indefinite: bool) {
            if indefinite {
                self.out.push(major << 5 | 31);
            } else if major >= 4 {
                self.head(major, n as u64, long);
            }
        }

        fn close(&mut self, indefinite: bool) {
            if indefinite {
                self.out.push(0xff);
            }
        }
    }

    proptest! {
        /// P1: one encoding, and back. The crate's encoder writes what
        /// the independent one does (shortest heads, keys in bytewise
        /// order), and decoding that gives the value with its maps so
        /// ordered, or `TooDeep` past `MAX_DEPTH` levels. Cut short
        /// anywhere, it is truncated.
        #[test]
        fn encodes_one_way_and_decodes_back(
            v in deep(),
            tail in vec(any::<u8>(), 0..4),
            cut in any::<prop::sample::Index>(),
        ) {
            let bytes = Writer::plain(&v);
            prop_assert_eq!(encode(&v), bytes.clone());
            if nesting(&v) <= MAX_DEPTH {
                prop_assert_eq!(decode_canonical(&bytes), Ok(sorted(&v)));
                let padded = [bytes.as_slice(), &tail].concat();
                prop_assert_eq!(item_len(&padded), Ok(bytes.len()));
                let short = &bytes[..cut.index(bytes.len())];
                prop_assert_eq!(decode_canonical(short), Err(CborError::Truncated));
                prop_assert_eq!(item_len(short), Err(CborError::Truncated));
            } else {
                prop_assert_eq!(decode_canonical(&bytes), Err(CborError::TooDeep));
                prop_assert_eq!(item_len(&bytes), Err(CborError::TooDeep));
            }
        }

        /// P2: every other byte form of a value is refused, with the
        /// error for what makes it other.
        #[test]
        fn other_forms_are_refused(
            v in value(),
            twist in select(vec![Twist::LongHead, Twist::Unsorted, Twist::Duplicate, Twist::Indefinite]),
            pick in any::<prop::sample::Index>(),
            trailing in any::<u8>(),
        ) {
            let mut probe = Writer::new(None);
            probe.item(&v);
            let canonical = probe.out;
            prop_assert_eq!(
                decode_canonical(&[canonical.as_slice(), &[trailing]].concat()),
                Err(CborError::Trailing)
            );

            let at: Vec<usize> = probe
                .could
                .iter()
                .filter(|(t, _)| *t == twist)
                .map(|&(_, at)| at)
                .collect();
            prop_assume!(!at.is_empty());
            let mut w = Writer::new(Some((twist, *pick.get(&at))));
            w.item(&v);
            prop_assert_ne!(&w.out, &canonical);
            let want = match twist {
                // The first byte the two differ at is the indefinite head.
                Twist::Indefinite => {
                    let head = w.out.iter().zip(&canonical).position(|(a, b)| a != b);
                    Err(CborError::Unsupported(w.out[head.unwrap()]))
                }
                _ => Err(CborError::NotCanonical),
            };
            prop_assert_eq!(decode_canonical(&w.out), want);
        }
    }
}
