//! The rule for every equality and lookup in `check`, `verify` and `seen`:
//! its tests meet, beside the value itself, one that differs only in its
//! first byte and one only in its last; for an audience id, also one in
//! another case, and one shorter and one longer at each end. A comparison
//! looser than equality then answers one of them wrongly, which values
//! merely unlike each other would hide.

#![allow(dead_code)]

pub fn misses<const N: usize>(x: [u8; N]) -> [[u8; N]; 2] {
    let (mut first, mut last) = (x, x);
    first[0] ^= 1;
    last[N - 1] ^= 1;
    [first, last]
}

/// `s` with its first and its last byte replaced by a letter that every
/// grammar here takes.
pub fn text_misses(s: &str) -> [String; 2] {
    let other = |at: &str| if at == "b" { "c" } else { "b" };
    let end = s.len() - 1;
    [
        other(&s[..1]).to_string() + &s[1..],
        s[..end].to_string() + other(&s[end..]),
    ]
}

pub fn audience_misses(aud: &str) -> Vec<String> {
    let mut out = text_misses(aud).to_vec();
    out.extend([
        aud.to_uppercase(),
        aud[1..].to_string(),
        aud[..aud.len() - 1].to_string(),
        format!("b{aud}"),
        format!("{aud}b"),
    ]);
    out
}
