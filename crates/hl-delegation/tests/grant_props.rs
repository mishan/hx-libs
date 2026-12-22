//! Generated terms, valid or not: a predicate written from
//! `docs/delegation.md` §2.1 and §3 decides each the way `Grant::sign`
//! and `Grant::parse` do, and what is accepted round-trips.

mod common;

use std::cell::Cell;

use common::{agent, issuer, Terms};
use hl_delegation::grant::Grant;
use proptest::collection::vec;
use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

/// Scopes and whether the grammar admits them, judged by hand.
fn scope_pool() -> Vec<(String, bool)> {
    let judged = [
        ("*:*:*", true),
        ("a:b:c", true),
        ("github:pr.open:acme/*", true),
        ("github:pr.open:acme/repo", true),
        ("svc:*:a.b/..c/...", true),
        ("svc:act:host:22/x", true),
        ("Svc:act:x", false),
        ("svc:act", false),
        ("svc:pr.*:x", false),
        ("svc:act:/*", false),
        ("svc:act:a//b", false),
        ("svc:act:./x", false),
        ("svc:act:a/..", false),
        ("svc:act:a/", false),
        ("svc:act:has space", false),
    ];
    let mut pool: Vec<(String, bool)> = judged.iter().map(|(s, ok)| (s.to_string(), *ok)).collect();
    let (s, a) = ("s".repeat(32), "a".repeat(64));
    pool.push((format!("{s}:{a}:{}", "r".repeat(256)), true));
    pool.push((format!("{s}:{a}:{}", "r".repeat(257)), false));
    pool
}

fn ascending(v: &[String]) -> bool {
    v.windows(2).all(|w| w[0].as_bytes() < w[1].as_bytes())
}

fn accepts(t: &Terms, pool: &[(String, bool)]) -> bool {
    let audience = |a: &String| {
        (1..=128).contains(&a.len())
            && a.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    };
    let scope = |s: &String| pool.iter().any(|(p, ok)| p == s && *ok);
    t.agent != issuer().public()
        && (1..=4).contains(&t.aud.len())
        && t.aud.iter().all(audience)
        && ascending(&t.aud)
        && (1..=8).contains(&t.scopes.len())
        && t.scopes.iter().all(scope)
        && ascending(&t.scopes)
        && t.nbf < t.exp
        && t.exp - t.nbf <= 604_800
}

/// A list mostly of the allowed length and mostly sorted, so that some
/// thirty percent of all terms are accepted.
fn list(item: BoxedStrategy<String>, max: usize) -> impl Strategy<Value = Vec<String>> {
    let len = prop_oneof![
        8 => vec(item.clone(), 1..=max),
        1 => Just(vec![]),
        1 => vec(item, max + 1..=max + 2),
    ];
    (len, prop::bool::weighted(0.9)).prop_map(|(mut v, sort)| {
        if sort {
            v.sort();
            v.dedup();
        }
        v
    })
}

fn terms() -> impl Strategy<Value = Terms> {
    let aud = prop_oneof![
        40 => "[A-Za-z0-9.-]{1,12}",
        1 => Just(String::new()),
        1 => "[a-z]{128}",
        1 => "[a-z]{129}",
        1 => "[a-z]{0,3}[_ /\u{e9}][a-z]{0,3}",
    ];
    let pool = scope_pool();
    let valid: Vec<String> = pool.iter().filter(|p| p.1).map(|p| p.0.clone()).collect();
    let scope = prop_oneof![
        20 => prop::sample::select(valid),
        1 => prop::sample::select(pool).prop_map(|p| p.0),
    ];
    let nbf = prop_oneof![0..10u64, any::<u64>(), u64::MAX - 604_800..=u64::MAX];
    let span = prop_oneof![
        2 => Just(604_800i128),
        1 => Just(604_801),
        1 => -2..=2i128,
        6 => 1..=1_000_000i128,
    ];
    (
        prop::bool::weighted(0.05),
        list(aud.boxed(), 4),
        list(scope.boxed(), 8),
        nbf,
        span,
    )
        .prop_map(|(self_grant, aud, scopes, nbf, span)| Terms {
            agent: if self_grant {
                issuer().public()
            } else {
                agent()
            },
            aud,
            scopes,
            nbf,
            exp: (nbf as i128 + span).clamp(0, u64::MAX as i128) as u64,
        })
}

#[test]
fn sign_and_parse_decide_as_the_spec_does() {
    let pool = scope_pool();
    let accepted = Cell::new(0u32);
    let cases = 512;
    // A fixed seed, so the share accepted and every case checked are the
    // same on every run.
    let rng = TestRng::deterministic_rng(RngAlgorithm::ChaCha);
    let mut runner = TestRunner::new_with_rng(Config::with_cases(cases), rng);
    runner
        .run(&terms(), |t| {
            let want = accepts(&t, &pool);
            let signed = t.sign();
            prop_assert_eq!(signed.is_ok(), want, "sign: {:?}", signed);
            let parsed = Grant::parse(&t.seal());
            prop_assert_eq!(parsed.is_ok(), want, "parse: {:?}", parsed);
            if let Ok(g) = signed {
                prop_assert_eq!(g.bytes(), &t.seal()[..]);
                prop_assert_eq!(Grant::parse(g.bytes()), Ok(g));
                accepted.set(accepted.get() + 1);
            }
            Ok(())
        })
        .unwrap();
    let share = accepted.get() * 100 / cases;
    assert!((20..=80).contains(&share), "{share}% accepted");
}
