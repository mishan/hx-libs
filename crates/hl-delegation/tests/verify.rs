//! `verify`, case by case: I6 (a refusal changes nothing, an allow
//! records), the order of its steps, and the seen store's edges.

mod common;
mod near;

use std::collections::{BTreeMap, BTreeSet};

use common::request::{cases, World, NOW};
use common::{issuer, other, text};
use hl_delegation::check::{Config, Refused, Why};
use hl_delegation::scope::Action;
use hl_delegation::seen::{MemoryStore, SeenStore};
use hl_delegation::verify::{verify, Allowed, Revoked};
use hl_identity::cbor::Value;
use hl_identity::Fingerprint;
use near::{audience_misses, misses, text_misses};
use sha2::{Digest, Sha256};

fn run(w: &World, revoked: &Revoked, seen: &mut impl SeenStore) -> Result<Allowed, Refused> {
    let b = w.build();
    let roots: Vec<_> = b
        .roots
        .iter()
        .map(|(k, s)| (*k, s.iter().map(String::as_str).collect()))
        .collect();
    let config = Config::new(&b.config_aud, &roots).unwrap();
    let expected = Action::parse(&b.expected).unwrap();
    verify(
        &b.request, &b.payload, &expected, &config, revoked, b.now, seen,
    )
}

fn why(w: &World, seen: &mut impl SeenStore) -> Why {
    run(w, &none(), seen).unwrap_err().why
}

fn none() -> Revoked {
    Revoked::new([], [])
}

fn grant_revoked() -> Revoked {
    let name = Sha256::digest(World::base().grant_bytes()).into();
    Revoked::new([[0; 32], name], [Fingerprint::of(&other().public())])
}

fn key_revoked(key: [u8; 32]) -> Revoked {
    Revoked::new([[0; 32]], [&other().public(), &key].map(Fingerprint::of))
}

/// A store with a mark, an entry due to go at `NOW` and one that stays,
/// so that an insert wrongly made, or a prune without one, shows.
fn used_store() -> MemoryStore {
    let mut seen = MemoryStore::default();
    for (id, time) in [(1, NOW - 5000), (2, NOW - 1021), (3, NOW - 10)] {
        let recorded = seen.insert_if_absent(&[0xaa; 32], &[id; 16], time, time);
        assert_eq!(recorded, Ok(true));
    }
    seen
}

/// The base request with another id, signed at `time` and checked at `now`.
fn fresh(id: u8, time: u64, now: u64) -> World {
    let mut w = World::base();
    w.edits.push((text("id"), Some(Value::Bytes(vec![id; 16]))));
    (w.time, w.now) = (time, now);
    w
}

fn at(now: u64) -> World {
    let mut w = World::base();
    w.now = now;
    w
}

/// A reason's name, its variant's.
fn reason(why: &Why) -> String {
    let debug = format!("{why:?}");
    debug.split('(').next().unwrap().to_string()
}

/// Every variant of `Why`, read from its source, so that a new one fails
/// here until a case reaches it.
fn reasons() -> BTreeSet<String> {
    let source = include_str!("../src/check.rs");
    let body = source.split("pub enum Why {").nth(1).unwrap();
    let body = body.split("\n}").next().unwrap();
    body.lines()
        .map(str::trim)
        .filter(|l| l.starts_with(|c: char| c.is_ascii_uppercase()))
        .map(|l| l.split([',', '(', ' ']).next().unwrap().to_string())
        .collect()
}

#[test]
fn a_refusal_at_any_step_leaves_the_store_as_it_was() {
    let mut refusals: Vec<_> = cases()
        .into_iter()
        .filter(|c| c.2 > 0)
        .map(|(name, change, step)| {
            let mut w = World::base();
            change(&mut w);
            (name, w, none(), used_store(), step)
        })
        .collect();
    let base = World::base;
    let mut holding = used_store();
    assert!(run(&base(), &none(), &mut holding).is_ok());
    let mut forgetful = holding.clone();
    assert!(run(&fresh(8, NOW + 1021, NOW + 1021), &none(), &mut forgetful).is_ok());
    let (principal, agent) = (issuer().public(), base().agent);
    refusals.extend([
        ("grant revoked", base(), grant_revoked(), used_store(), 9),
        (
            "principal revoked",
            base(),
            key_revoked(principal),
            used_store(),
            9,
        ),
        ("agent revoked", base(), key_revoked(agent), used_store(), 9),
        ("replay", base(), none(), holding, 10),
        ("replay of what was pruned", base(), none(), forgetful, 10),
    ]);

    let (mut steps, mut texts) = (BTreeSet::new(), BTreeMap::new());
    for (name, w, revoked, mut seen, step) in refusals {
        let before = seen.clone();
        let refused = run(&w, &revoked, &mut seen).unwrap_err();
        assert_eq!(refused.step, step, "{name}: {refused}");
        assert_eq!(seen, before, "{name}");
        steps.insert(step);
        let text = refused.why.to_string();
        assert_ne!(text, "", "{name}");
        let whole = refused.to_string();
        assert!(whole.contains(&text) && whole.contains(&step.to_string()));
        let reason = reason(&refused.why);
        let sharing = texts.insert(text, reason.clone());
        assert_eq!(sharing.unwrap_or(reason.clone()), reason, "{name}");

        // The same store does change for a request that is allowed.
        let later = fresh(7, NOW + 1022, NOW + 1022);
        assert!(run(&later, &none(), &mut seen).is_ok(), "{name}");
        assert_ne!(seen, before, "{name}");
    }
    assert_eq!(steps, (1..=10).collect());
    assert_eq!(texts.into_values().collect::<BTreeSet<_>>(), reasons());
}

#[test]
fn an_allow_says_who_and_what_and_is_recorded() {
    let w = World::base();
    let mut seen = used_store();
    let ok = run(&w, &none(), &mut seen).unwrap();
    assert_eq!(ok.principal(), &issuer().public());
    assert_eq!(ok.agent(), &w.agent);
    assert_eq!(ok.action().to_string(), w.action);
    assert_eq!(ok.grant_hash()[..], Sha256::digest(w.grant_bytes())[..]);

    let mut want = used_store();
    let recorded = want.insert_if_absent(&w.agent, &[9; 16], NOW, NOW);
    assert_eq!(recorded, Ok(true));
    assert_eq!(seen, want);
    assert_eq!(why(&w, &mut seen), Why::Replay);
}

#[test]
fn a_near_miss_is_never_taken_for_the_value() {
    let base = World::base;
    let mut worlds: Vec<(&str, World, u8)> = vec![];
    let mut add = |name, change: &dyn Fn(&mut World), step| {
        let mut w = base();
        change(&mut w);
        worlds.push((name, w, step));
    };
    for near in audience_misses(&base().aud) {
        add("request aud", &|w| w.aud = near.clone(), 2);
        add("grant aud", &|w| w.grant.aud = vec![near.clone()], 5);
    }
    for near in misses(Sha256::digest(&base().payload).into()) {
        let body = Some(Value::Bytes(near.to_vec()));
        add("body", &|w| w.edits.push((text("body"), body.clone())), 2);
    }
    for near in text_misses(&base().expected) {
        add("action", &|w| w.expected = near.clone(), 2);
    }
    for near in misses(issuer().public()) {
        add("root", &|w| w.roots[0].0 = near, 5);
    }
    for near in misses(base().agent) {
        add("grant agent", &|w| w.grant.agent = near, 5);
    }
    for (name, w, step) in worlds {
        let refused = run(&w, &none(), &mut MemoryStore::default()).unwrap_err();
        assert_eq!(refused.step, step, "{name}");
    }

    let grant: [u8; 32] = Sha256::digest(base().grant_bytes()).into();
    let keys = [issuer().public(), base().agent].map(|k| Fingerprint::of(&k));
    let near_keys = keys.iter().flat_map(|k| misses(k.0)).map(Fingerprint);
    let near = Revoked::new(misses(grant), near_keys);
    assert!(run(&base(), &near, &mut MemoryStore::default()).is_ok());
    // Each value alone, with nothing else listed.
    for revoked in [
        Revoked::new([grant], []),
        Revoked::new([], [keys[0]]),
        Revoked::new([], [keys[1]]),
    ] {
        let refused = run(&base(), &revoked, &mut MemoryStore::default());
        assert_eq!(refused.unwrap_err().step, 9, "{revoked:?}");
    }
}

struct Broken;

impl SeenStore for Broken {
    type Error = &'static str;

    fn insert_if_absent(
        &mut self,
        _: &[u8; 32],
        _: &[u8; 16],
        _: u64,
        _: u64,
    ) -> Result<bool, &'static str> {
        Err("disk full")
    }
}

/// The store comes last and revocation just before it: with the agent
/// revoked and a store that fails, each step before still answers first.
#[test]
fn revocation_and_the_store_answer_after_every_other_step() {
    let revoked = key_revoked(World::base().agent);
    for (name, change, step) in cases() {
        let mut w = World::base();
        change(&mut w);
        let refused = run(&w, &revoked, &mut Broken).unwrap_err();
        assert_eq!(refused.step, if step == 0 { 9 } else { step }, "{name}");
    }
    let failed = Why::SeenStore("disk full".into());
    assert_eq!(why(&World::base(), &mut Broken), failed);
}

#[test]
fn a_replay_is_refused_at_every_edge_and_after_the_clock_steps_back() {
    let w = World::base();
    let mut seen = MemoryStore::default();
    assert!(run(&w, &none(), &mut seen).is_ok());
    assert_eq!(why(&at(NOW + 600), &mut seen), Why::Replay);
    for now in [NOW + 601, NOW + 1020, NOW + 1021] {
        assert_eq!(why(&at(now), &mut seen), Why::Time);
        // The store by itself, without step 3 in front of it.
        let again = seen.insert_if_absent(&w.agent, &[9; 16], NOW, now);
        assert_eq!(again, Ok(false));
    }

    assert!(run(&fresh(1, NOW + 1020, NOW + 1020), &none(), &mut seen).is_ok());
    assert_eq!(why(&at(NOW), &mut seen), Why::Replay, "still held");
    assert!(run(&fresh(2, NOW + 1021, NOW + 1021), &none(), &mut seen).is_ok());
    for now in [NOW, NOW + 600] {
        match why(&at(now), &mut seen) {
            Why::SeenStore(e) => assert!(e.contains(&NOW.to_string()), "{e}"),
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn a_clock_corrected_after_a_prune_still_allows_new_requests() {
    let pruned_at = NOW + 1021;
    let mut seen = MemoryStore::default();
    assert!(run(&World::base(), &none(), &mut seen).is_ok());
    assert!(run(&fresh(1, pruned_at, pruned_at), &none(), &mut seen).is_ok());
    for (id, back) in [(10, 1), (20, 419), (30, 420)] {
        let now = pruned_at - back;
        for (id, time) in [(id, now), (id + 1, now - 600)] {
            let answer = run(&fresh(id, time, now), &none(), &mut seen);
            assert!(answer.is_ok(), "{back} s back, time {time}: {answer:?}");
        }
    }
    // One more second, and the oldest time step 3 takes is the pruned one.
    let refused = why(&fresh(40, NOW, NOW + 600), &mut seen);
    assert!(matches!(refused, Why::SeenStore(_)), "{refused:?}");
}

#[test]
fn a_clock_that_jumps_far_ahead_and_back_fails_closed() {
    let far = NOW + 80_000;
    let mut seen = MemoryStore::default();
    assert!(run(&World::base(), &none(), &mut seen).is_ok());
    assert!(run(&fresh(1, far, far), &none(), &mut seen).is_ok());
    assert!(matches!(why(&at(NOW), &mut seen), Why::SeenStore(_)));
    assert!(run(&fresh(2, NOW + 1, NOW + 1), &none(), &mut seen).is_ok());

    // Once a request from the far clock is itself pruned, nothing is
    // allowed until the clock is past it again.
    assert!(run(&fresh(3, far + 1021, far + 1021), &none(), &mut seen).is_ok());
    for now in [NOW + 2, far] {
        let refused = why(&fresh(4, now, now), &mut seen);
        assert!(matches!(refused, Why::SeenStore(_)), "{refused:?}");
    }
    assert!(run(&fresh(4, far + 1, far + 1), &none(), &mut seen).is_ok());
}
