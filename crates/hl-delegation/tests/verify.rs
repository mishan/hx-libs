//! `verify`, case by case: I6 (a refusal changes nothing, an allow
//! records), the order of its steps, and the seen store's edges.

mod common;

use std::collections::BTreeSet;

use common::request::{cases, World, NOW};
use common::{issuer, other, text};
use hl_delegation::check::{Config, Refused, Why};
use hl_delegation::scope::Action;
use hl_delegation::seen::{Forgotten, MemoryStore, SeenStore};
use hl_delegation::verify::{verify, Allowed, Revoked};
use hl_identity::cbor::Value;
use hl_identity::Fingerprint;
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

/// Numbers every reason, so that a new one doesn't compile until it is
/// here, and then fails until a case below reaches it.
const REASONS: usize = 17;
fn reason(why: &Why) -> usize {
    match why {
        Why::Request(_) => 0,
        Why::Audience => 1,
        Why::Body => 2,
        Why::Action => 3,
        Why::Time => 4,
        Why::Grant(_) => 5,
        Why::NotARoot => 6,
        Why::Agent => 7,
        Why::GrantAudience => 8,
        Why::Window => 9,
        Why::Containment => 10,
        Why::Covering => 11,
        Why::GrantRevoked => 12,
        Why::PrincipalRevoked => 13,
        Why::AgentRevoked => 14,
        Why::Replay => 15,
        Why::SeenStore(_) => 16,
    }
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

    let (mut steps, mut reasons) = (BTreeSet::new(), BTreeSet::new());
    for (name, w, revoked, mut seen, step) in refusals {
        let before = seen.clone();
        let refused = run(&w, &revoked, &mut seen).unwrap_err();
        assert_eq!(refused.step, step, "{name}: {refused}");
        assert_eq!(seen, before, "{name}");
        steps.insert(step);
        reasons.insert(reason(&refused.why));

        // The same store does change for a request that is allowed.
        let later = fresh(7, NOW + 1022, NOW + 1022);
        assert!(run(&later, &none(), &mut seen).is_ok(), "{name}");
        assert_ne!(seen, before, "{name}");
    }
    assert_eq!(steps, (1..=10).collect());
    assert_eq!(reasons, (0..REASONS).collect());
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
        let refused = why(&at(now), &mut seen);
        assert!(matches!(refused, Why::SeenStore(_)), "{refused:?}");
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

#[test]
fn a_request_at_or_before_what_its_own_insert_would_prune_is_an_error() {
    let mut seen = MemoryStore::default();
    let agent = [1; 32];
    assert_eq!(
        seen.insert_if_absent(&agent, &[1; 16], 5000, 5000),
        Ok(true)
    );
    let before = seen.clone();
    for time in [4999, 5000] {
        let refused = seen.insert_if_absent(&agent, &[2; 16], time, 6021);
        let pruned_through = 5000;
        assert_eq!(
            refused,
            Err(Forgotten {
                time,
                pruned_through
            })
        );
        assert_eq!(seen, before);
    }
    assert_eq!(
        seen.insert_if_absent(&agent, &[2; 16], 5001, 6021),
        Ok(true)
    );
}
