//! What the database answers: requests, the mark, the limit, revocations.

use std::fs;

use crate::db::{self, fence, revocations, revoke, Cause, Database, Revocation};
use crate::{decide, Answer};
use hl_delegation::seen::SeenStore;
use hl_identity::{Fingerprint, PublicKey};
use rusqlite::params;
use sha2::{Digest, Sha256};

use crate::conformance::answers_as_the_reference;
use crate::near::misses;
use crate::tests::support::*;

struct PerInsert(Database, #[allow(dead_code)] Dir);

impl SeenStore for PerInsert {
    type Error = Cause;

    fn insert_if_absent(
        &mut self,
        agent: &PublicKey,
        id: &[u8; 16],
        time: u64,
        now: u64,
    ) -> Result<bool, Cause> {
        self.0.begin()?.insert_if_absent(agent, id, time, now)
    }
}

fn set_mark(dir: &Dir, mark: u64) {
    let sql = "UPDATE state SET pruned_through = ?1";
    raw(dir.db()).execute(sql, [mark.to_be_bytes()]).unwrap();
}

#[test]
fn the_database_answers_as_the_reference_store() {
    answers_as_the_reference(|| {
        let dir = Dir::with_db();
        set_mark(&dir, 0);
        PerInsert(Database::open(&dir.db()).unwrap(), dir)
    });
}

#[test]
fn an_allow_names_the_payload_and_is_given_once() {
    let dir = Dir::with_db();
    let Ok(Answer::Allowed { allowed, body }) = ask(&dir.db(), 1, NOW, NOW) else {
        panic!("not allowed");
    };
    assert_eq!(body[..], Sha256::digest(PAYLOAD)[..]);
    assert_eq!(allowed.agent(), &agent());
    assert_eq!(asked(&dir.db(), 1), "replay");
    assert_eq!(asked(&dir.db(), 2), "allowed");
}

#[test]
fn a_transaction_takes_one_insert() {
    let dir = Dir::with_db();
    let mut db = Database::open(&dir.db()).unwrap();
    let mut tx = db.begin().unwrap();
    assert_eq!(tx.insert_if_absent(&agent(), &id(1), NOW, NOW), Ok(true));
    for n in [1, 2] {
        let again = tx.insert_if_absent(&agent(), &id(n), NOW, NOW);
        assert!(matches!(again, Err(Cause::Failure(_))), "{again:?}");
    }
}

/// `n` requests of `agent`'s signed at `time`, their ids from `from` on.
fn fill(dir: &Dir, agent: &PublicKey, from: u32, n: u32, time: u64) {
    let mut conn = raw(dir.db());
    let tx = conn.transaction().unwrap();
    for i in from..from + n {
        let sql = "INSERT INTO seen (agent, id, time) VALUES (?1, ?2, ?3)";
        let row = params![agent, id(i), time.to_be_bytes()];
        tx.execute(sql, row).unwrap();
    }
    tx.commit().unwrap();
}

#[test]
fn an_agent_may_have_a_thousand_requests_held_and_shares_no_limit() {
    let dir = Dir::with_db();
    fill(&dir, &agent(), 0, 999, NOW);
    assert_eq!(asked(&dir.db(), 999), "allowed", "the 1,000th");
    let before = dir.snapshot();
    assert_eq!(asked(&dir.db(), 1000), "limit");
    // The order: held comes before the mark, and the mark before the limit.
    assert_eq!(asked(&dir.db(), 5), "replay");
    let mark = NOW - 1000;
    let mut db = Database::open(&dir.db()).unwrap();
    let mut insert = |agent: PublicKey, n, time, now| {
        let mut tx = db.begin().unwrap();
        tx.insert_if_absent(&agent, &id(n), time, now)
    };
    assert_eq!(insert(agent(), 1000, mark, NOW), Err(Cause::Mark));
    assert_eq!(insert(agent(), 1000, mark + 1, NOW), Err(Cause::Limit));
    assert_eq!(insert(agent(), 5, mark, NOW), Ok(false));
    assert_eq!(dir.snapshot(), before, "nothing above changes anything");

    for near in misses(agent()) {
        assert_eq!(insert(near, 1000, NOW, NOW), Ok(true));
    }
    let due = NOW + 1020;
    assert_eq!(insert(agent(), 1000, due, due), Err(Cause::Limit));
    assert_eq!(insert(agent(), 1000, due + 1, due + 1), Ok(true));
}

#[test]
fn a_replay_is_refused_at_every_edge_and_after_the_clock_steps_back() {
    let dir = Dir::with_db();
    let db = &dir.db();
    assert_eq!(asked(db, 1), "allowed");
    assert_eq!(said(&ask(db, 1, NOW, NOW + 600)), "replay");
    assert_eq!(said(&ask(db, 1, NOW, NOW + 601)), "time");
    assert_eq!(said(&ask(db, 2, NOW + 1020, NOW + 1020)), "allowed");
    assert_eq!(asked(db, 1), "replay", "still held");
    assert_eq!(said(&ask(db, 3, NOW + 1021, NOW + 1021)), "allowed");
    for now in [NOW, NOW + 600] {
        assert_eq!(said(&ask(db, 1, NOW, now)), "mark");
    }
    assert_eq!(said(&ask(db, 4, NOW + 1, NOW + 600)), "allowed");
}

#[test]
fn the_mark_is_ahead_of_the_clock_or_as_told_and_never_goes_down() {
    for (until, want) in [
        (None, NOW + 120),
        (Some(NOW + 119), NOW + 120),
        (Some(NOW + 121), NOW + 121),
    ] {
        let dir = Dir::new();
        let made = db::init(&dir.db(), &config(), until, || Ok(NOW)).unwrap();
        assert_eq!((made.mark, made.now), (want, NOW));
        assert_eq!(made.audience, audience());
        let mut db = Database::open(&dir.db()).unwrap();
        assert_eq!(db.begin().unwrap().mark, want);
        assert_eq!(said(&ask(&dir.db(), 1, want, want)), "mark");
        assert_eq!(said(&ask(&dir.db(), 1, want + 1, want)), "allowed");

        for (now, until, want) in [
            (NOW - 1, None, want),
            (NOW - 1, Some(want - 1), want),
            (NOW + 2, None, NOW + 122),
            (NOW, Some(NOW + 500), NOW + 500),
            (NOW + 3, Some(0), NOW + 500),
        ] {
            let left = fence(&dir.db(), until, || Ok(now)).unwrap();
            assert_eq!((left.mark, left.now), (want, now));
            assert_eq!(left.audience, audience());
            assert_eq!(db.begin().unwrap().mark, want);
        }
    }
}

#[test]
fn a_fence_refuses_what_a_restored_copy_forgot() {
    let dir = Dir::with_db();
    let copy = fs::read(dir.db()).unwrap();
    assert_eq!(asked(&dir.db(), 1), "allowed");
    fs::write(dir.db(), &copy).unwrap();
    assert_eq!(asked(&dir.db(), 1), "allowed", "control: no fence");
    fs::write(dir.db(), &copy).unwrap();
    fence(&dir.db(), None, || Ok(NOW)).unwrap();
    assert_eq!(asked(&dir.db(), 1), "mark");
    assert_eq!(said(&ask(&dir.db(), 2, NOW + 121, NOW + 121)), "allowed");
}

#[test]
fn a_revocation_stops_exactly_what_it_names() {
    let (issuer, agent) = (issuer().public(), agent());
    let keys = [issuer, agent].map(|k| Fingerprint::of(&k));
    let whole = [
        Revocation::Grant(grant().name()),
        Revocation::Key(keys[0]),
        Revocation::Key(keys[1]),
    ];
    for (what, word) in
        whole
            .into_iter()
            .zip(["grant-revoked", "principal-revoked", "agent-revoked"])
    {
        let (hash, is_grant) = match what {
            Revocation::Grant(hash) => (hash, true),
            Revocation::Key(fingerprint) => (fingerprint.0, false),
        };
        let named = |hash, as_grant| match as_grant {
            true => Revocation::Grant(hash),
            false => Revocation::Key(Fingerprint(hash)),
        };
        let dir = Dir::with_db();
        let [first, last] = misses(hash).map(|near| named(near, is_grant));
        let near = [first, last, named(hash, !is_grant)];
        revoke(&dir.db(), &near, None, || Ok(NOW)).unwrap();
        assert_eq!(asked(&dir.db(), 1), "allowed", "{word}: near misses");
        revoke(&dir.db(), &[what], None, || Ok(NOW)).unwrap();
        assert_eq!(asked(&dir.db(), 2), word);
        assert_eq!(asked(&dir.db(), 1), word, "before replay");
    }
}

#[test]
fn revoking_says_what_was_new_and_keeps_the_first_note() {
    let dir = Dir::with_db();
    // The later is the lesser, by hash and by clock.
    let [b, a] = misses([5; 32]);
    let [grant, key] = [Revocation::Grant(a), Revocation::Key(Fingerprint(a))];
    let near = Revocation::Grant(b);
    let run = |what: &[_], note, at| revoke(&dir.db(), what, note, || Ok(at));
    let new = |what: &[_], note, at| {
        let (audience, new) = run(what, note, at).unwrap();
        assert_eq!(audience, crate::tests::support::audience());
        new
    };
    assert_eq!(new(&[grant, key], Some("lost laptop"), 5), [true, true]);
    let before = dir.snapshot();
    assert_eq!(run(&[near], Some("two\nlines"), 6).ok(), None);
    assert_eq!(dir.snapshot(), before);
    assert_eq!(
        new(&[grant, near, near, key], Some("again"), 3),
        [false, true, false, false]
    );

    let (audience, listed) = revocations(&dir.db()).unwrap();
    assert_eq!(audience, crate::tests::support::audience());
    let listed: Vec<_> = listed
        .iter()
        .map(|e| (e.what, e.at, e.note.as_deref()))
        .collect();
    let first = Some("lost laptop");
    assert_eq!(
        listed,
        [(grant, 5, first), (key, 5, first), (near, 3, Some("again"))]
    );
    assert!(!locked(&dir.db()));
}

/// The two moments that matter: before the lock, when another program may
/// still change everything, and under it, when none can.
#[test]
fn the_decision_is_made_from_what_holds_under_the_lock() {
    let run = |before: &dyn Fn(&Dir), then: u64| {
        let dir = Dir::with_db();
        let mut reads = 0;
        let answer = decide(
            &config(),
            &dir.db(),
            &request(1, NOW),
            PAYLOAD,
            &action(),
            || {
                reads += 1;
                assert_eq!(locked(&dir.db()), reads == 2, "at reading {reads}");
                if reads == 1 {
                    before(&dir);
                    return Ok(NOW);
                }
                Ok(then)
            },
        );
        assert!(reads == 2 || said(&answer) == "error");
        said(&answer)
    };
    assert_eq!(run(&|_| {}, NOW + 600), "allowed");
    assert_eq!(run(&|_| {}, NOW + 601), "time");
    let revoked = |dir: &Dir| {
        let what = [Revocation::Grant(grant().name())];
        revoke(&dir.db(), &what, None, || Ok(NOW)).unwrap();
    };
    assert_eq!(run(&revoked, NOW), "grant-revoked");
    let fenced = |dir: &Dir| assert!(fence(&dir.db(), None, || Ok(NOW)).is_ok());
    assert_eq!(run(&fenced, NOW), "mark");
    let held = |dir: &Dir| assert_eq!(asked(&dir.db(), 1), "allowed");
    assert_eq!(run(&held, NOW), "replay");

    let dir = Dir::with_db();
    let under_lock = || {
        assert!(locked(&dir.db()));
        Ok(NOW)
    };
    fence(&dir.db(), None, under_lock).unwrap();
    revoke(&dir.db(), &[], None, under_lock).unwrap();
    fs::remove_file(dir.db()).unwrap();
    db::init(&dir.db(), &config(), None, under_lock).unwrap();
}
