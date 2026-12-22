//! The invariants of `docs/design-v1.md` §7 over generated requests: I1,
//! `check` and `verify` decide every case as the reference checker does,
//! step for step; I5, monotone; I7, no hidden order; and the seen store
//! answers as the reference's does and never records a request twice.

mod conformance;
mod near;
mod oracle;

use std::collections::{BTreeMap, BTreeSet, HashSet};

use hl_delegation::check::{check, Config, Refused};
use hl_delegation::scope::Action;
use hl_delegation::seen::{MemoryStore, SeenStore};
use hl_delegation::verify::{verify, Allowed, Revoked};
use hl_identity::Fingerprint;
use oracle::gen::{case, draft, revoked, sequence, Case, Draft, Rng, ROOT_SCOPES, START};

/// Refusals the generator must keep reaching, as `check` names them, so
/// that a narrower generator fails here instead of agreeing on less.
const REACHED: &[&str] = &[
    "Request(TooLarge)",
    "Request(Open(Cbor(Trailing)))",
    "Request(Open(NotAMap))",
    "Request(Open(UnsupportedVersion(0)))",
    "Request(Open(UnsupportedVersion(2)))",
    "Request(Open(BadField(\"sig\")))",
    "Request(UnknownKey)",
    "Request(Missing(\"agent\"))",
    "Request(Bad(\"agent\"))",
    "Request(Bad(\"aud\"))",
    "Request(Bad(\"action\"))",
    "Request(Bad(\"body\"))",
    "Request(Bad(\"time\"))",
    "Request(Bad(\"id\"))",
    "Request(Bad(\"grant\"))",
    "Request(Audience)",
    "Request(Action(Resource))",
    "Request(Signature(BadSignature))",
    "Request(Signature(InvalidKey))",
    "Audience",
    "Body",
    "Action",
    "Time",
    "Grant(TooLarge)",
    "Grant(Open(Cbor(Trailing)))",
    "Grant(Open(BadField(\"sig\")))",
    "Grant(UnknownKey)",
    "Grant(Missing(\"nbf\"))",
    "Grant(Bad(\"issuer\"))",
    "Grant(Bad(\"agent\"))",
    "Grant(Bad(\"scopes\"))",
    "Grant(Bad(\"nbf\"))",
    "Grant(Count(\"aud\"))",
    "Grant(Count(\"scopes\"))",
    "Grant(Audience)",
    "Grant(Scope(Service))",
    "Grant(Scope(Action))",
    "Grant(Scope(Resource))",
    "Grant(Order(\"aud\"))",
    "Grant(Window)",
    "Grant(Lifetime)",
    "Grant(SelfGrant)",
    "Grant(Signature(BadSignature))",
    "Grant(Signature(InvalidKey))",
    "NotARoot",
    "Agent",
    "GrantAudience",
    "Window",
    "Containment",
    "Covering",
];

fn config(c: &oracle::Config) -> Config {
    let roots: Vec<_> = c
        .roots
        .iter()
        .map(|r| (r.key, r.scopes.iter().map(String::as_str).collect()))
        .collect();
    Config::new(&c.aud, &roots).unwrap()
}

#[test]
fn check_agrees_with_the_reference_on_every_generated_case() {
    let mut rng = Rng::new(1);
    let mut kinds = BTreeMap::<String, usize>::new();
    let n = 6000;
    for i in 0..n {
        let c = case(&mut rng);
        let want = oracle::check(&c.request, &c.payload, &c.expected_action, &c.config, c.now);
        let expected = Action::parse(&c.expected_action).unwrap();
        let got = check(&c.request, &c.payload, &expected, &config(&c.config), c.now);
        let kind = match &got {
            Ok(_) => "allowed".to_string(),
            Err(r) => format!("{:?}", r.why),
        };
        *kinds.entry(kind).or_default() += 1;
        let got = got
            .map(|ok| oracle::Allowed {
                principal: *ok.principal(),
                agent: *ok.agent(),
                action: ok.action().to_string(),
                grant_hash: *ok.grant_hash(),
                id: *ok.id(),
                time: ok.time(),
            })
            .map_err(|r| r.step);
        assert_eq!(got, want, "case {i}");
    }
    let allowed = kinds.get("allowed").copied().unwrap_or(0);
    assert!(
        allowed * 5 >= n && (n - allowed) * 5 >= n,
        "{allowed} of {n} allowed"
    );
    let rare: Vec<_> = REACHED
        .iter()
        .filter(|k| kinds.get(**k).copied().unwrap_or(0) < 3)
        .collect();
    assert!(
        rare.is_empty(),
        "reached under 3 times: {rare:?}\nall: {kinds:#?}"
    );
}

fn run(c: &Case, r: &oracle::Revoked, seen: &mut MemoryStore) -> Result<Allowed, Refused> {
    verify(
        &c.request,
        &c.payload,
        &Action::parse(&c.expected_action).unwrap(),
        &config(&c.config),
        &Revoked::new(r.grants.clone(), r.keys.iter().map(|k| Fingerprint(*k))),
        c.now,
        seen,
    )
}

#[test]
fn verify_agrees_with_the_reference_on_every_generated_sequence() {
    let mut rng = Rng::new(3);
    let mut kinds = BTreeMap::<String, usize>::new();
    let mut by_step = [0; 11];
    let (mut steps_back, mut allowed_behind, mut pruned_replays) = (0, 0, 0);
    for i in 0..100 {
        let (mut seen, mut want_seen) = (MemoryStore::default(), oracle::Seen::default());
        let (mut last, mut newest, mut allowed) = (0, 0, HashSet::new());
        let events = sequence(&mut rng, 30);
        for (j, e) in events.iter().enumerate() {
            let c = &e.case;
            let want = oracle::verify(
                &c.request,
                &c.payload,
                &c.expected_action,
                &c.config,
                &e.revoked,
                c.now,
                &mut want_seen,
            )
            .map(|ok| (ok.principal, ok.agent, ok.action, ok.grant_hash));
            let got = run(c, &e.revoked, &mut seen);
            by_step[want.as_ref().map_or_else(|step| *step, |_| 0) as usize] += 1;
            steps_back += usize::from(c.now < last);
            match &got {
                Ok(_) => {
                    allowed_behind += usize::from(c.now < newest);
                    allowed.insert(&c.request);
                }
                Err(r) => {
                    let why = format!("{:?}", r.why);
                    let kind = why.split('(').next().unwrap().to_string();
                    let replay = kind == "SeenStore" && allowed.contains(&c.request);
                    pruned_replays += usize::from(replay);
                    *kinds.entry(kind).or_default() += 1;
                }
            }
            (last, newest) = (c.now, newest.max(c.now));
            let got = got
                .map(|ok| {
                    let action = ok.action().to_string();
                    (*ok.principal(), *ok.agent(), action, *ok.grant_hash())
                })
                .map_err(|r| r.step);
            assert_eq!(got, want, "request {j} of sequence {i}");
        }
    }
    let (n, allowed) = (by_step.iter().sum::<usize>(), by_step[0]);
    assert!(
        allowed * 5 >= n && (n - allowed) * 5 >= n && by_step.iter().all(|&k| k >= 10),
        "allowed, then refused at steps 1-10: {by_step:?}"
    );
    assert!(
        steps_back >= 100 && allowed_behind >= 100 && pruned_replays >= 10,
        "{steps_back} steps back, {allowed_behind} allowed behind the newest clock, \
         {pruned_replays} replays of a pruned request"
    );
    for kind in [
        "GrantRevoked",
        "PrincipalRevoked",
        "AgentRevoked",
        "Replay",
        "SeenStore",
    ] {
        assert!(kinds.get(kind) >= Some(&20), "{kind} seldom: {kinds:?}");
    }
}

/// Every way to narrow what `d`'s verifier trusts, or whom its grant
/// addresses, by the kind of narrowing.
fn narrowings(d: &Draft, r: &oracle::Revoked) -> Vec<(&'static str, Draft, oracle::Revoked)> {
    let mut out = vec![];
    for i in 0..d.roots.len() {
        let mut n = d.clone();
        n.roots.remove(i);
        out.push(("root removed", n, r.clone()));
        for j in 0..d.roots[i].scopes.len() {
            let mut n = d.clone();
            let old = n.roots[i].scopes.remove(j);
            out.push(("root scope removed", n, r.clone()));
            let old = oracle::scope(&old, true).unwrap();
            for new in ROOT_SCOPES.iter().collect::<BTreeSet<_>>() {
                let scope = oracle::scope(new, true).unwrap();
                if oracle::contains(&old, &scope) && !oracle::contains(&scope, &old) {
                    let mut n = d.clone();
                    n.roots[i].scopes[j] = new.to_string();
                    out.push(("root scope narrowed", n, r.clone()));
                }
            }
        }
    }
    let mut more = r.clone();
    more.grants.push(d.grant_hash());
    out.push(("grant revoked", d.clone(), more));
    for key in d.fingerprints() {
        let mut more = r.clone();
        more.keys.push(key);
        out.push(("key revoked", d.clone(), more));
    }
    for i in 0..d.grant_aud.len() {
        let mut n = d.clone();
        n.grant_aud.remove(i);
        // Without the audience it is another grant, under another name: a
        // revocation of this one has to follow it.
        let mut r = r.clone();
        if r.grants.contains(&d.grant_hash()) {
            r.grants.push(n.grant_hash());
        }
        out.push(("audience removed", n, r));
    }
    out
}

#[test]
fn narrowing_never_turns_a_refusal_into_an_allow() {
    let mut rng = Rng::new(5);
    // By kind: how many followed a refusal, and how many took an allow away.
    let mut kinds = BTreeMap::<&str, (usize, usize)>::new();
    for i in 0..150 {
        let d = draft(&mut rng, START);
        let r = revoked(&mut rng, d.grant_hash());
        let allowed =
            |d: &Draft, r: &_| run(&d.case(START), r, &mut MemoryStore::default()).is_ok();
        let before = allowed(&d, &r);
        for (kind, narrower, r) in narrowings(&d, &r) {
            let after = allowed(&narrower, &r);
            assert!(before || !after, "draft {i}, {kind}: {d:?} to {narrower:?}");
            let count = kinds.entry(kind).or_default();
            count.0 += usize::from(!before);
            count.1 += usize::from(before && !after);
        }
    }
    assert_eq!(kinds.len(), 6);
    assert!(
        kinds
            .values()
            .all(|&(refused, lost)| refused >= 20 && lost >= 5),
        "{kinds:?}"
    );
}

#[test]
fn a_grant_is_refused_at_every_clock_outside_its_window() {
    let mut rng = Rng::new(6);
    let mut tried = 0;
    for _ in 0..60 {
        let mut d = draft(&mut rng, START);
        let none = oracle::Revoked::default();
        let (nbf, exp) = (d.nbf, d.exp);
        let mut step = |now| {
            // Signed at `now`, so that only the grant's window is in question.
            d.time = now;
            run(&d.case(now), &none, &mut MemoryStore::default()).map_or_else(|r| r.step, |_| 0)
        };
        if step(nbf) != 0 {
            continue;
        }
        tried += 1;
        assert_eq!([step(nbf - 120), step(exp - 1)], [0, 0]);
        for now in [0, nbf - 121, exp, exp + 1, u64::MAX] {
            assert_eq!(step(now), 6, "{now} with {nbf} to {exp}");
        }
    }
    assert!(tried >= 20, "{tried}");
}

#[test]
fn the_answer_does_not_depend_on_the_order_of_roots_scopes_or_revocations() {
    let mut rng = Rng::new(7);
    // Per step (0: allowed), how many cases had two roots to reorder, and
    // how many a root with two different scopes.
    let (mut roots, mut scopes) = ([0; 11], [0; 11]);
    for i in 0..400 {
        let d = draft(&mut rng, START);
        let r = revoked(&mut rng, d.grant_hash());
        let c = d.case(START);
        let mut seen = MemoryStore::default();
        let want = run(&c, &r, &mut seen);
        let step = want.as_ref().map_or_else(|r| r.step, |_| 0) as usize;
        roots[step] += usize::from(d.roots.len() > 1);
        let varied = |s: &[String]| s.iter().any(|x| *x != s[0]);
        scopes[step] += usize::from(d.roots.iter().any(|r| varied(&r.scopes)));

        let (mut c, mut r) = (c, r);
        for order in ["reversed", "shuffled"] {
            let mut reorder = |n: usize| {
                let mut at: Vec<usize> = (0..n).rev().collect();
                if order == "shuffled" {
                    rng.shuffle(&mut at);
                }
                at
            };
            let mut root_list = vec![];
            for i in reorder(c.config.roots.len()) {
                let mut root = c.config.roots[i].clone();
                let at = reorder(root.scopes.len());
                root.scopes = at.iter().map(|&j| root.scopes[j].clone()).collect();
                root_list.push(root);
            }
            c.config.roots = root_list;
            for list in [&mut r.grants, &mut r.keys] {
                *list = reorder(list.len()).iter().map(|&j| list[j]).collect();
            }
            let mut seen_again = MemoryStore::default();
            assert_eq!(run(&c, &r, &mut seen_again), want, "draft {i}, {order}");
            assert_eq!(seen_again, seen, "draft {i}, {order}");
        }
    }
    for step in [0, 5, 7, 9] {
        assert!(
            roots[step] >= 5 && scopes[step] >= 5,
            "step {step}: {roots:?} {scopes:?}"
        );
    }
}

#[test]
fn the_memory_store_answers_as_the_reference() {
    conformance::answers_as_the_reference(MemoryStore::default);
}

#[test]
fn no_request_is_recorded_twice_however_the_clock_moves() {
    let mut rng = Rng::new(8);
    let (mut recorded, mut held, mut forgotten) = (0, 0, 0);
    for _ in 0..100 {
        let mut seen = MemoryStore::default();
        let mut past: Vec<([u8; 32], [u8; 16], u64)> = vec![];
        let mut clock = START;
        for _ in 0..30 {
            clock = clock + rng.pick(&[0, 1, 600, 1021, 5000]) - rng.pick(&[0, 0, 1, 419, 1100]);
            let time = clock - rng.pick(&[0, 1, 600]);
            let (agent, id) = ([rng.below(2) as u8; 32], [rng.below(6) as u8; 16]);
            if seen.insert_if_absent(&agent, &id, time, clock) == Ok(true) {
                past.push((agent, id, time));
                recorded += 1;
            }
            for (agent, id, time) in &past {
                for now in [0, *time, clock, time + 1020, time + 1021, u64::MAX] {
                    let before = seen.clone();
                    match seen.insert_if_absent(agent, id, *time, now) {
                        Ok(true) => panic!("recorded twice, at {now}: {before:?}"),
                        Ok(false) => held += 1,
                        Err(_) => forgotten += 1,
                    }
                    assert_eq!(seen, before);
                }
            }
        }
    }
    assert!(
        recorded >= 1000 && held >= 1000 && forgotten >= 1000,
        "{recorded} recorded, {held} held, {forgotten} forgotten"
    );
}
