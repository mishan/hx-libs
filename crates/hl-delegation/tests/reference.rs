//! The reference checker and its generator, on their own: generated
//! cases reach every step, and a fair share of each answer.

mod oracle;

use oracle::gen::{case, sequence, Rng};
use oracle::Seen;

#[test]
fn generated_cases_reach_every_step() {
    let n = 4000;
    let mut by_step = [0usize; 9];
    let mut rng = Rng::new(1);
    for _ in 0..n {
        let c = case(&mut rng);
        let out = oracle::check(&c.request, &c.payload, &c.expected_action, &c.config, c.now);
        by_step[out.err().unwrap_or(0) as usize] += 1;
    }
    eprintln!("allowed, then refused at steps 1-8: {by_step:?}");
    assert!(by_step[0] * 5 >= n, "allowed under 20%: {by_step:?}");
    assert!((n - by_step[0]) * 5 >= n, "refused under 20%: {by_step:?}");
    assert!(
        by_step.iter().all(|&k| k >= 10),
        "a step seldom reached: {by_step:?}"
    );
}

#[test]
fn generated_sequences_reach_every_step() {
    let mut by_step = [0usize; 11];
    let mut rng = Rng::new(2);
    for _ in 0..100 {
        let mut seen = Seen::default();
        for e in sequence(&mut rng, 30) {
            let c = &e.case;
            let out = oracle::verify(
                &c.request,
                &c.payload,
                &c.expected_action,
                &c.config,
                &e.revoked,
                c.now,
                &mut seen,
            );
            by_step[out.err().unwrap_or(0) as usize] += 1;
        }
    }
    let n: usize = by_step.iter().sum();
    eprintln!("allowed, then refused at steps 1-10: {by_step:?}");
    assert!(by_step[0] * 5 >= n, "allowed under 20%: {by_step:?}");
    assert!((n - by_step[0]) * 5 >= n, "refused under 20%: {by_step:?}");
    assert!(
        by_step.iter().all(|&k| k >= 10),
        "a step seldom reached: {by_step:?}"
    );
}

/// The store's edges, worked by hand from §6.
#[test]
fn the_reference_store_keeps_the_rules_of_section_6() {
    let t = 1_000_000;
    let mut seen = Seen::default();
    let mut insert = |agent: u8, id: u8, time, now| seen.insert([agent; 32], [id; 16], time, now);
    assert_eq!(insert(1, 1, t, t), Ok(true));
    assert_eq!(insert(1, 1, t, t + 600), Ok(false));
    assert_eq!(insert(2, 1, t + 1, t), Ok(true), "another agent's id");
    assert_eq!(insert(2, 2, t - 5, t + 1020), Ok(true), "nothing has gone");
    assert_eq!(insert(1, 1, t, t + 1021), Ok(false), "held until it goes");
    let own = insert(1, 3, t, t + 1021);
    assert!(own.is_err(), "at the mark its own prune would set");
    assert_eq!(insert(1, 3, t - 1, t), Ok(true), "that error moved nothing");
    assert_eq!(
        insert(1, 4, t + 1021, t + 1021),
        Ok(true),
        "prunes through t"
    );
    assert!(insert(1, 1, t, t).is_err(), "a replay of what went");
    assert_eq!(insert(1, 1, t + 1, t + 1), Ok(true), "past the mark");
    let end = u64::MAX;
    assert_eq!(insert(3, 1, end - 1019, end), Ok(true));
    assert_eq!(insert(3, 2, end, end), Ok(true));
    assert_eq!(
        insert(3, 1, end - 1019, end),
        Ok(false),
        "never past the end"
    );
}
