//! The reference checker and its generator, on their own: generated
//! cases reach every step, and a fair share of each answer.

mod oracle;

use oracle::gen::{case, Rng};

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
