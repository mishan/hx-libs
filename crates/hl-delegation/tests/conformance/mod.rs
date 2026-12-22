//! What any `SeenStore` must answer: the same as the reference store, to
//! the same inserts.

use hl_delegation::seen::SeenStore;

use crate::near::misses;
use crate::oracle::gen::{Rng, START};
use crate::oracle::{Seen, BELOW_MARK, OWN_PRUNE};

/// Drives stores made by `new`, each empty, beside the reference.
pub fn answers_as_the_reference<S: SeenStore>(mut new: impl FnMut() -> S) {
    let mut rng = Rng::new(8);
    let near = |[first, last]: [[u8; 32]; 2]| [[7; 32], first, last];
    let agents = near(misses([7; 32]));
    let ids = agents.map(|a| <[u8; 16]>::try_from(&a[..16]).unwrap());
    let ids = [ids[0], ids[1], misses(ids[0])[1]];
    // New, held, at or below the mark, caught by the insert's own prune.
    let mut counts = [0; 4];
    for i in 0..100 {
        let (mut seen, mut reference) = (new(), Seen::default());
        let mut clock = rng.pick(&[START, START, u64::MAX - 3000]);
        for j in 0..40 {
            clock = clock
                .saturating_add(rng.pick(&[0, 1, 600, 1021]))
                .saturating_sub(rng.pick(&[0, 0, 1, 419]));
            let time = clock - rng.pick(&[0, 0, 1, 600, 1020, 1021, 1022]);
            let (agent, id) = (rng.pick(&agents), rng.pick(&ids));
            let want = reference.insert(agent, id, time, clock);
            counts[match want {
                Ok(true) => 0,
                Ok(false) => 1,
                Err(BELOW_MARK) => 2,
                Err(OWN_PRUNE) => 3,
                Err(e) => panic!("{e}"),
            }] += 1;
            let got = seen.insert_if_absent(&agent, &id, time, clock);
            let got = got.map_err(|e| e.to_string());
            assert_eq!(got.as_ref().ok(), want.as_ref().ok(), "{i}.{j}: {got:?}");
        }
    }
    assert!(counts.iter().all(|&n| n >= 50), "{counts:?}");
}
