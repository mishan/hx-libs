//! The seen store: which requests were already allowed (step 10 of
//! `docs/delegation.md` §4).

use std::collections::BTreeMap;
use std::fmt;

use hl_identity::PublicKey;

/// How long after its `time` a request is held, seconds: the 600 s
/// window, the 120 s skew, and a margin. Every store uses this one.
pub const HELD_FOR: u64 = 600 + 120 + 300;

/// A record of allowed requests, for one audience.
///
/// Replay protection rests on what an implementation keeps of this
/// contract:
///
/// - Every verifier for the audience uses the same store. Calls on it,
///   from any process and for any requests, take effect one at a time,
///   each on the state the last one left.
/// - Before it returns true, the entry, what it dropped and the mark (the
///   newest `time` ever dropped) are all durable. After a crash at any
///   point, no entry is missing unless the mark covers its `time`.
/// - False changes nothing, nor does an error found before writing. If
///   a write fails and can't be undone, the answer is an error and the
///   store holds its old state or the whole new one, never a drop without
///   its mark; the request may then be refused as a replay.
/// - An entry may be dropped only once `now` is past its `time` + 1020,
///   and from then on an insert whose `time` is at or before the mark is
///   an error, whatever `now` reads.
/// - It may refuse a request because it is full, as an error that changes
///   nothing, but never drops an entry early to make room.
/// - A store that can't be read, or may be incomplete, is an error, never
///   an empty store.
pub trait SeenStore {
    /// Its text becomes part of the refusal.
    type Error: fmt::Display;

    /// Record the request `id` that `agent` signed at `time`: true if it
    /// was absent and is now recorded, false if it was already there.
    /// `now` is the verifier's clock, both Unix seconds.
    fn insert_if_absent(
        &mut self,
        agent: &PublicKey,
        id: &[u8; 16],
        time: u64,
        now: u64,
    ) -> Result<bool, Self::Error>;
}

/// A store in memory. It is durable only as long as the process: a
/// verifier that restarts with an empty one allows again any request
/// whose `time` is still in the window, so this is for tests.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemoryStore {
    /// Each request's `time`, by agent and id.
    held: BTreeMap<(PublicKey, [u8; 16]), u64>,
    /// The newest `time` of any entry pruned.
    pruned_through: Option<u64>,
}

/// The request is no newer than one already pruned, so whether it was
/// seen is no longer known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Forgotten {
    pub time: u64,
    pub pruned_through: u64,
}

impl fmt::Display for Forgotten {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "request time {} is not after {}, the newest the seen store has pruned",
            self.time, self.pruned_through
        )
    }
}

impl std::error::Error for Forgotten {}

impl MemoryStore {
    /// This store once everything due to go at `now` has gone.
    fn pruned(&self, now: u64) -> MemoryStore {
        let (gone, held): (BTreeMap<_, _>, BTreeMap<_, _>) = self
            .held
            .iter()
            .partition(|(_, time)| now > time.saturating_add(HELD_FOR));
        MemoryStore {
            held,
            pruned_through: gone.into_values().max().max(self.pruned_through),
        }
    }
}

impl SeenStore for MemoryStore {
    type Error = Forgotten;

    fn insert_if_absent(
        &mut self,
        agent: &PublicKey,
        id: &[u8; 16],
        time: u64,
        now: u64,
    ) -> Result<bool, Forgotten> {
        let key = (*agent, *id);
        if self.held.contains_key(&key) {
            return Ok(false);
        }
        // Pruning only raises the mark, so this one check stands for both
        // the mark before this insert and the one it would leave.
        let mut next = self.pruned(now);
        if let Some(pruned_through) = next.pruned_through.filter(|&t| time <= t) {
            return Err(Forgotten {
                time,
                pruned_through,
            });
        }
        next.held.insert(key, time);
        *self = next;
        Ok(true)
    }
}
