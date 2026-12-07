//! Bounded local read progress. These records are optimization hints, never
//! wallet authority, relay retention promises, or substitutes for F3.
use bitcoin::hashes::{sha256, Hash, HashEngine};
use serde::{Deserialize, Serialize};

pub(crate) const MAX_RANGES: usize = 16;
pub(crate) const MAX_DEFERRED: usize = 64;
pub(crate) const MAX_RECORD_BYTES: usize = 64 * 1024;
pub(crate) const OVERLAP: u64 = 900;
pub(crate) const DEEP: u64 = 6 * 3600;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct Head {
    pub id: [u8; 32],
    pub at: u64,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct Range {
    pub since: u64,
    pub until: u64,
    pub retry_at: u64,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct Walk {
    pub floor: u64,
    pub upper: u64,
    pub until: u64,
    pub boundary: bool,
    pub limit: u32,
    /// Local snapshot time, independent of backdated/future outer timestamps.
    pub observed: u64,
    pub audit: bool,
    pub deep: bool,
    pub anchor: Option<Head>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct Repair {
    pub epoch: u64,
    pub requested_at: u64,
    pub until: u64,
    // This nested work state has no repair/observation of its own. Reusing the
    // same bounded reducer retains its pagination and explicit outcome rules.
    pub work: Box<State>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct ObservationRequest {
    pub episode: u64,
    pub requested_at: u64,
    pub until: u64,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct Observation {
    pub request: ObservationRequest,
    pub epoch: u64,
    pub work: Box<State>,
    pub successor: Option<ObservationRequest>,
    pub explicit_finish: bool,
}
const CHECKPOINT_FORMAT: u8 = 3;
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct State {
    pub initialized: bool,
    pub anchor: Option<Head>,
    pub future: Option<Head>,
    pub observed: u64,
    pub frontier: u64,
    pub walk: Option<Walk>,
    pub audit: Option<Walk>,
    pub queued: Vec<Range>,
    pub gaps: Vec<Range>,
    pub deferred: Vec<[u8; 32]>,
    pub retry_at: u64,
    pub network_retry_at: u64,
    pub cap: u32,
    pub overlap_at: u64,
    pub deep_at: u64,
    pub barrier: bool,
    pub format: u8,
    /// In-process candidate cut; never trusted or reused after reopening.
    #[serde(skip)]
    pub receipt: u64,
    pub work_turn: u8,
    pub repair_serial: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repair: Option<Repair>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observation: Option<Observation>,
}
impl State {
    pub fn new(floor: u64) -> Self {
        Self {
            initialized: false,
            anchor: None,
            future: None,
            observed: 0,
            frontier: floor,
            walk: None,
            audit: None,
            queued: vec![],
            gaps: vec![],
            deferred: vec![],
            retry_at: 0,
            network_retry_at: 0,
            cap: 0,
            overlap_at: 0,
            deep_at: 0,
            barrier: false,
            format: CHECKPOINT_FORMAT,
            receipt: 0,
            work_turn: 0,
            repair_serial: 0,
            repair: None,
            observation: None,
        }
    }
    pub fn valid(&self, floor: u64) -> bool {
        let range = |r: &Range| r.since >= floor && r.since <= r.until;
        let walk = |w: &Walk| {
            w.floor >= floor
                && w.floor <= w.until
                && w.until <= w.upper
                && matches!(w.limit, 32 | 64 | 128 | 256)
        };
        let work = |s: &State| {
            s.repair.is_none()
                && s.observation.is_none()
                && s.audit.is_none()
                && !s.barrier
                && (s.initialized || s.walk.is_some())
                && s.valid(floor)
        };
        self.format == CHECKPOINT_FORMAT
            && self.repair_serial < u64::MAX
            && self.work_turn < 2
            && self.repair.as_ref().is_none_or(|repair| {
                repair.epoch > 0
                    && repair.epoch == self.repair_serial
                    && repair.until >= floor
                    && work(&repair.work)
                    && self.barrier
            })
            && self.observation.as_ref().is_none_or(|goal| {
                goal.request.episode > 0
                    && goal.epoch > 0
                    && goal.request.until >= floor
                    && work(&goal.work)
                    && goal
                        .successor
                        .as_ref()
                        .is_none_or(|next| next.episode > 0 && next.until >= floor)
            })
            && self.queued.len() <= MAX_RANGES
            && self.gaps.len() <= MAX_RANGES
            && self.deferred.len() <= MAX_DEFERRED
            && self.cap <= 256
            && self.frontier >= floor
            && self.queued.iter().all(range)
            && self.gaps.iter().all(range)
            && self.walk.as_ref().is_none_or(walk)
            && self.audit.as_ref().is_none_or(walk)
            && self.anchor.is_none_or(|h| h.at >= floor)
    }
    fn invalid_clock(&self, now: u64, upper: u64) -> bool {
        let invalid_walk = |w: &Walk| w.observed > now || w.upper > upper;
        self.observed > now
            || self.overlap_at > now
            || self.deep_at > now
            || self.frontier > now
            || self.anchor.is_some_and(|h| h.at > now)
            || self.future.is_some_and(|h| h.at > upper)
            || self.walk.as_ref().is_some_and(invalid_walk)
            || self.audit.as_ref().is_some_and(invalid_walk)
            || self
                .queued
                .iter()
                .chain(&self.gaps)
                .any(|r| r.until > upper)
    }
    pub fn restore_clock(&mut self, now: u64, floor: u64) {
        let upper = now.saturating_add(crate::addressing::FUTURE_BOUND_SECONDS);
        if self.invalid_clock(now, upper)
            || self.repair.as_ref().is_some_and(|repair| {
                repair.requested_at > now
                    || repair.until > upper
                    || repair.work.invalid_clock(now, upper)
            })
            || self.observation.as_ref().is_some_and(|goal| {
                goal.request.requested_at > now
                    || goal.request.until > upper
                    || goal.work.invalid_clock(now, upper)
            })
        {
            // Clock rollback invalidates optional coverage, never wallet facts.
            self.initialized = false;
            self.anchor = None;
            self.future = None;
            self.walk = None;
            self.audit = None;
            let had_repair = self.repair.take().is_some();
            self.observation = None;
            self.queued.clear();
            self.frontier = floor;
            self.observed = now;
            self.overlap_at = 0;
            self.deep_at = 0;
            // Preserve an unresolved-history obligation without trusting a
            // timestamp outside the current admission window.
            if had_repair || !self.gaps.is_empty() {
                self.gaps = vec![Range {
                    since: floor,
                    until: upper.max(floor),
                    retry_at: now,
                }];
            }
        }
        if let Some(repair) = &mut self.repair {
            repair.work.restore_clock(now, floor);
        }
        if let Some(goal) = &mut self.observation {
            goal.work.restore_clock(now, floor);
        }
        self.retry_at = self.retry_at.min(now.saturating_add(60));
        self.network_retry_at = self.network_retry_at.min(now.saturating_add(60));
        for r in self.queued.iter_mut().chain(&mut self.gaps) {
            r.retry_at = r.retry_at.min(now.saturating_add(OVERLAP));
        }
    }
}
/// One publisher's progress, scoped to a wallet, plane, and stable relay URL.
/// Only the owner can construct or apply these records.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RecoveryCheckpoint {
    pub(crate) plane: String,
    pub(crate) relay: String,
    pub(crate) publisher: [u8; 32],
    pub(crate) scope: [u8; 32],
    pub(crate) revision: u64,
    pub(crate) floor: u64,
    pub(crate) state: State,
}

impl RecoveryCheckpoint {
    /// Both stores use the same format. An unreadable nested job in a current
    /// record loses its coverage claim and retains independently recorded debt.
    pub(crate) fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_RECORD_BYTES {
            return None;
        }
        if let Ok(cp) = serde_json::from_slice::<Self>(bytes) {
            if cp.state.valid(cp.floor) {
                return Some(cp);
            }
        }
        let mut value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
        let state = value.get_mut("state")?.as_object_mut()?;
        if state.get("format")?.as_u64()? != u64::from(CHECKPOINT_FORMAT) {
            return None;
        }
        state.remove("repair");
        state.remove("observation");
        state.insert("repair_serial".into(), 0.into());
        state.insert("work_turn".into(), 0.into());
        state.insert("initialized".into(), false.into());
        state.insert("barrier".into(), true.into());
        let cp: Self = serde_json::from_value(value).ok()?;
        cp.state.valid(cp.floor).then_some(cp)
    }
}

pub(crate) fn scope(wallet: &[u8; 32], authors: &[[u8; 32]], kind: u16, floor: u64) -> [u8; 32] {
    let mut e = sha256::Hash::engine();
    e.input(b"roundtable-recovery-1\0");
    e.input(wallet);
    e.input(&kind.to_be_bytes());
    e.input(&floor.to_be_bytes());
    for author in authors {
        e.input(author);
    }
    sha256::Hash::from_engine(e).to_byte_array()
}

pub(crate) fn scope_for_plane(
    owner: &[u8; 32],
    plane: &str,
    authors: &[[u8; 32]],
    kind: u16,
    floor: u64,
) -> [u8; 32] {
    let original = scope(owner, authors, kind, floor);
    if plane == "table" {
        return original;
    }
    let mut engine = sha256::Hash::engine();
    engine.input(b"roundtable-recovery-plane-1\0");
    engine.input(plane.as_bytes());
    engine.input(&[0]);
    engine.input(&original);
    sha256::Hash::from_engine(engine).to_byte_array()
}

/// Each configured table relay has its own coverage and retry evidence.
pub(crate) fn scope_for_route(
    owner: &[u8; 32],
    plane: &str,
    authors: &[[u8; 32]],
    kind: u16,
    floor: u64,
    relay: &str,
) -> [u8; 32] {
    let original = scope_for_plane(owner, plane, authors, kind, floor);
    if plane != "table" {
        return original;
    }
    let mut engine = sha256::Hash::engine();
    engine.input(b"roundtable-recovery-route-2\0");
    engine.input(&original);
    engine.input(relay.as_bytes());
    sha256::Hash::from_engine(engine).to_byte_array()
}

/// Coalesce overflow into a larger obligation; never drop the oldest gap.
pub(crate) fn add_range(ranges: &mut Vec<Range>, mut r: Range) {
    loop {
        let overlap = ranges.iter().position(|existing| {
            existing.since <= r.until.saturating_add(1)
                && r.since <= existing.until.saturating_add(1)
        });
        let index = match overlap {
            Some(index) => index,
            None if ranges.len() == MAX_RANGES => 0,
            None => break,
        };
        let existing = ranges.remove(index);
        r.since = r.since.min(existing.since);
        r.until = r.until.max(existing.until);
        r.retry_at = r.retry_at.min(existing.retry_at);
    }
    ranges.push(r);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repair_state() -> State {
        let mut work = State::new(0);
        work.initialized = true; // The full walk finished, but an ID is still owed.
        work.deferred = vec![[23; 32]];
        let mut state = State::new(0);
        state.barrier = true;
        state.deferred = work.deferred.clone();
        state.repair_serial = 3;
        state.repair = Some(Repair {
            epoch: 3,
            requested_at: 30,
            until: 900,
            work: Box::new(work),
        });
        state
    }
    #[test]
    fn unsupported_or_unversioned_checkpoints_cannot_establish_coverage() {
        let cp = RecoveryCheckpoint {
            plane: "table".into(), relay: "wss://relay.example/".into(),
            publisher: [1; 32], scope: [2; 32], revision: 1, floor: 0,
            state: repair_state(),
        };
        assert_eq!(
            RecoveryCheckpoint::decode(&serde_json::to_vec(&cp).unwrap()),
            Some(cp.clone())
        );
        for format in [None, Some(1), Some(2), Some(4)] {
            let mut record = serde_json::to_value(&cp).unwrap();
            let state = record["state"].as_object_mut().unwrap();
            state.remove("format");
            if let Some(version) = format {
                state.insert("format".into(), serde_json::json!(version));
            }
            assert!(RecoveryCheckpoint::decode(&serde_json::to_vec(&record).unwrap()).is_none());
        }
    }
    #[test]
    fn repair_clock_rollback_retains_debt_and_invalidates_witness() {
        let mut state = repair_state();
        state.restore_clock(20, 0);
        assert!(state.repair.is_none());
        assert!(state.barrier);
        assert_eq!(state.deferred, vec![[23; 32]]);
        assert!(!state.initialized);
        assert_eq!(state.gaps.len(), 1);
        assert_eq!(state.gaps[0].since, 0);
        assert_eq!(
            state.gaps[0].until,
            20 + crate::addressing::FUTURE_BOUND_SECONDS
        );
        assert!(state.valid(0));
    }
    #[test]
    fn damaged_current_work_is_rebuilt_without_losing_recorded_debt() {
        let mut state = repair_state();
        state.gaps.push(Range {
            since: 950,
            until: 999,
            retry_at: 30,
        });
        state.repair.as_mut().unwrap().work.audit = Some(Walk {
            floor: 0,
            upper: 900,
            until: 900,
            boundary: false,
            limit: 32,
            observed: 30,
            audit: true,
            deep: true,
            anchor: None,
        });
        assert!(!state.valid(0));
        let cp = RecoveryCheckpoint {
            plane: "table".into(),
            relay: "wss://corrupt.test/".into(),
            publisher: [1; 32],
            scope: [2; 32],
            revision: 1,
            floor: 0,
            state,
        };
        let recovered = RecoveryCheckpoint::decode(&serde_json::to_vec(&cp).unwrap()).unwrap();
        assert_eq!(recovered.state.format, CHECKPOINT_FORMAT);
        assert!(recovered.state.barrier);
        assert!(recovered.state.repair.is_none());
        assert_eq!(recovered.state.deferred, vec![[23; 32]]);
        assert_eq!(
            (recovered.state.gaps[0].since, recovered.state.gaps[0].until),
            (950, 999)
        );
    }
    #[test]
    fn residual_walk_clock_rollback_rearms_the_outer_repair_obligation() {
        let mut state = repair_state();
        let repair = state.repair.as_mut().unwrap();
        repair.until = 50;
        repair.work.walk = Some(Walk {
            floor: 10,
            upper: 50,
            until: 40,
            boundary: false,
            limit: 32,
            observed: 1000,
            audit: false,
            deep: false,
            anchor: None,
        });
        assert!(state.valid(0));
        state.restore_clock(100, 0);
        assert!(
            state.repair.is_none(),
            "nested reset left permanently empty work"
        );
        assert!(state.barrier);
        assert_eq!(state.deferred, vec![[23; 32]]);
        assert!(!state.gaps.is_empty());
        assert!(state.valid(0));
    }
    #[test]
    fn uninitialized_empty_nested_work_is_not_a_usable_checkpoint() {
        let mut state = repair_state();
        state.repair.as_mut().unwrap().work.initialized = false;
        assert!(!state.valid(0));
    }
    #[test]
    fn repair_requires_its_current_epoch_and_barrier() {
        let mut state = repair_state();
        state.repair_serial += 1;
        assert!(!state.valid(0));
        state.repair_serial -= 1;
        state.barrier = false;
        assert!(!state.valid(0));
    }
}

#[cfg(test)]
mod maximum_metadata_tests {
    use super::*;
    fn fill(state: &mut State, start: u64) {
        state.initialized = true;
        state.deferred = (0..MAX_DEFERRED)
            .map(|n| {
                let mut id = [255; 32];
                id[0] = n as u8;
                id
            })
            .collect();
        state.queued = (0..MAX_RANGES)
            .map(|n| Range {
                since: start + n as u64 * 2,
                until: start + n as u64 * 2,
                retry_at: u64::MAX,
            })
            .collect();
        state.gaps = state.queued.clone();
    }
    #[test]
    fn all_three_bounded_work_sets_fit_the_existing_checkpoint_limit() {
        let mut state = State::new(0);
        fill(&mut state, 1000);
        let mut repair_work = State::new(0);
        fill(&mut repair_work, 100);
        let mut goal_work = State::new(0);
        fill(&mut goal_work, 200);
        state.barrier = true;
        state.repair_serial = 1;
        state.repair = Some(Repair {
            epoch: 1,
            requested_at: 500,
            until: 999,
            work: Box::new(repair_work),
        });
        state.observation = Some(Observation {
            request: ObservationRequest {
                episode: 1,
                requested_at: 500,
                until: 999,
            },
            epoch: 1,
            work: Box::new(goal_work),
            successor: Some(ObservationRequest {
                episode: 2,
                requested_at: 501,
                until: 1000,
            }),
            explicit_finish: false,
        });
        assert!(state.valid(0));
        let cp = RecoveryCheckpoint {
            plane: "control".into(),
            relay: format!("wss://example.com/{}", "a".repeat(2048)),
            publisher: [255; 32],
            scope: [255; 32],
            revision: i64::MAX as u64 - 1,
            floor: 0,
            state,
        };
        let bytes = serde_json::to_vec(&cp).unwrap();
        assert!(bytes.len() < MAX_RECORD_BYTES, "{} bytes", bytes.len());
    }
}
