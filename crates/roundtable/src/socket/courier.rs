//! One table, several relays, one turn at a time.
//!
//! This is the surface the layer above uses: hand it wraps to publish, call
//! [`Courier::pump`] on a timer, take what came back.
//!
//! # Single-threaded on purpose
//!
//! Every relay is serviced by one call, in turn, with a shared budget. A thread
//! per relay would be faster and would make the two things this layer is
//! careful about — that a cursor never passes an unread event, and that a wrap
//! is owed until every relay confirms it — into questions about interleaving.
//! The measured cost of a ceremony was never sockets waiting on each other.
//!
//! # The cursor is proposed, never written
//!
//! The durability floor requires the merged message, the seen-set and the
//! cursor to move in one transaction, and the merge happens above this layer.
//! So [`Progress::proposed_cursor`] is an offer: the caller commits it with its
//! own write, and tells this layer afterwards. A cursor advanced here would be
//! a cursor that can outrun the events it stands for, and a cursor past an
//! unread event never comes back.
//!
//! Relay qualification is explicit and uses disposable synthetic canaries. A
//! positive history read and publication ACK are evidence of current delivery,
//! never promises of complete retention. Reconnects do not publish probe spam.

use crate::clock::Instant;
use crate::elapsed::Deadline as NativeDeadline;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use super::event::{admit, Admitted, Window};
use super::grammar::SubscriptionId;
use super::incremental_recovery::IncrementalRecovery;
pub use super::incremental_recovery::RecoveryCandidate;
use super::lane::{AuthPhase, Dropped, Lane, LaneError};
use super::observation::{self, ProtocolObservation, RelayAction};
use super::outbox::{
    MaintenanceSend, Outbox, OutboxError, PublicationPurpose, PublicationState, PublicationUpdate,
    Rejection, WorkSnapshot,
};
use super::recovery_schedule::RecoverySchedule;
use super::recovery_state::RecoveryCheckpoint;
use super::seams::{
    Clock, Deadline, Entropy, LinkDiagnostic, LinkError, LinkFailure, LinkFailureKind, LinkPhase,
    RelayLink, StreamSigner,
};
use crate::addressing::Addressing;

/// Reconnection waits, doubling to a ceiling.
const RECONNECT_BASE_SECONDS: u64 = 2;
const RECONNECT_CEILING_SECONDS: u64 = 300;
/// A successful handshake alone must not erase a flapping relay's backoff.
const RECONNECT_STABLE_SECONDS: u64 = 60;

/// A connected relay that never completes AUTH is retried, like a dead link.
const AUTH_TIMEOUT_SECONDS: u64 = 15;

/// A history page must keep making progress and eventually finish. A slow
/// page may take longer than one round trip, but neither unrelated standing
/// traffic nor a trickle of events may keep an unfinished request alive forever.
const HISTORY_IDLE_TIMEOUT_SECONDS: u64 = 30;
const HISTORY_TOTAL_TIMEOUT_SECONDS: u64 = 300;

struct HistoryRequest {
    subscription: SubscriptionId,
    started_at: Option<u64>,
    protected: bool,
    progressed_at: u64,
}

#[derive(Default)]
struct ObservationCut {
    episode: u64,
    prefix: Option<u64>,
    complete: bool,
    explicit_finish: bool,
}

/// Locally processed routes for one finite read. Bits use this courier's
/// configured relay order. These are receive/apply facts, not proof that a
/// relay returned all stored events or that any Bitcoin payment is complete.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObservationProgress {
    /// Routes included when the read was requested.
    pub requested_routes: u8,
    /// Routes whose pages were committed and captured receive prefix drained.
    pub processed_routes: u8,
    /// Processed routes that reported the explicit pagination terminator.
    /// A relay's terminator still makes no completeness guarantee.
    pub explicit_finish_routes: u8,
}

impl HistoryRequest {
    fn expired(&self, now: u64) -> bool {
        self.started_at.is_some_and(|started| {
            (!self.protected
                && now.saturating_sub(self.progressed_at) >= HISTORY_IDLE_TIMEOUT_SECONDS)
                || now.saturating_sub(started) >= HISTORY_TOTAL_TIMEOUT_SECONDS
        })
    }
}

/// A healthy idle turn keeps its previous cadence even when the caller permits
/// a longer cold DNS/TCP/TLS/upgrade attempt.
const IDLE_TURN_SLICE: Duration = Duration::from_secs(1);
/// Reading a quiet established lane must not consume the cold-dial allowance.
const READ_SLICE: Duration = Duration::from_millis(750);

/// The share of a turn's read budget reserved for publishing.
///
/// A busy table's inbound traffic would otherwise spend every turn, and its own
/// outbox would never drain: the device would look connected and its messages
/// would never leave. One in four is arbitrary; that some slice is guaranteed
/// is not.
const PUBLISH_SHARE: usize = 4;

/// Current connection state, independent of durable publication receipts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelayConnectionState {
    /// No live socket. A bounded reconnect may be scheduled.
    Disconnected,
    /// A socket exists but bootstrap or requested authentication is pending.
    Authenticating,
    /// Bootstrap or authentication completed.
    Connected,
    /// The relay refused this courier's identity.
    Refused,
}

/// One relay slot's bounded, process-local connection diagnostics.
///
/// At most [`super::outbox::MAX_RELAYS`] entries exist per courier. Counters
/// saturate and reset when the courier is reconstructed. These observations
/// neither persist receipts nor change retry policy. No endpoint or remote
/// identifiers are retained; the containing relay purpose identifies the list.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelayDiagnostic {
    /// Zero-based slot in this courier's configured relay list.
    pub relay: u8,
    /// Present state, which may be healthy despite a retained earlier failure.
    pub state: RelayConnectionState,
    /// Dial calls made by this courier, including successful calls.
    pub connection_attempts: u64,
    /// Current reconnect backoff exponent input.
    pub consecutive_failures: u32,
    /// Wall-clock second of the last connection attempt.
    pub last_attempt_unix: Option<u64>,
    /// Monotonic duration of that completed attempt, in milliseconds.
    pub last_attempt_duration_ms: Option<u64>,
    /// Successful connection time, present only while that connection exists.
    pub connected_at_unix: Option<u64>,
    /// Most recent failure, retained after recovery for diagnosis.
    pub last_failure: Option<LinkDiagnostic>,
    /// Wall-clock second when the most recent failure was observed.
    pub last_failure_unix: Option<u64>,
    /// Earliest configured reconnect time; absent while connected or refused.
    pub next_connect_unix: Option<u64>,
}

#[derive(Default)]
struct ConnectionDiagnostics {
    attempts: u64,
    last_attempt_unix: Option<u64>,
    last_attempt_duration_ms: Option<u64>,
    connected_at_unix: Option<u64>,
    last_failure: Option<LinkDiagnostic>,
    last_failure_unix: Option<u64>,
}

/// What one turn achieved.
#[derive(Debug, Default)]
pub struct Progress {
    /// Carries receive credit through the caller's durable ingestion transaction.
    pub(crate) transport_credits: Vec<super::hub::MemoryCredit>,
    /// Local observation time for application retry scheduling.
    pub observed_at: u64,
    /// Bounded incremental pages, committed with application outcomes at F3.
    pub recovery_pages: Vec<RecoveryCandidate>,
    /// Bounded process-local connection observations after this turn.
    pub relay_diagnostics: Vec<RelayDiagnostic>,
    /// Wraps that passed every check, each appearing once.
    ///
    /// Deduplicated by identifier within the turn, because the same wrap
    /// legitimately arrives more than once: overlapping backfill windows
    /// re-deliver what they already covered, and every relay in the list serves
    /// the same history. Measured on a 300-wrap backfill, that was 300
    /// duplicate deliveries for 300 distinct wraps from a single relay.
    pub admitted: Vec<Admitted>,
    /// How many admitted wraps were copies of one already in this turn.
    pub duplicates: usize,
    /// How far the cursor may move, once the caller has stored the above.
    pub proposed_cursor: Option<u64>,
    /// Wraps every relay has now acknowledged, for the caller to delete.
    pub published: Vec<[u8; 32]>,
    /// Rows some relay acknowledged this turn, with the mask as it now stands.
    ///
    /// One entry per row. The caller ORs it into the stored row inside the
    /// same transaction as the rest of the turn, so a restart can seed
    /// [`Courier::publish`] from it. A row may appear here and in `published`;
    /// the delete wins.
    pub acknowledged: Vec<([u8; 32], u8)>,
    /// Attempt transitions to persist in the same transaction as this turn.
    pub publication_updates: Vec<PublicationUpdate>,
    /// Positive receipts for evicted table cache entries, pending durable validation.
    /// Bounded to 64 exact (event, relay) pairs per native turn.
    pub dormant_acknowledged: Vec<([u8; 32], u8)>,
    /// The count or time budget ended before all queued work could be drained.
    pub budget_exhausted: bool,
    /// Pending, blocked and scheduled work after this turn.
    pub work: WorkSnapshot,
    /// What was discarded, and why.
    pub dropped: Dropped,
    /// Events refused by admission rather than by the envelope.
    pub inadmissible: usize,
    /// Relays not currently connected.
    pub relays_down: usize,
    /// Relays that answered and refused this courier's key.
    ///
    /// Separate from `relays_down` because the two need different responses and
    /// look identical without this: a relay that refused will refuse again, so
    /// a person has to change something, while one that is merely down needs
    /// only waiting.
    pub relays_refused: usize,
}

/// Why a courier could not be built.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CourierError {
    /// There are no named publishers, or the relay list cannot fit the acknowledgement mask.
    BadRelayList,
    /// The local finite-read epoch cannot be advanced safely.
    ObservationExhausted,
}

/// One relay's place in the rotation.
struct Station<L> {
    url: String,
    lane: Option<Lane<L>>,
    standing: Option<SubscriptionId>,
    /// Only bounded historical requests owe EOSE; quiet standing feeds do not.
    history: Option<HistoryRequest>,
    /// A recent publisher page is discovery only; it never proves old coverage.
    current: Option<HistoryRequest>,
    retire_current: bool,
    retire_history: bool,
    incremental: IncrementalRecovery,
    zero_limit_refused: bool,
    prefer_current: bool,
    reconnect_at: u64,
    failures: u32,
    /// The relay answered but refused this courier. Retrying changes nothing.
    disowned: bool,
    local_deferred: bool,
    connected_at: u64,
    diagnostics: ConnectionDiagnostics,
    observation: ObservationCut,
}

impl<L: RelayLink> Station<L> {
    fn invalidate_observation(&mut self) {
        if self.observation.episode != 0 && !self.observation.complete {
            if let (Some(token), Some(lane)) = (self.observation.prefix.take(), &mut self.lane) {
                lane.release_observation_prefix(token);
            }
            self.incremental
                .invalidate_observation(self.observation.episode);
        }
    }
}

/// A table's connection to its relays.
pub struct Courier<A, L> {
    addressing: A,
    stations: Vec<Station<L>>,
    outbox: Outbox,
    cursor: u64,
    window: Window,
    next_station: usize,
    next_recovery_station: usize,
    recovery: RecoverySchedule,
    receiving: bool,
    ingress_sealed: bool,
    ingress_failed: bool,
    require_write_permits: bool,
    write_permits: BTreeMap<([u8; 32], usize), super::hub::WritePermit>,
    // Per-turn local admission waits; these are not remote delivery attempts.
    write_slots_waiting: u8,
    writes_observed: BTreeSet<([u8; 32], usize)>,
    observation_episode: u64,
    observation_priority: Option<NativeDeadline>,
    observation_priority_refused: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    test_intake_limit: Option<usize>,
    #[cfg(test)]
    test_read_steps: usize,
}

impl<A, L> core::fmt::Debug for Courier<A, L> {
    /// Says how many relays, and nothing about which.
    ///
    /// Under the stream addressing a relay list is not innocuous: it is where
    /// the table is reachable, and this type is the one thing holding all of
    /// them at once.
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(formatter, "Courier {{ relays: {} }}", self.stations.len())
    }
}

impl<A: Addressing, L: RelayLink> Courier<A, L> {
    /// Preserve oversized direct-pump regression fixtures. Normal tables use
    /// their addressing limit; this override is absent from production builds.
    #[cfg(test)]
    pub(crate) fn test_set_intake_limit(&mut self, frames: usize) {
        assert!((1..=64).contains(&frames));
        self.test_intake_limit = Some(frames);
    }

    #[cfg(test)]
    pub(crate) fn test_read_steps(&self) -> usize {
        self.test_read_steps
    }

    /// Retire logical lanes on an owner-generation change without accusing
    /// shared endpoints of failure or advancing any uncommitted coverage.
    pub fn detach_transport(&mut self, now: u64) {
        for (index, station) in self.stations.iter_mut().enumerate() {
            station.invalidate_observation();
            station.lane = None;
            station.standing = None;
            station.history = None;
            station.current = None;
            station.diagnostics.connected_at_unix = None;
            station.incremental.interrupted_locally(None, now);
            station.incremental.reconnect(now);
            station.reconnect_at = now;
            self.outbox.connection_lost(index, now);
        }
        for permit in self.write_permits.values() {
            permit.revoke_before_start();
        }
        self.write_permits.clear();
        self.writes_observed.clear();
    }
    /// Set up a courier for one table.
    ///
    /// # Errors
    ///
    /// If the relay list is empty or wider than the acknowledgement mask.
    pub fn new(
        addressing: A,
        urls: Vec<String>,
        cursor: u64,
        window: Window,
    ) -> Result<Self, CourierError> {
        let outbox = Outbox::new(urls.len()).map_err(|_| CourierError::BadRelayList)?;
        let current_authors = addressing.standing_filter(0, 0).named_keys();
        if current_authors.is_empty() {
            return Err(CourierError::BadRelayList);
        }
        let kind = addressing.event_kind();
        Ok(Self {
            addressing,
            stations: urls
                .into_iter()
                .map(|url| Station {
                    incremental: IncrementalRecovery::new(
                        &current_authors,
                        &url,
                        window.table_created.saturating_sub(window.backdate_margin),
                        window.backdate_margin,
                        kind,
                        window.now,
                    ),
                    zero_limit_refused: false,
                    url,
                    lane: None,
                    standing: None,
                    history: None,
                    current: None,
                    retire_current: false,
                    retire_history: false,
                    prefer_current: true,
                    reconnect_at: 0,
                    failures: 0,
                    disowned: false,
                    local_deferred: false,
                    connected_at: 0,
                    diagnostics: ConnectionDiagnostics::default(),
                    observation: ObservationCut::default(),
                })
                .collect(),
            outbox,
            cursor,
            window,
            next_station: 0,
            next_recovery_station: 0,
            recovery: RecoverySchedule::new(window.now),
            receiving: true,
            ingress_sealed: false,
            ingress_failed: false,
            require_write_permits: false,
            write_permits: BTreeMap::new(),
            write_slots_waiting: 0,
            writes_observed: BTreeSet::new(),
            observation_episode: 0,
            observation_priority: None,
            observation_priority_refused: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            test_intake_limit: None,
            #[cfg(test)]
            test_read_steps: 0,
        })
    }

    /// Give formation/control their own bounded descending recovery walk.
    /// Bind the plane and its verified checkpoints before making any request.
    pub fn enable_scoped_recovery(
        &mut self,
        plane: &str,
        owner: &[u8; 32],
        saved: &[RecoveryCheckpoint],
        now: u64,
    ) -> Result<(), CourierError> {
        if !matches!(plane, "setup" | "control" | "table" | "notice") {
            return Err(CourierError::BadRelayList);
        }
        let authors = self.addressing.standing_filter(0, 0).named_keys();
        if authors.is_empty() {
            return Err(CourierError::BadRelayList);
        }
        for station in &mut self.stations {
            let mut recovery = IncrementalRecovery::new_for_plane(
                &authors,
                &station.url,
                self.window
                    .table_created
                    .saturating_sub(self.window.backdate_margin),
                self.window.backdate_margin,
                self.addressing.event_kind(),
                now,
                plane,
            );
            recovery.bind(owner, saved, now);
            station.incremental = recovery;
        }
        Ok(())
    }

    /// Start a finite read goal without changing connection ownership, consent,
    /// publication or the independently maintained global recovery predicate.
    pub fn begin_observation(&mut self, episode: u64, requested_at: u64) {
        if episode == 0 || episode <= self.observation_episode {
            return;
        }
        self.observation_episode = episode;
        self.observation_priority = None;
        *self.observation_priority_refused.get_mut() = false;
        let until = requested_at.saturating_add(crate::addressing::FUTURE_BOUND_SECONDS);
        for station in &mut self.stations {
            if let (Some(token), Some(lane)) =
                (station.observation.prefix.take(), &mut station.lane)
            {
                lane.release_observation_prefix(token);
            }
            station.observation = ObservationCut {
                episode,
                ..ObservationCut::default()
            };
            station
                .incremental
                .begin_observation(episode, requested_at, until);
        }
    }

    /// Begin a fresh post-send cut. Existing historical coverage stays owned
    /// by its reducer, but an obsolete finite request is retired on the next
    /// bounded pump. The same request is not restarted on every turn.
    pub fn begin_fresh_observation(
        &mut self,
        episode: u64,
        requested_at: u64,
    ) -> Result<(), CourierError> {
        if episode == 0 || self.observation_episode == episode {
            return Ok(());
        }
        let until = requested_at.saturating_add(crate::addressing::FUTURE_BOUND_SECONDS);
        if self
            .stations
            .iter()
            .any(|s| !s.incremental.can_replace_observation(until))
        {
            return Err(CourierError::ObservationExhausted);
        }
        self.observation_episode = episode;
        self.observation_priority = None;
        *self.observation_priority_refused.get_mut() = false;
        for station in &mut self.stations {
            if let (Some(token), Some(lane)) =
                (station.observation.prefix.take(), &mut station.lane)
            {
                lane.release_observation_prefix(token);
            }
            station.observation = ObservationCut {
                episode,
                ..Default::default()
            };
            if !station
                .incremental
                .replace_observation(episode, requested_at, until)
            {
                return Err(CourierError::ObservationExhausted);
            }
            station.retire_current = station.current.is_some();
            // The hub admits one credited page per owner. A silent advisory
            // head must not hold that slot through this new finite check.
            // The next pump consumes queued replies first, then retires
            // only this courier's old requests with their evidence intact.
            station.retire_history = station.history.is_some();
        }
        Ok(())
    }

    /// Give the current cut bounded scheduling priority. Repeated turns may
    /// shorten this process-local deadline; they can never move it later.
    pub(crate) fn prioritize_observation(&mut self, episode: u64, until: NativeDeadline) {
        if episode != 0 && self.observation_episode == episode {
            self.observation_priority = Some(
                self.observation_priority
                    .map_or(until, |old| old.intersect(until)),
            );
        }
    }

    fn observation_priority_deadline(&self) -> Option<NativeDeadline> {
        self.observation_deadline(self.observation_episode)
    }

    /// Original foreground read bound, never a fresh allowance derived from
    /// its durable Unix expiry. Failure retires this cut's optional priority
    /// and polling; already-processed public evidence remains available.
    pub(crate) fn observation_deadline(&self, episode: u64) -> Option<NativeDeadline> {
        self.observation_deadline_with(episode, NativeDeadline::remaining)
    }

    /// A failed native read cannot be retried as permission for this cut.
    /// Ordinary short turn expiry does not call this: another bounded poll may
    /// continue within the still-live original read.
    pub(crate) fn refuse_observation_clock(&self) {
        if self.observation_priority.is_some() {
            self.observation_priority_refused
                .store(true, std::sync::atomic::Ordering::Release);
        }
    }

    fn observation_deadline_with(
        &self,
        episode: u64,
        remaining: impl FnOnce(NativeDeadline) -> Result<Duration, crate::elapsed::Error>,
    ) -> Option<NativeDeadline> {
        use std::sync::atomic::Ordering;
        if episode == 0
            || self.observation_episode != episode
            || self.observation_priority_refused.load(Ordering::Acquire)
        {
            return None;
        }
        let until = self.observation_priority?;
        if remaining(until).is_err() {
            self.observation_priority_refused
                .store(true, Ordering::Release);
            None
        } else if self.observation_priority_refused.load(Ordering::Acquire) {
            None
        } else {
            Some(until)
        }
    }

    /// End a local finite-observation owner. Keep its page epoch so a later
    /// replacement cannot accept replies from this interrupted read, even if
    /// it uses the same durable sequence number. Ordinary recovery is untouched.
    pub(crate) fn interrupt_observation(&mut self) {
        self.observation_episode = 0;
        self.observation_priority = None;
        *self.observation_priority_refused.get_mut() = false;
        for station in &mut self.stations {
            if let (Some(token), Some(lane)) =
                (station.observation.prefix.take(), &mut station.lane)
            {
                lane.release_observation_prefix(token);
            }
            station.observation = ObservationCut::default();
            station.incremental.interrupt_observation();
            station.retire_current = station.current.is_some();
        }
    }

    /// The finite observation this courier is walking, or 0 when none.
    pub(crate) fn observation_episode(&self) -> u64 {
        self.observation_episode
    }

    /// The owner calls this only after applying the entire returned turn. The
    /// inbox marker captures a fixed receive prefix without disabling intake.
    pub fn observation_processed(&mut self) {
        let episode = self.observation_episode;
        if episode == 0 {
            return;
        }
        for station in &mut self.stations {
            if station.observation.complete {
                continue;
            }
            if !station.incremental.observation_complete(episode) {
                continue;
            }
            let Some(lane) = &mut station.lane else {
                continue;
            };
            if station.observation.prefix.is_none() {
                station.observation.prefix = lane.capture_observation_prefix();
            }
            if station
                .observation
                .prefix
                .is_some_and(|token| lane.observation_prefix_drained(token))
            {
                station.observation.complete = true;
                station.observation.explicit_finish = station
                    .incremental
                    .observation_explicit_finish(episode)
                    .unwrap_or(false);
                lane.release_observation_prefix(
                    station.observation.prefix.take().expect("captured prefix"),
                );
            }
        }
    }

    /// Only an existing finite read on already-open nonblocking lanes is
    /// eligible for a public-only poll. This never starts or replaces a cut.
    pub(crate) fn observation_pollable(&self, episode: u64) -> bool {
        self.observation_progress(episode).is_some_and(|progress| {
            progress.processed_routes != progress.requested_routes
                && !self.stations.is_empty()
                && self.stations.iter().all(|station| {
                    !station.disowned
                        && station.lane.as_ref().is_some_and(|lane| {
                            // A deferred CLOSE blocks new requests, but
                            // servicing this original read must be able to
                            // flush it. Authentication barriers stay shut.
                            matches!(lane.phase(), AuthPhase::Open | AuthPhase::Anonymous)
                                && lane.asynchronous()
                        })
                })
        })
    }

    /// Read progress only for the current requested episode. A newer request
    /// never inherits older receipts; disconnecting keeps already processed
    /// historical facts. The caller chooses its delivery waiting policy.
    pub fn observation_progress(&self, episode: u64) -> Option<ObservationProgress> {
        if episode == 0 || self.observation_episode != episode {
            return None;
        }
        let mut progress = ObservationProgress {
            requested_routes: super::outbox::route_mask(self.stations.len()),
            processed_routes: 0,
            explicit_finish_routes: 0,
        };
        for (index, station) in self.stations.iter().enumerate() {
            if station.observation.complete {
                progress.processed_routes |= 1 << index;
                if station.observation.explicit_finish {
                    progress.explicit_finish_routes |= 1 << index;
                }
            }
        }
        Some(progress)
    }

    /// Test-only masks of final-publisher requests, queued EOSEs and empty
    /// replies. No payload, queue, observation or receipt is changed.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn test_observation_reply(&self, episode: u64) -> (u8, u8, u8) {
        if self.observation_progress(episode).is_none() {
            return (0, 0, 0);
        }
        let (mut active, mut queued, mut empty) = (0, 0, 0);
        for (index, station) in self.stations.iter().enumerate() {
            let Some(id) = station.incremental.test_last_observation_query(episode) else {
                continue;
            };
            active |= 1 << index;
            if let Some(is_empty) = station
                .lane
                .as_ref()
                .and_then(|lane| lane.test_queued_eose(id))
            {
                queued |= 1 << index;
                if is_empty {
                    empty |= 1 << index;
                }
            }
        }
        (active, queued, empty)
    }

    /// Read-only diagnostic projection for the original finite read.
    #[cfg(any(any(test, feature = "test-support"), debug_assertions))]
    pub(crate) fn trace_observation(&self, episode: u64, now: u64) {
        for (route, station) in self.stations.iter().enumerate() {
            eprintln!("Tally history route at={now} route={route} requested={episode} current={} connection={} open={} local_deferred={} refused={} prefix={} prefix_drained={} complete={} retire_current={}",
                self.observation_episode, station.lane.is_some(),
                station.lane.as_ref().is_some_and(Lane::is_open), station.local_deferred,
                station.disowned, station.observation.prefix.is_some(),
                station.observation.prefix.is_some_and(|token| station.lane.as_ref()
                    .is_some_and(|lane| lane.observation_prefix_drained(token))),
                station.observation.complete, station.retire_current);
            station.incremental.trace_observation(episode, route, now);
        }
    }

    /// Retained historical receipts do not require simultaneous live residency.
    pub fn observation_complete(&self, episode: u64) -> bool {
        self.observation_progress(episode)
            .is_some_and(|p| p.processed_routes == p.requested_routes)
    }

    /// How a completed historical receipt ended. False means at least one
    /// route used the supported legacy pagination termination rule. Neither
    /// result establishes that a relay returned everything it stored.
    pub fn observation_explicit_finish(&self, episode: u64) -> Option<bool> {
        self.observation_progress(episode)
            .filter(|p| p.processed_routes == p.requested_routes)
            .map(|p| p.explicit_finish_routes == p.requested_routes)
    }

    /// Stop new relay work and freeze each existing lane's admitted prefix.
    /// Subsequent pumps reduce that prefix without reconnecting or signing.
    pub fn seal_ingress(&mut self) {
        self.ingress_sealed = true;
        for station in &mut self.stations {
            if let Some(lane) = &mut station.lane {
                lane.seal_ingress();
            }
        }
    }
    /// Whether every frozen prefix was successfully reduced without a gap.
    pub fn ingress_drained(&self) -> bool {
        self.ingress_sealed
            && !self.ingress_failed
            && self
                .stations
                .iter()
                .all(|s| s.lane.as_ref().is_none_or(Lane::ingress_drained))
    }
    /// A frozen prefix could not be completely reduced; it cannot certify acceptance.
    pub fn ingress_failed(&self) -> bool {
        self.ingress_failed
    }

    /// Every configured route has committed its complete scoped recovery.
    /// Active pages and unhandled candidates cannot certify a finished scan.
    pub fn recovery_complete(&self) -> bool {
        !self.ingress_failed
            && self.stations.iter().all(|station| {
                station.lane.as_ref().is_some_and(Lane::is_open)
                    && station.incremental.live_installed()
                    && station.incremental.complete()
            })
    }

    /// All configured routes applied a current head and finished their history work.
    pub(crate) fn history_observed_since(&self, since: u64) -> bool {
        !self.ingress_failed
            && !self.stations.is_empty()
            && self
                .stations
                .iter()
                .all(|s| s.incremental.history_observed_since(since))
    }

    /// Stop history intake while retaining the bounded publication queue.
    pub fn publish_only(&mut self) {
        self.receiving = false;
        for station in &mut self.stations {
            station.lane = None;
            station.standing = None;
            station.history = None;
            station.current = None;
        }
    }

    /// Enable bounded table-plane residency; formation couriers retain their queue.
    pub(crate) fn enable_proposal_window(&mut self) {
        self.outbox.enable_proposal_window();
    }

    /// Number of immutable relay-list entries used by receipt masks.
    pub fn relay_count(&self) -> u8 {
        self.stations.len() as u8
    }

    /// Release dormant cache entries only after their F3 transaction succeeds.
    pub(crate) fn publication_progress_committed(&mut self) {
        let queued = self
            .write_permits
            .iter()
            .filter(|(key, permit)| {
                matches!(
                    permit.state(),
                    super::hub::WriteState::Offered
                        | super::hub::WriteState::Submitted
                        | super::hub::WriteState::Started
                ) || !self.writes_observed.contains(key)
            })
            .map(|((id, _), _)| *id)
            .collect();
        self.outbox.release_committed_dormant_except(&queued);
        self.write_permits.retain(|(id, _), permit| {
            if self.outbox.row(id).is_none() {
                permit.revoke_before_start();
                false
            } else {
                true
            }
        });
        self.writes_observed
            .retain(|key| self.write_permits.contains_key(key));
    }

    /// Hand a wrap to the outbox.
    ///
    /// `acknowledged` seeds the per-relay mask from storage, so a restart does
    /// not republish to relays that already answered.
    pub fn publish(&mut self, event_id: [u8; 32], event: Vec<u8>, acknowledged: u8) {
        self.outbox.enqueue(event_id, event, acknowledged);
        for (index, station) in self.stations.iter().enumerate() {
            if station.disowned {
                self.outbox.block_relay(index, Rejection::Restricted);
            }
        }
    }

    /// Queue an original proposal action until its durable owner retires it.
    pub(crate) fn publish_proposal(
        &mut self,
        txid: bitcoin::Txid,
        event_id: [u8; 32],
        event: Vec<u8>,
        acknowledged: u8,
    ) {
        self.publish(event_id, event, acknowledged);
        self.observe_publication_txid(&event_id, txid);
    }

    pub(crate) fn observe_publication_txid(&mut self, event_id: &[u8; 32], txid: bitcoin::Txid) {
        self.outbox.observe_txid(event_id, txid);
    }

    pub(crate) fn retire_proposal(&mut self, event_id: &[u8; 32]) -> bool {
        self.retire_write_permits(event_id);
        self.outbox.retire_proposal(event_id)
    }

    pub(crate) fn publication_events(&self) -> Vec<[u8; 32]> {
        self.outbox.rows().map(|row| row.event_id).collect()
    }

    /// Restore a committed automatic generation. Its bytes remain unsendable
    /// until the owner grants a durably charged attempt for each relay.
    pub fn publish_maintenance(
        &mut self,
        event_id: [u8; 32],
        event: Vec<u8>,
        acknowledged: u8,
        logical_id: [u8; 32],
        generation: u64,
        expires_at: u64,
    ) {
        self.outbox.enqueue_with_purpose(
            event_id,
            event,
            acknowledged,
            PublicationPurpose::Maintenance {
                logical_id,
                generation,
                expires_at,
            },
        );
    }

    /// Candidates ordered by usable first attempts, then usable retries, then
    /// unavailable targets. Grants already reserved in this runtime are omitted.
    pub fn maintenance_candidates(&self, now: u64) -> Vec<MaintenanceSend> {
        let mut candidates = self.outbox.maintenance_candidates(now);
        for candidate in &mut candidates {
            candidate.usable =
                self.stations
                    .get(usize::from(candidate.relay))
                    .is_some_and(|station| {
                        !station.disowned && station.lane.as_ref().is_some_and(Lane::is_open)
                    });
        }
        candidates.sort_by_key(|candidate| {
            (
                !candidate.usable,
                !candidate.first_attempt,
                candidate.event_id,
                candidate.relay,
            )
        });
        candidates
    }

    /// Connected normal-write targets. Queued maintenance alone never dials
    /// or acquires execution ownership; ordinary execution establishes lanes.
    pub fn maintenance_usable_relays(&self) -> u8 {
        self.stations
            .iter()
            .enumerate()
            .filter(|(_, station)| {
                !station.disowned && station.lane.as_ref().is_some_and(Lane::is_open)
            })
            .fold(0, |mask, (index, _)| mask | (1 << index))
    }

    /// The caller has committed the exact encoded-byte charge before this call.
    pub fn grant_maintenance_send(
        &mut self,
        event_id: [u8; 32],
        relay: u8,
    ) -> Result<(), OutboxError> {
        self.outbox
            .grant_maintenance_send(event_id, usize::from(relay))
    }

    /// Retire a durably completed or expired automatic generation only.
    fn retire_write_permits(&mut self, event_id: &[u8; 32]) {
        self.writes_observed.retain(|(id, _)| id != event_id);
        self.write_permits.retain(|(id, _), permit| {
            if id == event_id {
                permit.revoke_before_start();
                false
            } else {
                true
            }
        });
    }

    /// Retire a durably completed or expired automatic generation only.
    pub fn retire_maintenance(&mut self, event_id: &[u8; 32]) -> bool {
        self.retire_write_permits(event_id);
        self.outbox.retire_maintenance(event_id)
    }

    /// Require durable owner grants before any queued carrier is attempted.
    pub fn require_write_permits(&mut self) {
        self.require_write_permits = true;
    }

    /// Offer only after this route is ready for authenticated publication.
    /// No durable quota or outbox send credit is consumed by this call.
    pub fn offer_write_permit(
        &self,
        event_id: [u8; 32],
        relay: usize,
        grant_id: [u8; 32],
        carrier: super::hub::Authority,
        class: super::hub::WriteClass,
        expires: NativeDeadline,
    ) -> Option<super::hub::WritePermit> {
        self.outbox.row(&event_id)?;
        self.stations
            .get(relay)?
            .lane
            .as_ref()?
            .offer_write_permit(event_id, grant_id, carrier, class, expires)
    }

    /// Attach the exact capability after the owner's Armed transaction commits.
    /// A duplicate attachment cannot replace an already submitted attempt.
    pub fn attach_write_permit(
        &mut self,
        event_id: [u8; 32],
        relay: usize,
        permit: super::hub::WritePermit,
    ) -> bool {
        if relay >= self.stations.len()
            || permit.event != event_id
            || self.outbox.row(&event_id).is_none()
        {
            return false;
        }
        if let Some(existing) = self.write_permits.get(&(event_id, relay)) {
            return existing.identity == permit.identity;
        }
        self.write_permits.insert((event_id, relay), permit);
        true
    }

    /// Install a durable relay-wide automatic-publication gate without
    /// changing any original obligation or previously accepted receipt.
    pub fn apply_maintenance_gate(
        &mut self,
        relay: u8,
        state: PublicationState,
    ) -> Result<(), OutboxError> {
        self.outbox
            .apply_maintenance_gate(usize::from(relay), state)
    }

    /// Restore optional progress by wallet scope and relay URL, never slot index.
    pub fn restore_recovery(&mut self, wallet: &[u8; 32], saved: &[RecoveryCheckpoint], now: u64) {
        for station in &mut self.stations {
            station.incremental.bind(wallet, saved, now);
        }
    }

    /// Called only after application processing and its F3 transaction succeed.
    pub fn recovery_committed(
        &mut self,
        checkpoints: &[RecoveryCheckpoint],
        handled: &BTreeSet<[u8; 32]>,
    ) {
        for station in &mut self.stations {
            station.incremental.committed(checkpoints, handled);
        }
    }

    /// Restore a durable per-relay attempt after its exact bytes were seeded.
    pub fn restore_publication(&mut self, update: PublicationUpdate) -> Result<(), OutboxError> {
        self.outbox.restore_publication(update)
    }

    /// Process-local observations only; no store or network access is performed.
    #[must_use]
    pub fn diagnostics(&self) -> Vec<RelayDiagnostic> {
        self.stations
            .iter()
            .enumerate()
            .map(|(index, station)| RelayDiagnostic {
                relay: index as u8,
                state: if station.disowned {
                    RelayConnectionState::Refused
                } else if let Some(lane) = station.lane.as_ref() {
                    if lane.is_open() {
                        RelayConnectionState::Connected
                    } else {
                        RelayConnectionState::Authenticating
                    }
                } else {
                    RelayConnectionState::Disconnected
                },
                connection_attempts: station.diagnostics.attempts,
                consecutive_failures: station.failures,
                last_attempt_unix: station.diagnostics.last_attempt_unix,
                last_attempt_duration_ms: station.diagnostics.last_attempt_duration_ms,
                connected_at_unix: station
                    .lane
                    .as_ref()
                    .and(station.diagnostics.connected_at_unix),
                last_failure: station.diagnostics.last_failure,
                last_failure_unix: station.diagnostics.last_failure_unix,
                next_connect_unix: if station.lane.is_none() && !station.disowned {
                    Some(station.reconnect_at)
                } else {
                    None
                },
            })
            .collect()
    }

    /// Owed publication work and the next relay-service deadline.
    pub fn work(&self, now: u64) -> WorkSnapshot {
        let mut work = self.outbox.work();
        work.next_wakeup_unix = None;
        if !self.receiving && self.outbox.is_empty() {
            return work;
        }
        work.unresolved_history = self
            .stations
            .iter()
            .map(|s| s.incremental.unresolved())
            .sum();
        for (index, station) in self.stations.iter().enumerate() {
            if station.disowned {
                continue;
            }
            let wake = if let Some(lane) = &station.lane {
                if lane.is_open() {
                    self.outbox
                        .next_attempt_at(index)
                        .map_or(now.saturating_add(1), |at| {
                            at.max(now).min(now.saturating_add(1))
                        })
                } else if lane.control_pending() || lane.authentication_pending() {
                    now.saturating_add(1)
                } else {
                    now.saturating_add(1)
                        .min(station.connected_at.saturating_add(AUTH_TIMEOUT_SECONDS))
                }
            } else {
                station.reconnect_at.max(now)
            };
            work.next_wakeup_unix = Some(work.next_wakeup_unix.map_or(wake, |old| old.min(wake)));
        }
        work
    }

    /// Per-route failures for owners with several lanes on the same relay list.
    /// Local admission deferral is not evidence that a remote relay is down.
    pub(crate) fn unavailable_relays(
        &self,
    ) -> impl Iterator<Item = (usize, RelayConnectionState)> + '_ {
        self.stations
            .iter()
            .enumerate()
            .filter_map(|(route, station)| {
                if station.disowned {
                    Some((route, RelayConnectionState::Refused))
                } else if station.lane.is_none() && !station.local_deferred {
                    Some((route, RelayConnectionState::Disconnected))
                } else {
                    None
                }
            })
    }

    /// Tell the courier a proposed cursor was durably stored.
    ///
    /// Until this is called the courier keeps offering the same advance, which
    /// is what makes a caller that crashes mid-write harmless: it re-reads
    /// rather than skips.
    pub fn cursor_committed(&mut self, cursor: u64) {
        self.cursor = self.cursor.max(cursor);
    }

    /// The cursor this courier is working from.
    #[must_use]
    pub fn cursor(&self) -> u64 {
        self.cursor
    }

    /// Service every relay once.
    ///
    /// `open` dials a relay that is not connected. It is a parameter rather
    /// than a field so a test can drive the whole rotation without a socket.
    /// This compatibility connector does not receive the deadline and must
    /// bound its own dial. Production callers should use [`Self::pump_bounded`].
    pub fn pump(
        &mut self,
        signer: &(impl StreamSigner + ?Sized),
        clock: &impl Clock,
        entropy: &mut impl Entropy,
        mut open: impl FnMut(&str) -> Result<L, LinkError>,
        budget: usize,
        deadline: Deadline,
    ) -> Progress {
        self.pump_bounded(signer, clock, entropy, |url, _| open(url), budget, deadline)
    }

    /// Service relays under one total dial/read/write deadline. The connector
    /// must honor the supplied absolute deadline, including DNS and TLS.
    pub fn pump_bounded(
        &mut self,
        signer: &(impl StreamSigner + ?Sized),
        clock: &impl Clock,
        entropy: &mut impl Entropy,
        mut open: impl FnMut(&str, Deadline) -> Result<L, LinkError>,
        budget: usize,
        deadline: Deadline,
    ) -> Progress {
        self.pump_diagnosed(
            signer,
            clock,
            entropy,
            |url, deadline| open(url, deadline).map_err(LinkFailure::from),
            budget,
            deadline,
        )
    }

    /// Service relays under the same bound, retaining closed diagnostic detail.
    /// Diagnostics never select protocol behavior or retry policy.
    pub fn pump_diagnosed(
        &mut self,
        signer: &(impl StreamSigner + ?Sized),
        clock: &impl Clock,
        entropy: &mut impl Entropy,
        open: impl FnMut(&str, Deadline) -> Result<L, LinkFailure>,
        budget: usize,
        deadline: Deadline,
    ) -> Progress {
        self.pump_diagnosed_with_recovery_budget(
            signer, clock, entropy, open, budget, deadline, None,
        )
    }

    /// Service relays while drawing finite-query credits from a caller-owned
    /// allowance. Formation has two independent courier lanes (setup and
    /// control), but they share the same relay set and therefore must share a
    /// read budget. Keeping the allowance outside a courier prevents the two
    /// lanes from multiplying their recovery traffic.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn pump_diagnosed_with_recovery_budget(
        &mut self,
        signer: &(impl StreamSigner + ?Sized),
        clock: &impl Clock,
        entropy: &mut impl Entropy,
        mut open: impl FnMut(&str, Deadline) -> Result<L, LinkFailure>,
        budget: usize,
        deadline: Deadline,
        mut shared_recovery: Option<&mut RecoverySchedule>,
    ) -> Progress {
        let mut progress = Progress::default();
        self.write_slots_waiting = 0;
        let mut seen: BTreeSet<[u8; 32]> = BTreeSet::new();
        let mut masks: BTreeMap<[u8; 32], u8> = BTreeMap::new();
        let now = clock.now_unix();
        self.window.now = now;
        self.recovery.observe(now);
        if let Some(shared) = shared_recovery.as_deref_mut() {
            shared.observe(now);
        }

        let needs_connection = self.stations.iter().any(|station| {
            !station.disowned && station.lane.is_none() && now >= station.reconnect_at
        });
        let deadline = if needs_connection {
            deadline
        } else {
            deadline.capped(IDLE_TURN_SLICE)
        };

        let mut read_remaining = self.addressing.max_messages_per_turn();
        #[cfg(test)]
        if let Some(limit) = self.test_intake_limit {
            read_remaining = limit;
        }
        let stations = self.stations.len();
        // Live reads rotate independently of scarce finite-query credits.
        let first = self.next_station;
        for offset in 0..stations {
            if budget == 0 || read_remaining == 0 || deadline.is_expired() {
                progress.budget_exhausted = true;
                break;
            }
            let index = (first + offset) % stations;
            // Established lanes share the short idle allowance. A cold
            // handshake gets the caller's remaining total budget: dividing a
            // five-second allowance by four relays would make every valid
            // handshake slower than 1.25 seconds fail on every attempt.
            // If one dial consumes the turn, next_station makes the following
            // relay first next time, so a bad relay cannot starve the rotation.
            let remaining = deadline.remaining().unwrap_or_default();
            let share = remaining / u32::try_from(stations - offset).unwrap_or(1);
            let station_deadline = if self.stations[index].lane.is_none() {
                deadline
            } else {
                deadline.capped(share)
            };
            self.next_station = (index + 1) % stations;
            self.service(
                index,
                signer,
                clock,
                entropy,
                &mut open,
                budget,
                &mut read_remaining,
                station_deadline,
                now,
                &mut shared_recovery,
                &mut seen,
                &mut masks,
                &mut progress,
            );
        }

        let relay_wakes: Vec<_> = self
            .stations
            .iter()
            .map(|station| {
                if station.lane.is_none() {
                    station.reconnect_at
                } else {
                    now.saturating_add(1)
                }
            })
            .collect();
        self.outbox
            .defer_dormant_except(now, &relay_wakes, self.write_slots_waiting);
        progress.acknowledged = masks.into_iter().collect();
        progress.published = self.outbox.take_published();
        for id in &progress.published {
            self.retire_write_permits(id);
        }
        progress.publication_updates = self.outbox.take_updates();
        progress.relays_refused = self
            .stations
            .iter()
            .filter(|station| station.disowned)
            .count();
        progress.relays_down = self
            .stations
            .iter()
            .filter(|station| {
                station.lane.is_none() && !station.disowned && !station.local_deferred
            })
            .count();
        progress.observed_at = now;
        progress.recovery_pages = self
            .stations
            .iter()
            .flat_map(|s| s.incremental.candidates(now))
            .collect();
        progress.work = self.work(clock.now_unix());
        progress.relay_diagnostics = self.diagnostics();
        if progress.budget_exhausted {
            progress.work.next_wakeup_unix = Some(clock.now_unix());
        }
        progress
    }

    #[allow(clippy::too_many_arguments)]
    fn service(
        &mut self,
        index: usize,
        signer: &(impl StreamSigner + ?Sized),
        clock: &impl Clock,
        entropy: &mut impl Entropy,
        open: &mut impl FnMut(&str, Deadline) -> Result<L, LinkFailure>,
        budget: usize,
        read_remaining: &mut usize,
        deadline: Deadline,
        now: u64,
        shared_recovery: &mut Option<&mut RecoverySchedule>,
        seen: &mut BTreeSet<[u8; 32]>,
        masks: &mut BTreeMap<[u8; 32], u8>,
        progress: &mut Progress,
    ) {
        if self.stations[index].disowned {
            return;
        }
        if self.stations[index].lane.is_none() {
            if self.ingress_sealed {
                return;
            }
            if now < self.stations[index].reconnect_at {
                return;
            }
            let attempt_start = Instant::now();
            let station = &mut self.stations[index];
            station.diagnostics.attempts = station.diagnostics.attempts.saturating_add(1);
            station.diagnostics.last_attempt_unix = Some(clock.now_unix());
            let result = open(&station.url, deadline);
            station.diagnostics.last_attempt_duration_ms =
                Some(u64::try_from(attempt_start.elapsed().as_millis()).unwrap_or(u64::MAX));
            match result {
                Ok(link) => {
                    self.stations[index].local_deferred = false;
                    let url = self.stations[index].url.clone();
                    self.stations[index].lane = Some(Lane::new(link, url));
                    if self.stations[index].diagnostics.attempts > 1 {
                        self.stations[index].incremental.reconnect(now);
                    }
                    self.stations[index].standing = None;
                    self.stations[index].connected_at = now;
                    self.stations[index].diagnostics.connected_at_unix = Some(clock.now_unix());
                }
                Err(failure) if failure.error.is_local() => {
                    self.stations[index].local_deferred = true;
                    self.stations[index].reconnect_at = now.saturating_add(1);
                    return;
                }
                Err(failure) => {
                    self.stations[index].local_deferred = false;
                    self.record_failure(index, failure.diagnostic, clock.now_unix());
                    self.back_off(index, now);
                    return;
                }
            }
        }

        let read_budget = (budget - budget / PUBLISH_SHARE).min(*read_remaining);
        let remaining = deadline.remaining().unwrap_or_default();
        // Reserve a quarter of this same deadline for AUTH/REQ/EVENT writes.
        // Never create a fresh write budget after the caller's deadline.
        let read_slice = remaining.mul_f64(0.75).min(READ_SLICE);
        let reading = deadline.capped(read_slice);
        let was_open = self.stations[index]
            .lane
            .as_ref()
            .is_some_and(|lane| matches!(lane.phase(), AuthPhase::Open | AuthPhase::Anonymous));
        let mut turn = {
            let Some(lane) = self.stations[index].lane.as_mut() else {
                return;
            };
            match lane.pump_with_entropy(signer, clock, entropy, read_budget, reading) {
                Ok(turn) => turn,
                Err(error) => {
                    if lane.incomplete_history() {
                        self.mark_incomplete_history(index, now);
                    }
                    self.fault(index, error, now);
                    return;
                }
            }
        };

        debug_assert!(turn.read_steps <= read_budget);
        *read_remaining = read_remaining.saturating_sub(turn.read_steps);
        #[cfg(test)]
        {
            self.test_read_steps += turn.read_steps;
        }
        self.observe_publication_writes(index, now, false);
        for event_id in self.accepted_without_receipt(index, &turn.acknowledged) {
            turn.acknowledged.push((event_id, true, None));
            turn.acknowledged_observations.push(None);
        }
        if self.ingress_sealed && turn.requests_invalidated {
            self.ingress_failed = true;
        }
        progress.transport_credits.append(&mut turn.credits);
        for (written, flushed_at) in &turn.written {
            let elapsed = match flushed_at.elapsed() {
                Ok(elapsed) => elapsed.as_secs(),
                Err(_) => {
                    // An unreadable clock cannot establish request-installation
                    // evidence. Retire this connection and its observation.
                    self.mark_incomplete_history(index, now);
                    self.fault(index, LaneError::Link(LinkError::Broken), now);
                    return;
                }
            };
            let written_at = now.saturating_sub(elapsed);
            match written {
                super::seams::ControlWrite::Request(id) => {
                    let station = &mut self.stations[index];
                    station.incremental.request_written(*id, written_at);
                    if station.standing == Some(*id) {
                        let installed_at = clock.now_unix().saturating_sub(elapsed);
                        station.incremental.live_written(*id, installed_at);
                    }
                    for request in [&mut station.history, &mut station.current]
                        .into_iter()
                        .flatten()
                    {
                        if request.subscription == *id && request.started_at.is_none() {
                            request.started_at = Some(written_at);
                            request.progressed_at = written_at;
                        }
                    }
                }
                super::seams::ControlWrite::Authentication(_) => {
                    self.stations[index].connected_at = written_at;
                }
                super::seams::ControlWrite::Close(_) => {}
            }
        }

        if was_open
            && self.stations[index]
                .lane
                .as_ref()
                .is_some_and(|lane| !lane.is_open())
        {
            self.stations[index].connected_at = now;
        }
        // A scheduled turn may resume after the authentication deadline even
        // though this connection already has its matching ACK/bootstrap EOSE
        // queued. Give that original exchange the same bounded read above
        // before expiring it. Quiet or unrelated traffic never renews its age.
        if !self.ingress_sealed
            && turn.failure.is_none()
            && self.stations[index].lane.as_ref().is_some_and(|lane| {
                !lane.control_pending()
                    && !lane.authentication_pending()
                    && matches!(
                        lane.phase(),
                        AuthPhase::Unauthenticated | AuthPhase::AuthSent(_)
                    )
            })
            && now
                >= self.stations[index]
                    .connected_at
                    .saturating_add(AUTH_TIMEOUT_SECONDS)
        {
            self.timeout(index, LinkPhase::Authentication, now);
            return;
        }
        if turn.requests_invalidated {
            self.stations[index].invalidate_observation();
            if self.stations[index]
                .lane
                .as_ref()
                .is_some_and(Lane::incomplete_history)
            {
                self.mark_incomplete_history(index, now);
            }
            self.stations[index].standing = None;
            self.stations[index].history = None;
            self.stations[index].current = None;
            self.stations[index]
                .incremental
                .interrupted(None, now, false);
            self.stations[index].incremental.reconnect(now);
        }
        progress.budget_exhausted |= turn.budget_exhausted;

        if turn.bootstrap_refused {
            if self.stations[index].zero_limit_refused {
                self.fault(index, LaneError::Link(LinkError::Broken), now);
                return;
            }
            self.stations[index].zero_limit_refused = true;
        }
        progress.dropped.malformed += turn.dropped.malformed;
        if turn.dropped.malformed > 0 {
            self.stations[index].incremental.malformed(None);
        }
        progress.dropped.unknown_subscription += turn.dropped.unknown_subscription;
        progress.dropped.foreign_acknowledgement += turn.dropped.foreign_acknowledgement;

        for served in turn.served.drain(..) {
            if let Some(current) = self.stations[index].current.as_mut() {
                if current.subscription == served.subscription {
                    current.progressed_at = now;
                }
            }
            if let Some(history) = self.stations[index].history.as_mut() {
                if history.subscription == served.subscription {
                    history.progressed_at = now;
                }
            }
            // After its page ended, an event is live traffic. It belongs to
            // no page, so it can neither overflow nor taint one.
            let page = (!served.after_page_end).then_some(served.subscription);
            match admit(&served.event, &self.addressing, self.window) {
                Ok(admitted) => {
                    let recovery = &mut self.stations[index].incremental;
                    if let Some(subscription) = page {
                        if !recovery.received(subscription, &admitted) {
                            progress.inadmissible += 1;
                            continue;
                        }
                    } else {
                        recovery.received_live(&admitted);
                    }
                    if seen.insert(admitted.id) {
                        progress.admitted.push(admitted);
                    } else {
                        progress.duplicates += 1;
                    }
                }
                // Counted, not raised. A relay serving something inadmissible
                // is doing its job badly, not breaking the connection.
                Err(_) => {
                    if let Some(subscription) = page {
                        self.stations[index]
                            .incremental
                            .malformed(Some(subscription));
                    }
                    progress.inadmissible += 1;
                }
            }
        }
        let mut reauthenticate = turn.authentication_required;
        if reauthenticate {
            self.mark_incomplete_history(index, now);
        }
        for completed in &turn.completed {
            if self.stations[index]
                .current
                .as_ref()
                .is_some_and(|q| q.subscription == completed.subscription)
                || self.stations[index]
                    .history
                    .as_ref()
                    .is_some_and(|q| q.subscription == completed.subscription)
            {
                if completed.auth {
                    self.mark_incomplete_history(index, now);
                    reauthenticate = true;
                }
                self.stations[index].incremental.finished(*completed, now);
                if self.stations[index]
                    .current
                    .as_ref()
                    .is_some_and(|q| q.subscription == completed.subscription)
                {
                    self.stations[index].current = None;
                } else {
                    self.stations[index].history = None;
                }
                if let Some(lane) = self.stations[index].lane.as_mut() {
                    if turn.failure.is_some() {
                        lane.retire_disconnected(completed.subscription);
                    } else if let Err(error) = lane.retire(completed.subscription, deadline) {
                        turn.failure = Some(error);
                    }
                }
                continue;
            }
            // A standing EOSE ends its stored prefix, not the live request.
            if self.stations[index].standing == Some(completed.subscription) {
                // A live limit-zero/one request deliberately omits stored
                // history. Its `more` does not invalidate the independently
                // credited finite recovery; only an authorization veto does.
                if completed.auth {
                    self.mark_incomplete_history(index, now);
                }
                reauthenticate |= completed.auth;
                continue;
            }
            if let Some(lane) = self.stations[index].lane.as_mut() {
                if turn.failure.is_some() {
                    lane.retire_disconnected(completed.subscription);
                } else if let Err(error) = lane.retire(completed.subscription, deadline) {
                    turn.failure = Some(error);
                }
            }
        }
        // Reduce the admitted prefix before retiring any still-active ID.
        for id in turn.retired {
            let station = &mut self.stations[index];
            if station.standing == Some(id) {
                station.standing = None;
            }
            if station
                .history
                .as_ref()
                .is_some_and(|request| request.subscription == id)
            {
                station.history = None;
            }
            if station
                .current
                .as_ref()
                .is_some_and(|request| request.subscription == id)
            {
                station.current = None;
            }
            station.incremental.interrupted_locally(Some(id), now);
        }
        for (ack_index, (event_id, accepted, rejection)) in turn.acknowledged.iter().enumerate() {
            let before = self
                .outbox
                .row(event_id)
                .and_then(|row| row.attempt_state(index));
            let result = self
                .outbox
                .acknowledged_with_reason(event_id, index, *accepted, *rejection, now);
            let after = self
                .outbox
                .row(event_id)
                .and_then(|row| row.attempt_state(index));
            let applied = result.is_ok() && before != after;
            let metadata = turn
                .acknowledged_observations
                .get(ack_index)
                .and_then(Option::as_ref);
            observation::emit_protocol(
                &self.stations[index].url,
                self.stations[index]
                    .lane
                    .as_ref()
                    .and_then(Lane::connection_id),
                if applied {
                    RelayAction::PublicationAckApplied
                } else {
                    RelayAction::PublicationAckIgnored
                },
                metadata,
                || {
                    let mut fact = self
                        .outbox
                        .row(event_id)
                        .map(|row| publication_observation(row, index))
                        .unwrap_or_default();
                    fact.event_id = Some(super::event::lower_hex(event_id));
                    fact.accepted = Some(*accepted);
                    fact.rejection_code = rejection.map(|reason| reason.code().to_owned());
                    fact.parser_valid = Some(true);
                    fact.matched = Some(result.is_ok());
                    fact.applied = Some(applied);
                    fact.reason = if applied {
                        None
                    } else {
                        Some(
                            match result {
                                Ok(()) => "state_unchanged",
                                Err(OutboxError::UnknownRow)
                                    if *accepted && self.outbox.has_proposal_window() =>
                                {
                                    "deferred_to_durable_owner"
                                }
                                Err(OutboxError::UnknownRow) => "unknown_publication",
                                Err(_) => "unknown_relay",
                            }
                            .to_owned(),
                        )
                    };
                    fact
                },
            );
            match result {
                Ok(()) => {
                    reauthenticate |= !accepted && *rejection == Some(Rejection::AuthRequired);
                    // A refusal changes no Done bit, so it writes nothing.
                    if *accepted {
                        if let Some(row) = self.outbox.row(event_id) {
                            masks.insert(*event_id, row.acknowledged_mask());
                        }
                    }
                }
                Err(OutboxError::UnknownRow) if *accepted && self.outbox.has_proposal_window() => {
                    let pair = (*event_id, index as u8);
                    if progress.dormant_acknowledged.len() < 64
                        && !progress.dormant_acknowledged.contains(&pair)
                    {
                        progress.dormant_acknowledged.push(pair);
                    }
                }
                Err(_) => progress.dropped.foreign_acknowledgement += 1,
            }
        }
        for closed in &turn.closed {
            if self.stations[index].standing == Some(*closed) {
                self.stations[index].standing = None;
                // An explicit authentication veto is handled below as a
                // new AUTH generation, not a refusal of the filter limit.
                if turn.authentication_required {
                    continue;
                }
                if self.stations[index].zero_limit_refused {
                    self.fault(index, LaneError::Link(LinkError::Broken), now);
                    return;
                }
                self.stations[index].zero_limit_refused = true;
                // The relay retired this listener. Its one compatibility
                // replacement need not wait for optional history coverage.
                self.stations[index].incremental.reconnect(now);
            } else {
                self.stations[index]
                    .incremental
                    .interrupted(Some(*closed), now, true);
                if self.stations[index]
                    .current
                    .as_ref()
                    .is_some_and(|q| q.subscription == *closed)
                {
                    self.stations[index].current = None;
                }
                if self.stations[index]
                    .history
                    .as_ref()
                    .is_some_and(|q| q.subscription == *closed)
                {
                    self.stations[index].history = None;
                }
            }
        }

        if let Some(error) = turn.failure {
            self.fault(index, error, now);
            return;
        }

        if self.ingress_sealed {
            return;
        }

        // Consume the bounded read batch first: an application scheduling
        // pause must not discard an already queued valid receipt or EOSE.
        // If a response is still owed, the socket is no longer trusted to make
        // progress. Reconnect with backoff, retaining exact publication bytes
        // and returning the unfinished historical window to Waiting.
        let publication_expired = self.outbox.original_timed_out(index, now);
        if self.outbox.expire_relay(index, now) > 0 {
            self.record_failure(
                index,
                LinkDiagnostic {
                    phase: LinkPhase::Publication,
                    kind: LinkFailureKind::Timeout,
                },
                now,
            );
        }
        for head in [true, false] {
            let superseded = if head {
                std::mem::take(&mut self.stations[index].retire_history)
            } else {
                std::mem::take(&mut self.stations[index].retire_current)
            };
            let slot = if head {
                &mut self.stations[index].history
            } else {
                &mut self.stations[index].current
            };
            if slot.as_ref().is_some_and(|q| superseded || q.expired(now)) {
                let q = slot.take().unwrap();
                self.stations[index]
                    .incremental
                    .interrupted(Some(q.subscription), now, false);
                if let Some(lane) = self.stations[index].lane.as_mut() {
                    if let Err(e) = lane.retire(q.subscription, deadline) {
                        self.fault(index, e, now);
                        return;
                    }
                }
            }
        }
        if publication_expired {
            self.timeout(index, LinkPhase::Publication, now);
            return;
        }

        if reauthenticate {
            if self.stations[index]
                .lane
                .as_ref()
                .is_some_and(Lane::asynchronous)
            {
                let station = &mut self.stations[index];
                if let Some(lane) = &mut station.lane {
                    lane.require_authentication();
                }
                station.standing = None;
                station.current = None;
                station.history = None;
                station.incremental.interrupted(None, now, false);
                station.incremental.reconnect(now);
                station.connected_at = now;
                return;
            }
            // Obtain a fresh challenge on a new connection; never replay an
            // old AUTH proof. The exact publication bytes stay queued.
            self.fault(index, LaneError::Link(LinkError::Broken), now);
            return;
        }
        self.notice_refusal(index, now);
        if !self.stations[index]
            .lane
            .as_ref()
            .is_some_and(Lane::is_open)
        {
            self.bootstrap(index, entropy, deadline, now);
            return;
        }
        if now.saturating_sub(self.stations[index].connected_at) >= RECONNECT_STABLE_SECONDS {
            self.stations[index].failures = 0;
        }

        if deadline.is_expired() {
            progress.budget_exhausted = true;
            return;
        }
        if self.receiving {
            if let Err(error) = self
                .open_standing(index, entropy, deadline, clock)
                .and_then(|()| self.drive_recovery(index, entropy, deadline, now, shared_recovery))
            {
                // A failed REQ may leave the socket readable, but its window has
                // no subscription to finish it. Retire the lane and return any
                // interrupted request to its owner before retrying.
                self.fault(index, error, now);
                return;
            }
            if deadline.is_expired() {
                progress.budget_exhausted = true;
                return;
            }
        }
        self.drain_outbox(index, budget / PUBLISH_SHARE, deadline, now, progress);
    }

    /// Preserve explicit missing-history evidence when its batch cannot be
    /// applied. It is a cursor barrier, never a claim of completed coverage.
    fn mark_incomplete_history(&mut self, index: usize, now: u64) {
        self.stations[index].invalidate_observation();
        self.stations[index].incremental.invalidate(now);
    }

    fn bootstrap(
        &mut self,
        index: usize,
        entropy: &mut impl Entropy,
        deadline: Deadline,
        now: u64,
    ) {
        if deadline.is_expired()
            || !self.stations[index]
                .lane
                .as_ref()
                .is_some_and(Lane::needs_bootstrap)
        {
            return;
        }
        let Some(subscription) = mint_id(entropy) else {
            return;
        };
        // The same public routing key/kind the ordinary subscription uses.
        // Request a bounded historical page: some relays intentionally send no
        // EOSE for limit:0 live-only subscriptions, so those cannot establish
        // anonymous readiness. This probe never contributes history coverage.
        // No wallet key, signed PSBT or publication is needed to elicit AUTH.
        let floor = self.window.table_created;
        let filter = self
            .addressing
            .standing_filter(floor, self.window.backdate_margin)
            .limit(1)
            .to_string();
        if let Some(lane) = self.stations[index].lane.as_mut() {
            if let Err(error) = lane.bootstrap(subscription, &filter, deadline) {
                self.fault(index, error, now);
            }
        }
    }

    fn open_standing(
        &mut self,
        index: usize,
        entropy: &mut impl Entropy,
        deadline: Deadline,
        clock: &impl Clock,
    ) -> Result<(), LaneError> {
        if self.stations[index].standing.is_some()
            || deadline.is_expired()
            || !self.stations[index].incremental.can_open_live()
        {
            return Ok(());
        }
        let Some(subscription) = mint_id(entropy) else {
            return Ok(());
        };
        let filter = self
            .addressing
            .standing_filter(self.window.table_created, self.window.backdate_margin)
            .limit(u32::from(self.stations[index].zero_limit_refused))
            .to_string();
        self.stations[index]
            .lane
            .as_mut()
            .ok_or(LaneError::NotOpen)?
            .request_with_purpose(
                subscription,
                &filter,
                super::seams::RequestPurpose::Live,
                deadline,
            )?;
        self.stations[index].standing = Some(subscription);
        let synchronous = self.stations[index]
            .lane
            .as_ref()
            .is_some_and(|lane| !lane.asynchronous());
        self.stations[index].incremental.live_queued();
        if synchronous {
            self.stations[index]
                .incremental
                .live_written(subscription, clock.now_unix());
        }
        Ok(())
    }

    fn recovery_available(&self, shared: &Option<&mut RecoverySchedule>) -> bool {
        shared
            .as_deref()
            .map_or_else(|| self.recovery.available(), RecoverySchedule::available)
    }

    fn charge_recovery(&mut self, shared: &mut Option<&mut RecoverySchedule>) {
        if let Some(schedule) = shared.as_deref_mut() {
            schedule.charge();
        } else {
            self.recovery.charge();
        }
    }

    fn drive_recovery(
        &mut self,
        index: usize,
        entropy: &mut impl Entropy,
        deadline: Deadline,
        now: u64,
        shared_recovery: &mut Option<&mut RecoverySchedule>,
    ) -> Result<(), LaneError> {
        let now = self.recovery.observe(now);
        // Rotate actual queries across ready relays without changing socket
        // read order. A waiting application receipt or silent page cannot hold
        // the credit rotation hostage.
        let foreground = self.observation_priority_deadline().is_some();
        let selected = (0..self.stations.len())
            .map(|offset| (self.next_recovery_station + offset) % self.stations.len())
            .find(|&candidate| {
                let station = &self.stations[candidate];
                let Some(lane) = station.lane.as_ref().filter(|lane| lane.is_open()) else {
                    return false;
                };
                let priority =
                    (foreground && lane.asynchronous()).then_some(self.observation_episode);
                (priority.is_none() && station.incremental.ready(true, now))
                    || station
                        .incremental
                        .ready_with_priority(false, now, priority)
            });
        if selected != Some(index) {
            return Ok(());
        }
        let current_first = self.stations[index].prefer_current;
        for current in [current_first, !current_first] {
            if self.drive_incremental(index, !current, entropy, deadline, now, shared_recovery)? {
                self.stations[index].prefer_current = !current;
                self.next_recovery_station = (index + 1) % self.stations.len();
            }
        }
        Ok(())
    }

    fn drive_incremental(
        &mut self,
        index: usize,
        head: bool,
        entropy: &mut impl Entropy,
        deadline: Deadline,
        now: u64,
        shared_recovery: &mut Option<&mut RecoverySchedule>,
    ) -> Result<bool, LaneError> {
        if deadline.is_expired() || !self.recovery_available(shared_recovery) {
            return Ok(false);
        }
        let asynchronous = self.stations[index]
            .lane
            .as_ref()
            .is_some_and(Lane::asynchronous);
        let priority = self
            .observation_priority_deadline()
            .filter(|_| asynchronous);
        // The fresh range already observes this interval. Advisory heads may
        // wait for this bounded cut instead of taking its sole page credit.
        if head && priority.is_some() {
            return Ok(false);
        }
        let Some(subscription) = mint_id(entropy) else {
            return Ok(false);
        };
        let filter = {
            let station = &mut self.stations[index];
            let filter = station.incremental.start_with_priority(
                head,
                subscription,
                now,
                priority.map(|_| self.observation_episode),
            );
            let Some(filter) = filter else {
                return Ok(false);
            };
            let request = Some(HistoryRequest {
                subscription,
                started_at: (!station.lane.as_ref().is_some_and(Lane::asynchronous)).then_some(now),
                protected: station.lane.as_ref().is_some_and(Lane::asynchronous),
                progressed_at: now,
            });
            if head {
                station.history = request;
            } else {
                station.current = request;
            }
            filter
        };
        // Entropy and filter preparation use this same reducer slice. Do not
        // attempt an already-expired request or charge a network credit for
        // work that never reached the link. Its original page still needs the
        // ordinary F3 receipt before another query can use this publisher.
        if deadline.is_expired() {
            let station = &mut self.stations[index];
            station
                .incremental
                .interrupted_locally(Some(subscription), now);
            if head {
                station.history = None;
            } else {
                station.current = None;
            }
            #[cfg(any(any(test, feature = "test-support"), debug_assertions))]
            if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                eprintln!("Tally prepared REQ yielded id={subscription:?} head={head} now={now}");
            }
            return Ok(false);
        }
        self.charge_recovery(shared_recovery);
        let station = &mut self.stations[index];
        let priority = priority.filter(|_| {
            station
                .incremental
                .observation_request(subscription, self.observation_episode)
        });
        let purpose = if priority.is_some() {
            super::seams::RequestPurpose::Observation
        } else {
            super::seams::RequestPurpose::Finite
        };
        // Only asynchronous links receive a network lifetime here. The
        // original reducer slice was checked above; synchronous I/O retains it.
        let request_deadline = priority.map_or(deadline, Deadline::from_bound);
        match station
            .lane
            .as_mut()
            .ok_or(LaneError::NotOpen)?
            .request_with_purpose(subscription, &filter, purpose, request_deadline)
        {
            Err(LaneError::Link(LinkError::Deferred)) if asynchronous => {
                // No request was admitted. Preserve this connection and frozen
                // observation instead of restarting every publisher's history.
                // The original page remains owed through its normal F3 receipt;
                // this attempt still consumed a recovery credit. Canceled and
                // genuine wire failures retain the ordinary fault path.
                station
                    .incremental
                    .interrupted_locally(Some(subscription), now);
                if head {
                    station.history = None;
                } else {
                    station.current = None;
                }
                return Ok(true);
            }
            result => result?,
        }
        if !asynchronous {
            station.incremental.request_written(subscription, now);
        }
        Ok(true)
    }

    // Observe the actor's actual handoff/flush separately from queue admission.
    // A started write is recorded during teardown even if no flush completed:
    // those bytes have an unknown remote outcome and cannot be called unsent.
    fn observe_publication_writes(&mut self, index: usize, now: u64, closing: bool) {
        use super::hub::WriteState;
        let mut release = Vec::new();
        for (&key @ (event_id, route), permit) in &self.write_permits {
            if route != index {
                continue;
            }
            let state = permit.state();
            let transmitted = matches!(
                state,
                WriteState::Flushed
                    | WriteState::Accepted
                    | WriteState::Refused
                    | WriteState::Unknown
            ) || (closing && state == WriteState::Started);
            if transmitted && self.writes_observed.insert(key) {
                let written = permit
                    .first_flushed_at()
                    .or_else(|| permit.first_started_at());
                // This timestamp only starts the outbox's ACK/retry wait.
                // When elapsed time is unavailable, use observation time for
                // that wait; it grants no write or history authority. Preserve
                // the already-invoked attempt instead of calling it unsent.
                let at = written
                    .and_then(|at| at.elapsed().ok())
                    .map_or(now, |elapsed| now.saturating_sub(elapsed.as_secs()));
                let _ = self.outbox.sent(&event_id, route, at);
                observation::emit_protocol(
                    &self.stations[route].url,
                    self.stations[route]
                        .lane
                        .as_ref()
                        .and_then(Lane::connection_id),
                    RelayAction::PublicationAttempted,
                    None,
                    || {
                        self.outbox
                            .row(&event_id)
                            .map(|row| publication_observation(row, route))
                            .unwrap_or_default()
                    },
                );
            }
            // Automatic originals may ask for a fresh ephemeral offer after
            // this exact attempt is settled. Explicit durable carrier grants
            // remain attached until their owner retires the carrier itself.
            if !self.require_write_permits
                && (state == WriteState::RevokedBeforeStart
                    || (self.writes_observed.contains(&key)
                        && !self
                            .outbox
                            .row(&event_id)
                            .and_then(|row| row.attempt_state(route))
                            .is_some_and(|state| {
                                matches!(state, PublicationState::InFlight { .. })
                            })))
            {
                release.push(key);
            }
        }
        for key in release {
            self.write_permits.remove(&key);
            self.writes_observed.remove(&key);
        }
    }

    /// Writes on this relay whose permit the hub finished as Accepted while
    /// the outbox still waits for their receipt. The hub sets Accepted only
    /// from the relay's own positive OK for that event id, received on the
    /// connection that carried a started write of those bytes
    /// (`socket/hub/service.rs`), so it is the same evidence as the OK
    /// message, which a full inbox may have refused. The developer log shows
    /// these as applied receipts without message details. Refused and
    /// unknown verdicts are left to the OK message and expiry.
    fn accepted_without_receipt(
        &self,
        index: usize,
        received: &[([u8; 32], bool, Option<Rejection>)],
    ) -> Vec<[u8; 32]> {
        use super::hub::WriteState;
        self.write_permits
            .iter()
            .filter(|((event_id, route), permit)| {
                *route == index
                    && permit.state() == WriteState::Accepted
                    && !received.iter().any(|(id, ..)| id == event_id)
                    && self
                        .outbox
                        .row(event_id)
                        .and_then(|row| row.attempt_state(index))
                        .is_some_and(|state| {
                            matches!(
                                state,
                                PublicationState::InFlight { .. }
                                    | PublicationState::Pending { .. }
                            )
                        })
            })
            .map(|((event_id, _), _)| *event_id)
            .collect()
    }

    fn drain_outbox(
        &mut self,
        index: usize,
        slice: usize,
        deadline: Deadline,
        now: u64,
        progress: &mut Progress,
    ) {
        self.observe_publication_writes(index, now, false);
        let due: Vec<([u8; 32], Vec<u8>)> = self
            .outbox
            .due(index, now)
            .unwrap_or_default()
            .into_iter()
            .take(slice.max(1))
            .map(|row| (row.event_id, row.event.clone()))
            .collect();
        for (event_id, event) in due {
            if deadline.is_expired() {
                progress.budget_exhausted = true;
                break;
            }
            let mut permit = self.write_permits.get(&(event_id, index)).cloned();
            if self.require_write_permits && permit.is_none() {
                continue;
            }
            if permit
                .as_ref()
                .is_some_and(|permit| permit.state() != super::hub::WriteState::Offered)
            {
                continue;
            }
            // A grant we cannot submit would hold the shared connection idle.
            // Check capacity before asking the socket actor for a write offer.
            // An actor may finish while this pump visits another due row or
            // relay. Its write still owns capacity until the outbox adopts the
            // receipt; a finished but unobserved permit cannot free the slot.
            let unobserved_writes = self
                .write_permits
                .iter()
                .filter(|(key, permit)| {
                    !self.writes_observed.contains(*key)
                        && matches!(
                            permit.state(),
                            super::hub::WriteState::Submitted
                                | super::hub::WriteState::Started
                                | super::hub::WriteState::Flushed
                                | super::hub::WriteState::Accepted
                                | super::hub::WriteState::Refused
                                | super::hub::WriteState::Unknown
                        )
                })
                .count();
            let in_flight = self
                .outbox
                .rows()
                .map(|row| {
                    (0..super::outbox::MAX_RELAYS)
                        .filter(|&route| {
                            matches!(
                                row.attempt_state(route),
                                Some(PublicationState::InFlight { .. })
                            )
                        })
                        .count()
                })
                .sum::<usize>();
            if self.outbox.has_proposal_window()
                && unobserved_writes + in_flight >= super::outbox::PROPOSAL_IN_FLIGHT_LIMIT
            {
                continue;
            }
            let station = &mut self.stations[index];
            let Some(lane) = station.lane.as_mut() else {
                return;
            };
            let mut offered_here = false;
            if permit.is_none() && lane.asynchronous() {
                let class = if self
                    .outbox
                    .row(&event_id)
                    .is_some_and(|row| matches!(row.purpose, PublicationPurpose::Original))
                {
                    super::hub::WriteClass::DurableOriginal
                } else {
                    super::hub::WriteClass::ChargedMaintenance
                };
                // The exact retained row/debt or charged maintenance reservation
                // predates this pump; the ephemeral offer adds physical fencing.
                use crate::websocket::ConnectorEntropy;
                let Some(random) = crate::websocket::OsConnectorEntropy.websocket_key_bytes()
                else {
                    continue;
                };
                let mut identity = [0u8; 32];
                identity[..16].copy_from_slice(&random);
                identity[16..].copy_from_slice(&event_id[..16]);
                // The shared socket actor owns I/O. Do not wait for its write
                // slot while the caller holds the wallet state lock. The
                // bounded delivery driver can retry after releasing that lock.
                permit = lane.offer_write_permit(
                    event_id,
                    identity,
                    super::hub::Authority::adopted(),
                    class,
                    NativeDeadline::after(super::hub::policy::WRITE_OFFER)
                        .unwrap_or_else(|_| NativeDeadline::expired()),
                );
                if permit.is_none() {
                    self.write_slots_waiting |= 1 << index;
                    break;
                }
                offered_here = true;
            }
            if !self.outbox.authorize_send(&event_id, index, now) {
                if offered_here {
                    if let Some(permit) = &permit {
                        permit.revoke_before_start();
                    }
                }
                continue;
            }
            if offered_here && !permit.as_ref().is_some_and(super::hub::WritePermit::arm) {
                continue;
            }
            let asynchronous = lane.asynchronous();
            if let Some(permit) = &permit {
                self.write_permits.insert((event_id, index), permit.clone());
            }
            let result = match permit {
                Some(permit) => lane.publish_authorized(&event, permit, deadline),
                None => lane.publish(&event, deadline),
            };
            if !asynchronous && !matches!(result, Err(LaneError::Link(error)) if error.is_local()) {
                // Synchronous return is the actual flush boundary. A broken
                // write may be partial, so it still records an unknown attempt.
                let _ = self.outbox.sent(&event_id, index, now);
                if self.write_permits.contains_key(&(event_id, index)) {
                    self.writes_observed.insert((event_id, index));
                }
                observation::emit_protocol(
                    &station.url,
                    lane.connection_id(),
                    RelayAction::PublicationAttempted,
                    None,
                    || {
                        self.outbox
                            .row(&event_id)
                            .map(|row| publication_observation(row, index))
                            .unwrap_or_default()
                    },
                );
            }
            if let Err(error) = result {
                self.fault(index, error, now);
                return;
            }
        }
        // Waiting for a scoped grant or actor offer must not create a hot loop.
        progress.budget_exhausted |= !self.require_write_permits
            && !self.stations[index]
                .lane
                .as_ref()
                .is_some_and(Lane::asynchronous)
            && self.outbox.send_capacity_available()
            && self.outbox.due(index, now).is_ok_and(|due| !due.is_empty());
    }

    /// Classify a lane failure and decide whether the relay is worth retrying.
    fn record_failure(&mut self, index: usize, diagnostic: LinkDiagnostic, now: u64) {
        self.stations[index].diagnostics.last_failure = Some(diagnostic);
        self.stations[index].diagnostics.last_failure_unix = Some(now);
    }

    fn timeout(&mut self, index: usize, phase: LinkPhase, now: u64) {
        self.fault(index, LaneError::Link(LinkError::Broken), now);
        self.record_failure(
            index,
            LinkDiagnostic {
                phase,
                kind: LinkFailureKind::Timeout,
            },
            now,
        );
    }

    fn fault(&mut self, index: usize, error: LaneError, now: u64) {
        self.stations[index].invalidate_observation();
        if self.ingress_sealed
            && self.stations[index]
                .lane
                .as_ref()
                .is_some_and(|lane| !lane.ingress_drained())
        {
            self.ingress_failed = true;
        }
        for ((_, route), permit) in &self.write_permits {
            if *route == index {
                permit.revoke_before_start();
            }
        }
        self.observe_publication_writes(index, now, true);
        let diagnostic = self.stations[index]
            .lane
            .as_ref()
            .and_then(Lane::diagnostic)
            .unwrap_or_else(|| match error {
                LaneError::Link(error) => LinkFailure::from(error).diagnostic,
                LaneError::Refused => LinkDiagnostic {
                    phase: LinkPhase::Authentication,
                    kind: LinkFailureKind::Refused,
                },
                LaneError::Auth(_) | LaneError::NotOpen => LinkDiagnostic {
                    phase: LinkPhase::Authentication,
                    kind: LinkFailureKind::Failed,
                },
            });
        let local = matches!(error, LaneError::Link(error) if error.is_local());
        if !local {
            self.record_failure(index, diagnostic, now);
        }
        self.stations[index].local_deferred = local;
        self.stations[index].diagnostics.connected_at_unix = None;
        self.stations[index].lane = None;
        self.stations[index].standing = None;
        self.stations[index].history = None;
        self.stations[index].current = None;
        self.stations[index]
            .incremental
            .interrupted(None, now, false);
        self.outbox.connection_lost(index, now);
        match error {
            // The relay answered, and its answer was no. Reconnecting to be
            // refused again spends a device's battery to learn nothing, and
            // hides the real problem behind a retry loop.
            LaneError::Refused => {
                self.stations[index].disowned = true;
                self.outbox.block_relay(index, Rejection::Other);
            }
            LaneError::Link(error) if error.is_local() => {
                self.stations[index].reconnect_at = now.saturating_add(1);
            }
            _ => self.back_off(index, now),
        }
    }

    /// Notice a relay that answered and refused this courier.
    ///
    /// Checked from the phase rather than from an error, because the error
    /// never arrives: `LaneError::Refused` is produced only by `request`, and
    /// the courier ignores that result — a refused lane simply goes quiet, and
    /// a quiet lane is what a healthy idle table looks like.
    ///
    /// Deliberately NOT folded into `fault`. The obvious widening there would
    /// match `LaneError::Link(LinkError::Refused)`, and that variant also
    /// carries a frame-limit refusal — one oversized wrap from one member would
    /// then permanently disown every relay for everybody, turning a recoverable
    /// reconnect into a table that has abandoned its own relay list.
    fn notice_refusal(&mut self, index: usize, now: u64) {
        if self.stations[index]
            .lane
            .as_ref()
            .is_some_and(|lane| lane.phase() == AuthPhase::Refused)
        {
            if self.stations[index]
                .lane
                .as_ref()
                .and_then(Lane::auth_rejection)
                .is_some_and(Rejection::retryable)
            {
                self.fault(index, LaneError::Link(LinkError::Broken), now);
                return;
            }
            self.record_failure(
                index,
                LinkDiagnostic {
                    phase: LinkPhase::Authentication,
                    kind: LinkFailureKind::Refused,
                },
                now,
            );
            self.stations[index].disowned = true;
            let reason = self.stations[index]
                .lane
                .as_ref()
                .and_then(Lane::auth_rejection)
                .unwrap_or(Rejection::Other);
            self.outbox.block_relay(index, reason);
            self.stations[index].lane = None;
            self.stations[index].standing = None;
            self.stations[index].history = None;
            self.stations[index].current = None;
            self.stations[index]
                .incremental
                .interrupted(None, now, false);
        }
    }

    fn back_off(&mut self, index: usize, now: u64) {
        let station = &mut self.stations[index];
        station.failures = station.failures.saturating_add(1);
        let wait = RECONNECT_BASE_SECONDS
            .saturating_mul(1_u64 << station.failures.min(8))
            .min(RECONNECT_CEILING_SECONDS);
        station.reconnect_at = now.saturating_add(wait);
    }

    /// Everything still owed to some relay.
    ///
    /// The durable copy is the store's: `Progress` is delivered exactly once,
    /// so a device that crashes between a pump and its own commit would
    /// otherwise lose the fact that a wrap is still owed. On start the caller
    /// re-seeds this from the store — see `table::pump::reseed_outbox_at`.
    #[must_use]
    pub fn outbox(&self) -> &Outbox {
        &self.outbox
    }

    /// Whether a relay answered and refused this courier outright.
    #[must_use]
    pub fn disowned_relays(&self) -> Vec<&str> {
        self.stations
            .iter()
            .filter(|station| station.disowned)
            .map(|station| station.url.as_str())
            .collect()
    }
}

fn mint_id(entropy: &mut impl Entropy) -> Option<SubscriptionId> {
    let mut random = [0_u8; 16];
    entropy.fill(&mut random)?;
    Some(SubscriptionId::from_random(random))
}

fn publication_observation(row: &super::outbox::Row, relay: usize) -> ProtocolObservation {
    let (subject_id, generation) = match row.purpose {
        PublicationPurpose::Original => (None, None),
        PublicationPurpose::Maintenance {
            logical_id,
            generation,
            ..
        } => (Some(super::event::lower_hex(&logical_id)), Some(generation)),
    };
    let (retry_at_unix, failures) = match row.attempt_state(relay) {
        Some(PublicationState::Pending {
            not_before,
            failures,
            ..
        }) => (Some(not_before), Some(failures)),
        Some(PublicationState::InFlight { failures, .. }) => (None, Some(failures)),
        _ => (None, None),
    };
    ProtocolObservation {
        event_id: Some(super::event::lower_hex(&row.event_id)),
        txid: row.observed_txid.map(|txid| txid.to_string()),
        subject_id,
        generation,
        delivery: Some(row.delivery_observation()),
        retry_at_unix,
        failures,
        ..Default::default()
    }
}

#[cfg(test)]
#[path = "courier_async_tests.rs"]
mod async_tests;

impl<L: RelayLink> Courier<crate::addressing::TableStream, L> {
    pub(crate) fn enable_tally_index(&mut self) {
        self.addressing.enable_tally_index();
    }
    /// The table stream this courier admits events by.
    #[cfg(test)]
    pub(crate) fn addressing(&self) -> &crate::addressing::TableStream {
        &self.addressing
    }
}
