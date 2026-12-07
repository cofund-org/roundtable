//! Getting a wrap to every relay, and knowing when it has arrived.
//!
//! # Published means acknowledged, by every relay
//!
//! A write that left the device is not a publish. A relay may take the bytes
//! and drop them, or take them and refuse them, and either way the socket is
//! perfectly healthy. So a row is published only when every relay in the
//! table's list has said so, and until then the row keeps its place.
//!
//! # The silence case
//!
//! A relay that accepts the frame and simply never answers is the one that
//! needs saying out loud. Its bit stays clear forever, the row never
//! converges, and nothing above can tell that from a relay being slow — the
//! wrap is never published, the user is never told, and there is no error
//! anywhere. So an unanswered attempt expires and the row returns to pending
//! with a longer wait and a count of how many times this has happened. Slowness
//! costs a retry; silence eventually becomes visible.
//!
//! # The bytes are never rebuilt
//!
//! A wrap must republish byte-identically after a restart. Its identifier is a
//! hash of its own contents, so a rebuilt wrap is a *different* wrap: the relay
//! stores a second copy, the table sees two, and the outbox waits for an
//! acknowledgement that names something nobody sent. Rows carry the exact bytes
//! and hand them back unchanged.

use std::collections::{BTreeMap, BTreeSet};

/// Why exact event bytes are retained. Maintenance may expire; original
/// formation and signing obligations may only complete through real receipts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublicationPurpose {
    /// An original formation/spending obligation or explicit diagnostic send.
    Original,
    /// A replaceable automatic copy of an archived signed artifact.
    Maintenance {
        /// Identifier of the original authenticated seal.
        logical_id: [u8; 32],
        /// Durable generation counter for this artifact.
        generation: u64,
        /// Absolute generation retirement deadline.
        expires_at: u64,
    },
}

/// A possible maintenance write. The owner must reserve this exact encoded
/// byte charge durably before granting its one-shot send permission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MaintenanceSend {
    /// Exact persisted envelope identifier.
    pub event_id: [u8; 32],
    /// Immutable relay-list index.
    pub relay: u8,
    /// Encoded Nostr EVENT application message bytes, excluding TLS framing.
    pub encoded_bytes: usize,
    /// No failed attempt is recorded for this generation/target.
    pub first_attempt: bool,
    /// The lane can currently accept normal writes.
    pub usable: bool,
}

/// A bounded NIP-01/NIP-42 refusal category. Relay prose is never retained.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rejection {
    /// A fresh connection authentication is required.
    AuthRequired,
    /// The relay requests a slower publication rate.
    RateLimited,
    /// The relay reports a temporary internal error.
    Transient,
    /// The authenticated author is not permitted to publish.
    Restricted,
    /// The event failed the relay's validation.
    Invalid,
    /// The relay explicitly blocks this publication.
    Blocked,
    /// No recognized machine prefix was supplied; do not guess retryability.
    Other,
}

impl Rejection {
    /// Stable storage spelling; not an operator-provided string.
    pub const fn code(self) -> &'static str {
        match self {
            Self::AuthRequired => "auth-required",
            Self::RateLimited => "rate-limited",
            Self::Transient => "error",
            Self::Restricted => "restricted",
            Self::Invalid => "invalid",
            Self::Blocked => "blocked",
            Self::Other => "other",
        }
    }

    /// Decode a stored, bounded machine code.
    pub fn from_code(code: &str) -> Option<Self> {
        Some(match code {
            "auth-required" => Self::AuthRequired,
            // Damus reports the same temporary write throttle as
            // `banned: too many rate-limit violations`. Keep the wire-specific
            // spelling out of the protocol state and use the retryable class.
            "rate-limited" | "banned" => Self::RateLimited,
            "error" => Self::Transient,
            "restricted" => Self::Restricted,
            "invalid" => Self::Invalid,
            "blocked" => Self::Blocked,
            "other" => Self::Other,
            _ => return None,
        })
    }

    /// Whether an unchanged publication may succeed on an automatic retry.
    pub const fn retryable(self) -> bool {
        matches!(
            self,
            Self::AuthRequired | Self::RateLimited | Self::Transient
        )
    }
}

/// Durable state of one exact event's attempt on one relay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublicationState {
    /// Owed work waiting for its bounded retry delay.
    Pending {
        /// Earliest automatic retry, in Unix seconds.
        not_before: u64,
        /// Consecutive failed attempts.
        failures: u32,
        /// Last bounded refusal, absent for silence or a new event.
        reason: Option<Rejection>,
    },
    /// The exact bytes were sent but no receipt has arrived.
    InFlight {
        /// Time written to the socket, in Unix seconds.
        sent_at: u64,
        /// Previous failed attempts.
        failures: u32,
    },
    /// An unchanged publication requires operator intervention.
    Blocked {
        /// The bounded reason, never the relay's prose.
        reason: Rejection,
    },
    /// This relay acknowledged the event.
    Acknowledged,
}

/// One attempt transition to commit alongside acknowledgements and arrivals.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublicationUpdate {
    /// The identifier of the exact persisted event bytes.
    pub event_id: [u8; 32],
    /// Index in the immutable ordered relay list.
    pub relay: u8,
    /// The newest state of that event's attempt.
    pub state: PublicationState,
}

/// Counts are (event, relay) attempts, not distinct events or connections.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WorkSnapshot {
    /// Attempts that are queued, awaiting acknowledgement or scheduled to retry.
    pub pending_publications: usize,
    /// Attempts that cannot automatically retry unchanged.
    pub blocked_publications: usize,
    /// Passive automatic attempts; never original spending obligations.
    pub pending_maintenance: usize,
    /// Passive attempts refused by their target relay.
    pub blocked_maintenance: usize,
    /// Relay history windows known to be incomplete and too narrow to split.
    /// Diagnostic only: retrying them continuously cannot recover missing data.
    pub unresolved_history: usize,
    /// Earliest useful service time, in Unix seconds.
    pub next_wakeup_unix: Option<u64>,
}

fn retry_at(now: u64, failures: u32) -> u64 {
    now.saturating_add(
        BACKOFF_BASE_SECONDS
            .saturating_mul(1_u64 << failures.min(8))
            .min(BACKOFF_CEILING_SECONDS),
    )
}

/// Longest an attempt may go unanswered before it is retried.
///
/// Chosen to be longer than a slow relay's round trip and far shorter than a
/// person's patience.
pub const ATTEMPT_TIMEOUT_SECONDS: u64 = 30;

/// How long to wait before retrying, doubling per failure to a ceiling.
const BACKOFF_BASE_SECONDS: u64 = 2;
const BACKOFF_CEILING_SECONDS: u64 = 300;

/// Largest number of relays one table may use.
///
/// The acknowledgement set is a bitmask, and a bitmask is what makes "every
/// relay has taken it" a single comparison that cannot be got subtly wrong.
pub const MAX_RELAYS: usize = 8;

// Every relay's bit fits one `u8` route mask (T4). Raising the limit past eight
// fails here, at compile time, instead of in a shift at run time.
const _: () = assert!(MAX_RELAYS <= u8::BITS as usize);

/// The route mask naming the first `relays` relays. A count past the mask's
/// width names every bit rather than overflowing a shift.
pub(crate) const fn route_mask(relays: usize) -> u8 {
    if relays >= u8::BITS as usize {
        u8::MAX
    } else {
        (1u8 << relays) - 1
    }
}

/// Maximum table-plane envelopes held by a courier; remaining work stays durable.
pub const PROPOSAL_RESIDENT_LIMIT: usize = 64;
/// Exact envelope bytes retained by the table-plane courier.
pub const PROPOSAL_RESIDENT_BYTES: usize = 4 * 1024 * 1024;
/// Unanswered actual table-plane sends across every relay.
pub const PROPOSAL_IN_FLIGHT_LIMIT: usize = 8;

/// What a relay has done with one row.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Attempt {
    /// Never sent, or sent and since expired.
    Pending {
        not_before: u64,
        failures: u32,
        reason: Option<Rejection>,
    },
    /// Sent, awaiting an acknowledgement.
    InFlight { sent_at: u64, failures: u32 },
    /// The relay acknowledged it.
    Done,
    /// The relay refused it, and will refuse it again.
    ///
    /// Distinguished from silence because a retry is pointless: the relay
    /// answered, and its answer was no.
    Refused(Rejection),
}

/// One wrap on its way to every relay.
#[derive(Clone, Debug)]
pub struct Row {
    /// The event identifier, which is what a relay's acknowledgement names.
    pub event_id: [u8; 32],
    /// The exact bytes, never re-encoded.
    pub event: Vec<u8>,
    /// Original obligation or bounded automatic generation.
    pub purpose: PublicationPurpose,
    /// Diagnostic subject supplied by the durable owner. Never used for delivery.
    pub(crate) observed_txid: Option<bitcoin::Txid>,
    attempts: Vec<Attempt>,
    /// When it was queued, relative to the other rows. Sends go oldest first.
    sequence: u64,
}

impl Row {
    pub(crate) fn delivery_observation(&self) -> super::observation::DeliveryObservation {
        let accepted = self
            .attempts
            .iter()
            .filter(|attempt| **attempt == Attempt::Done)
            .count() as u8;
        let refused = self
            .attempts
            .iter()
            .filter(|attempt| matches!(attempt, Attempt::Refused(_)))
            .count() as u8;
        let total = self.attempts.len() as u8;
        super::observation::DeliveryObservation {
            accepted,
            refused,
            pending: total - accepted - refused,
            total,
            all_accepted: self.is_published(),
        }
    }

    pub(crate) fn attempt_state(&self, relay: usize) -> Option<PublicationState> {
        self.attempts.get(relay).copied().map(state_of)
    }

    /// The relays that have acknowledged this row, as a bitmask.
    ///
    /// This is the field the caller persists, so a restart resumes rather than
    /// republishing to relays that already have it.
    #[must_use]
    pub fn acknowledged_mask(&self) -> u8 {
        self.attempts
            .iter()
            .enumerate()
            .filter(|(_, attempt)| **attempt == Attempt::Done)
            .fold(0, |mask, (index, _)| mask | (1 << index))
    }

    /// Whether every relay has taken it.
    #[must_use]
    pub fn is_published(&self) -> bool {
        self.attempts
            .iter()
            .all(|attempt| *attempt == Attempt::Done)
    }
}

/// Why an outbox operation could not be performed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutboxError {
    /// No row has that event identifier.
    UnknownRow,
    /// That relay is not in this table's list.
    UnknownRelay,
    /// The table's relay list is empty or larger than the mask allows.
    BadRelayList,
}

/// Every wrap this device still owes to a relay.
#[derive(Debug)]
pub struct Outbox {
    relays: usize,
    proposal_window: bool,
    rows: BTreeMap<[u8; 32], Row>,
    /// The next row's queue position.
    sequence: u64,
    updates: BTreeMap<([u8; 32], u8), PublicationState>,
    /// Never restored from storage. A crash consumes unused durable credits.
    grants: BTreeSet<([u8; 32], usize)>,
}

impl Clone for Outbox {
    fn clone(&self) -> Self {
        Self {
            relays: self.relays,
            proposal_window: self.proposal_window,
            rows: self.rows.clone(),
            sequence: self.sequence,
            updates: self.updates.clone(),
            // Copying a queue never duplicates authority to spend a durable
            // byte reservation. The owner may reserve another attempt later.
            grants: BTreeSet::new(),
        }
    }
}

impl Outbox {
    /// An outbox for a table using `relays` relays.
    ///
    /// # Errors
    ///
    /// If the list is empty or wider than the acknowledgement mask.
    pub fn new(relays: usize) -> Result<Self, OutboxError> {
        if relays == 0 || relays > MAX_RELAYS {
            return Err(OutboxError::BadRelayList);
        }
        Ok(Self {
            relays,
            proposal_window: false,
            rows: BTreeMap::new(),
            sequence: 0,
            updates: BTreeMap::new(),
            grants: BTreeSet::new(),
        })
    }

    /// Enable bounded residency for a table courier before admitting its work.
    pub(crate) fn enable_proposal_window(&mut self) {
        self.proposal_window = true;
    }

    pub(crate) fn has_proposal_window(&self) -> bool {
        self.proposal_window
    }

    pub(crate) fn send_capacity_available(&self) -> bool {
        !self.proposal_window || self.in_flight() < PROPOSAL_IN_FLIGHT_LIMIT
    }

    fn in_flight(&self) -> usize {
        self.rows
            .values()
            .flat_map(|row| &row.attempts)
            .filter(|attempt| matches!(attempt, Attempt::InFlight { .. }))
            .count()
    }

    /// Defer unsent cache work before F3 so subsequent pages get a fair turn.
    /// This changes no failed-attempt count and spends no network authority.
    #[cfg(test)]
    pub(crate) fn defer_dormant(&mut self, now: u64, relay_wakes: &[u64]) {
        self.defer_dormant_except(now, relay_wakes, 0);
    }
    /// Local writer admission is retried by the caller's bounded loop, outside
    /// its state lock. Other dormant routes retain their normal retry cadence.
    pub(crate) fn defer_dormant_except(&mut self, now: u64, relay_wakes: &[u64], local_waits: u8) {
        if !self.proposal_window {
            return;
        }
        for row in self.rows.values_mut() {
            if row
                .attempts
                .iter()
                .any(|attempt| matches!(attempt, Attempt::InFlight { .. }))
            {
                continue;
            }
            for (relay, attempt) in row.attempts.iter_mut().enumerate() {
                if local_waits & (1 << relay) != 0 {
                    continue;
                }
                if let Attempt::Pending { not_before, .. } = attempt {
                    if *not_before <= now {
                        *not_before = now.saturating_add(1).max(relay_wakes[relay]);
                        self.updates
                            .insert((row.event_id, relay as u8), state_of(*attempt));
                    }
                }
            }
        }
    }

    /// Evict only cache entries whose transitions the owner has committed at F3.
    /// Outstanding socket receipts retain their row until ACK or timeout.
    #[cfg(test)]
    pub(crate) fn release_committed_dormant(&mut self) {
        self.release_committed_dormant_except(&std::collections::BTreeSet::new());
    }

    pub(crate) fn release_committed_dormant_except(
        &mut self,
        queued: &std::collections::BTreeSet<[u8; 32]>,
    ) {
        if !self.proposal_window {
            return;
        }
        let dormant: Vec<_> = self
            .rows
            .values()
            .filter(|row| {
                !queued.contains(&row.event_id)
                    && !row
                        .attempts
                        .iter()
                        .any(|attempt| matches!(attempt, Attempt::InFlight { .. }))
                    && !self.updates.keys().any(|(id, _)| *id == row.event_id)
            })
            .map(|row| row.event_id)
            .collect();
        for id in dormant {
            self.rows.remove(&id);
            self.grants.retain(|(event_id, _)| *event_id != id);
        }
    }

    /// Add a wrap, taking ownership of its bytes.
    ///
    /// `acknowledged` seeds the mask from storage, so a restart does not
    /// republish to relays that already answered. Re-adding an identifier the
    /// outbox already holds is ignored rather than treated as new: the bytes
    /// would be identical by definition, and resetting its attempts would
    /// restart a backoff that exists for a reason.
    pub fn enqueue(&mut self, event_id: [u8; 32], event: Vec<u8>, acknowledged: u8) {
        self.enqueue_with_purpose(event_id, event, acknowledged, PublicationPurpose::Original);
    }

    /// Restore exact bytes and their durable purpose without granting writes.
    pub fn enqueue_with_purpose(
        &mut self,
        event_id: [u8; 32],
        event: Vec<u8>,
        acknowledged: u8,
        purpose: PublicationPurpose,
    ) {
        if self.proposal_window
            && !self.rows.contains_key(&event_id)
            && (self.rows.len() >= PROPOSAL_RESIDENT_LIMIT
                || event.len() > 65_536
                || self
                    .rows
                    .values()
                    .map(|row| row.event.len())
                    .sum::<usize>()
                    .saturating_add(event.len())
                    > PROPOSAL_RESIDENT_BYTES)
        {
            // The owner committed these exact bytes before requesting residency.
            // Refusing a cache slot never acknowledges or removes durable work.
            return;
        }
        let relays = self.relays;
        let sequence = self.sequence;
        if !self.rows.contains_key(&event_id) {
            self.sequence += 1;
        }
        self.rows.entry(event_id).or_insert_with(|| Row {
            event_id,
            event,
            purpose,
            observed_txid: None,
            sequence,
            attempts: (0..relays)
                .map(|index| {
                    if acknowledged & (1 << index) != 0 {
                        Attempt::Done
                    } else {
                        Attempt::Pending {
                            not_before: 0,
                            failures: 0,
                            reason: None,
                        }
                    }
                })
                .collect(),
        });
    }

    pub(crate) fn observe_txid(&mut self, event_id: &[u8; 32], txid: bitcoin::Txid) {
        if let Some(row) = self.rows.get_mut(event_id) {
            row.observed_txid = Some(txid);
        }
    }

    /// Rows this relay should be sent now: a payment's messages, then other
    /// originals, then maintenance, each oldest first.
    ///
    /// # Errors
    ///
    /// If the relay is not in the table's list.
    pub fn due(&self, relay: usize, now: u64) -> Result<Vec<&Row>, OutboxError> {
        if relay >= self.relays {
            return Err(OutboxError::UnknownRelay);
        }
        let mut due: Vec<_> = self
            .rows
            .values()
            .filter(|row| {
                matches!(row.attempts[relay], Attempt::Pending { not_before, .. } if not_before <= now)
                    && match row.purpose {
                        PublicationPurpose::Original => true,
                        PublicationPurpose::Maintenance { expires_at, .. } => {
                            now < expires_at && self.grants.contains(&(row.event_id, relay))
                        }
                    }
            })
            .collect();
        // A payment's own messages first, then other originals (installation
        // announcements and nonce windows), then maintenance; oldest first
        // within each.
        due.sort_by_key(|row| {
            let class = match (row.purpose, row.observed_txid) {
                (PublicationPurpose::Original, Some(_)) => 0,
                (PublicationPurpose::Original, None) => 1,
                (PublicationPurpose::Maintenance { .. }, _) => 2,
            };
            (class, row.sequence)
        });
        Ok(due)
    }

    /// Possible automatic attempts, including ungranted ones. First attempts
    /// sort ahead of retries; the courier adds live connection information.
    pub fn maintenance_candidates(&self, now: u64) -> Vec<MaintenanceSend> {
        let mut candidates = Vec::new();
        for row in self.rows.values() {
            let PublicationPurpose::Maintenance { expires_at, .. } = row.purpose else {
                continue;
            };
            if now >= expires_at {
                continue;
            }
            for (relay, attempt) in row.attempts.iter().enumerate() {
                if let Attempt::Pending {
                    not_before,
                    failures,
                    ..
                } = attempt
                {
                    if *not_before <= now && !self.grants.contains(&(row.event_id, relay)) {
                        candidates.push(MaintenanceSend {
                            event_id: row.event_id,
                            relay: relay as u8,
                            encoded_bytes: super::grammar::build_event(&row.event).len(),
                            first_attempt: *failures == 0,
                            usable: false,
                        });
                    }
                }
            }
        }
        candidates.sort_by_key(|candidate| !candidate.first_attempt);
        candidates
    }

    /// One durable reservation authorizes at most one actual write attempt.
    pub fn grant_maintenance_send(
        &mut self,
        event_id: [u8; 32],
        relay: usize,
    ) -> Result<(), OutboxError> {
        if relay >= self.relays {
            return Err(OutboxError::UnknownRelay);
        }
        let row = self.rows.get(&event_id).ok_or(OutboxError::UnknownRow)?;
        if matches!(row.purpose, PublicationPurpose::Maintenance { .. }) {
            self.grants.insert((event_id, relay));
        }
        Ok(())
    }

    /// Consume before I/O, including a write that fails partway through.
    pub(crate) fn authorize_send(&mut self, event_id: &[u8; 32], relay: usize, now: u64) -> bool {
        if self.proposal_window && self.in_flight() >= PROPOSAL_IN_FLIGHT_LIMIT {
            return false;
        }
        match self.rows.get(event_id).map(|row| row.purpose) {
            Some(PublicationPurpose::Original) => true,
            Some(PublicationPurpose::Maintenance { expires_at, .. }) => {
                now < expires_at && self.grants.remove(&(*event_id, relay))
            }
            None => false,
        }
    }

    /// The owner has durably suppressed a proposal obligation. This is not a
    /// relay acknowledgement and does not touch retained original artifacts.
    pub(crate) fn retire_proposal(&mut self, event_id: &[u8; 32]) -> bool {
        if !self.rows.contains_key(event_id) {
            return false;
        }
        self.rows.remove(event_id);
        self.updates.retain(|(id, _), _| id != event_id);
        self.grants.retain(|(id, _)| id != event_id);
        true
    }

    /// Drop only a generation whose retirement the owner already committed.
    /// Expiry is not an acknowledgement, and cannot retire original work.
    pub fn retire_maintenance(&mut self, event_id: &[u8; 32]) -> bool {
        if !self
            .rows
            .get(event_id)
            .is_some_and(|row| matches!(row.purpose, PublicationPurpose::Maintenance { .. }))
        {
            return false;
        }
        self.rows.remove(event_id);
        self.updates.retain(|(id, _), _| id != event_id);
        self.grants.retain(|(id, _)| id != event_id);
        true
    }

    /// Apply a relay-wide gate already committed by the owner. A new artifact
    /// or pending generation cannot evade throttling by changing its event ID.
    /// Positive receipts and original obligations are never changed.
    pub fn apply_maintenance_gate(
        &mut self,
        relay: usize,
        state: PublicationState,
    ) -> Result<(), OutboxError> {
        if relay >= self.relays {
            return Err(OutboxError::UnknownRelay);
        }
        if !matches!(
            state,
            PublicationState::Pending { .. } | PublicationState::Blocked { .. }
        ) {
            return Ok(());
        }
        for row in self
            .rows
            .values_mut()
            .filter(|row| matches!(row.purpose, PublicationPurpose::Maintenance { .. }))
        {
            let attempt = &mut row.attempts[relay];
            if matches!(*attempt, Attempt::Done | Attempt::Refused(_)) {
                continue;
            }
            self.grants.remove(&(row.event_id, relay));
            match state {
                PublicationState::Blocked { reason } => *attempt = Attempt::Refused(reason),
                PublicationState::Pending {
                    not_before,
                    failures,
                    reason,
                } => {
                    let (old_at, old_failures, old_reason) = match *attempt {
                        Attempt::Pending {
                            not_before,
                            failures,
                            reason,
                        } => (not_before, failures, reason),
                        Attempt::InFlight { sent_at, failures } => (sent_at, failures, None),
                        _ => unreachable!("terminal attempts were preserved"),
                    };
                    *attempt = Attempt::Pending {
                        not_before: not_before.max(old_at),
                        failures: failures.max(old_failures),
                        reason: reason.or(old_reason),
                    };
                }
                _ => unreachable!("only pending/refusal gates apply"),
            }
        }
        Ok(())
    }

    /// Record that a row was written to a relay.
    ///
    /// # Errors
    ///
    /// If the row or the relay is unknown.
    pub fn sent(&mut self, event_id: &[u8; 32], relay: usize, now: u64) -> Result<(), OutboxError> {
        let attempt = self.attempt_mut(event_id, relay)?;
        let failures = match attempt {
            Attempt::Pending { failures, .. } => *failures,
            _ => return Ok(()),
        };
        *attempt = Attempt::InFlight {
            sent_at: now,
            failures,
        };
        self.record_update(*event_id, relay);
        Ok(())
    }

    /// Record a relay's verdict.
    ///
    /// # Errors
    ///
    /// If the row or the relay is unknown.
    pub fn acknowledged(
        &mut self,
        event_id: &[u8; 32],
        relay: usize,
        accepted: bool,
    ) -> Result<(), OutboxError> {
        self.acknowledged_with_reason(event_id, relay, accepted, None, 0)
    }

    /// Retry only classified transient refusals, preserving the exact bytes.
    pub fn acknowledged_with_reason(
        &mut self,
        event_id: &[u8; 32],
        relay: usize,
        accepted: bool,
        reason: Option<Rejection>,
        now: u64,
    ) -> Result<(), OutboxError> {
        let attempt = self.attempt_mut(event_id, relay)?;
        // An answer is an answer whether or not this outbox was still waiting
        // for it: a relay may acknowledge after the attempt expired, and
        // ignoring that would republish something it already holds.
        // A negative or duplicate late answer must not erase a positive receipt.
        if *attempt == Attempt::Done || (!accepted && matches!(attempt, Attempt::Refused(_))) {
            return Ok(());
        }
        *attempt = if accepted {
            Attempt::Done
        } else {
            let reason = reason.unwrap_or(Rejection::Other);
            if reason.retryable() {
                let failures = match *attempt {
                    Attempt::Pending { failures, .. } | Attempt::InFlight { failures, .. } => {
                        failures
                    }
                    _ => 0,
                }
                .saturating_add(1);
                Attempt::Pending {
                    not_before: retry_at(now, failures),
                    failures,
                    reason: Some(reason),
                }
            } else {
                Attempt::Refused(reason)
            }
        };
        self.record_update(*event_id, relay);
        Ok(())
    }

    /// Expire attempts that were never answered, and report how many.
    ///
    /// This is what makes a silently-dropping relay eventually distinguishable
    /// from a slow one. Without it a row stays in flight forever and the wrap
    /// is never published, with nothing reporting a failure.
    pub fn expire(&mut self, now: u64) -> usize {
        (0..self.relays)
            .map(|relay| self.expire_relay(relay, now))
            .sum()
    }

    /// Missing maintenance receipts should not tear down useful reads or
    /// original publications on the same connection.
    pub(crate) fn original_timed_out(&self, relay: usize, now: u64) -> bool {
        self.rows.values().any(|row| {
            matches!(row.purpose, PublicationPurpose::Original)
                && matches!(row.attempts.get(relay), Some(Attempt::InFlight { sent_at, .. })
                if now.saturating_sub(*sent_at) >= ATTEMPT_TIMEOUT_SECONDS)
        })
    }

    /// Expire only the relay whose queued receipts have just been processed.
    pub(crate) fn expire_relay(&mut self, relay: usize, now: u64) -> usize {
        let mut expired = 0;
        for row in self.rows.values_mut() {
            if let Some(attempt) = row.attempts.get_mut(relay) {
                let Attempt::InFlight { sent_at, failures } = *attempt else {
                    continue;
                };
                if now.saturating_sub(sent_at) < ATTEMPT_TIMEOUT_SECONDS {
                    continue;
                }
                let failures = failures.saturating_add(1);
                *attempt = Attempt::Pending {
                    not_before: retry_at(now, failures),
                    failures,
                    reason: None,
                };
                self.updates
                    .insert((row.event_id, relay as u8), state_of(*attempt));
                expired += 1;
            }
        }
        expired
    }

    /// An acknowledgement cannot arrive on a socket that no longer exists.
    /// Keep delayed retries and refusals intact; only requeue attempts that
    /// belonged to the lost connection, without rebuilding their exact bytes.
    pub(crate) fn connection_lost(&mut self, relay: usize, now: u64) {
        for row in self.rows.values_mut() {
            let Some(attempt) = row.attempts.get_mut(relay) else {
                continue;
            };
            if let Attempt::InFlight { failures, .. } = *attempt {
                let maintenance = matches!(row.purpose, PublicationPurpose::Maintenance { .. });
                let failures = if maintenance {
                    failures.saturating_add(1)
                } else {
                    failures
                };
                *attempt = Attempt::Pending {
                    not_before: if maintenance {
                        retry_at(now, failures)
                    } else {
                        now
                    },
                    failures,
                    reason: None,
                };
                self.updates
                    .insert((row.event_id, relay as u8), state_of(*attempt));
            }
        }
    }

    /// Drop every row every relay has taken.
    ///
    /// Returns their identifiers so the caller can delete the same rows from
    /// its own store in one transaction.
    pub fn take_published(&mut self) -> Vec<[u8; 32]> {
        let published: Vec<[u8; 32]> = self
            .rows
            .values()
            .filter(|row| row.is_published())
            .map(|row| row.event_id)
            .collect();
        for event_id in &published {
            self.rows.remove(event_id);
            self.grants.retain(|(id, _)| id != event_id);
        }
        published
    }

    /// One row, if it is still held.
    #[must_use]
    pub fn row(&self, event_id: &[u8; 32]) -> Option<&Row> {
        self.rows.get(event_id)
    }

    /// Every row still owed to some relay.
    pub fn rows(&self) -> impl Iterator<Item = &Row> {
        self.rows.values()
    }

    /// How many rows are held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Whether nothing is owed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Apply a state already committed by the owner, after seeding its event.
    pub fn restore_publication(&mut self, update: PublicationUpdate) -> Result<(), OutboxError> {
        let attempt = self.attempt_mut(&update.event_id, usize::from(update.relay))?;
        if *attempt != Attempt::Done {
            *attempt = match update.state {
                PublicationState::Pending {
                    not_before,
                    failures,
                    reason,
                } => Attempt::Pending {
                    not_before,
                    failures,
                    reason,
                },
                // The former socket cannot return a receipt after reopen.
                // Retrying exact bytes is safe; keep explicit refusal delays.
                PublicationState::InFlight { sent_at, failures } => Attempt::Pending {
                    not_before: sent_at,
                    failures,
                    reason: None,
                },
                PublicationState::Blocked { reason } => Attempt::Refused(reason),
                PublicationState::Acknowledged => Attempt::Done,
            };
        }
        Ok(())
    }

    /// Consume transitions once; the caller commits these before accepting progress.
    pub fn take_updates(&mut self) -> Vec<PublicationUpdate> {
        core::mem::take(&mut self.updates)
            .into_iter()
            .map(|((event_id, relay), state)| PublicationUpdate {
                event_id,
                relay,
                state,
            })
            .collect()
    }

    /// Summarize all outstanding per-relay attempts and their timers.
    pub fn work(&self) -> WorkSnapshot {
        let mut work = WorkSnapshot::default();
        for row in self.rows.values() {
            let maintenance = matches!(row.purpose, PublicationPurpose::Maintenance { .. });
            for attempt in &row.attempts {
                let next = match *attempt {
                    Attempt::Pending { not_before, .. } => {
                        if maintenance {
                            work.pending_maintenance += 1;
                        } else {
                            work.pending_publications += 1;
                        }
                        Some(not_before)
                    }
                    Attempt::InFlight { sent_at, .. } => {
                        if maintenance {
                            work.pending_maintenance += 1;
                        } else {
                            work.pending_publications += 1;
                        }
                        Some(sent_at.saturating_add(ATTEMPT_TIMEOUT_SECONDS))
                    }
                    Attempt::Refused(_) => {
                        if maintenance {
                            work.blocked_maintenance += 1;
                        } else {
                            work.blocked_publications += 1;
                        }
                        None
                    }
                    Attempt::Done => None,
                };
                if let Some(at) = next {
                    work.next_wakeup_unix =
                        Some(work.next_wakeup_unix.map_or(at, |old| old.min(at)));
                }
            }
        }
        work
    }

    /// Earliest retry or acknowledgement timeout on one relay.
    pub fn next_attempt_at(&self, relay: usize) -> Option<u64> {
        self.rows
            .values()
            .filter_map(|row| match row.attempts.get(relay)? {
                Attempt::Pending { not_before, .. }
                    if matches!(row.purpose, PublicationPurpose::Original)
                        || self.grants.contains(&(row.event_id, relay)) =>
                {
                    Some(*not_before)
                }
                Attempt::InFlight { sent_at, .. } => {
                    Some(sent_at.saturating_add(ATTEMPT_TIMEOUT_SECONDS))
                }
                _ => None,
            })
            .min()
    }

    /// Stop outstanding attempts when this relay refuses the stream identity.
    pub fn block_relay(&mut self, relay: usize, reason: Rejection) {
        for row in self.rows.values_mut() {
            if let Some(attempt) = row.attempts.get_mut(relay) {
                if !matches!(attempt, Attempt::Done | Attempt::Refused(_)) {
                    *attempt = Attempt::Refused(reason);
                    self.updates
                        .insert((row.event_id, relay as u8), state_of(*attempt));
                }
            }
        }
    }

    fn record_update(&mut self, event_id: [u8; 32], relay: usize) {
        if let Some(attempt) = self
            .rows
            .get(&event_id)
            .and_then(|row| row.attempts.get(relay))
        {
            self.updates
                .insert((event_id, relay as u8), state_of(*attempt));
        }
    }

    fn attempt_mut(
        &mut self,
        event_id: &[u8; 32],
        relay: usize,
    ) -> Result<&mut Attempt, OutboxError> {
        if relay >= self.relays {
            return Err(OutboxError::UnknownRelay);
        }
        self.rows
            .get_mut(event_id)
            .map(|row| &mut row.attempts[relay])
            .ok_or(OutboxError::UnknownRow)
    }
}

fn state_of(attempt: Attempt) -> PublicationState {
    match attempt {
        Attempt::Pending {
            not_before,
            failures,
            reason,
        } => PublicationState::Pending {
            not_before,
            failures,
            reason,
        },
        Attempt::InFlight { sent_at, failures } => PublicationState::InFlight { sent_at, failures },
        Attempt::Refused(reason) => PublicationState::Blocked { reason },
        Attempt::Done => PublicationState::Acknowledged,
    }
}

#[cfg(test)]
mod maintenance_tests {
    use super::*;

    #[test]
    fn damus_ban_notice_is_a_retryable_rate_limit() {
        assert_eq!(Rejection::from_code("banned"), Some(Rejection::RateLimited));
        assert!(Rejection::RateLimited.retryable());
    }

    fn purpose() -> PublicationPurpose {
        PublicationPurpose::Maintenance {
            logical_id: [7; 32],
            generation: 1,
            expires_at: 1000,
        }
    }
    #[test]
    fn maintenance_requires_one_shot_per_relay_credit_and_originals_have_priority() {
        let mut outbox = Outbox::new(2).unwrap();
        outbox.enqueue_with_purpose([1; 32], b"{}".to_vec(), 0, purpose());
        outbox.enqueue([9; 32], b"original".to_vec(), 0);
        assert_eq!(
            outbox
                .due(0, 10)
                .unwrap()
                .iter()
                .map(|r| r.event_id)
                .collect::<Vec<_>>(),
            vec![[9; 32]]
        );
        assert!(!outbox.authorize_send(&[1; 32], 0, 10));
        let candidates = outbox.maintenance_candidates(10);
        assert_eq!(candidates.len(), 2);
        assert_eq!(
            candidates[0].encoded_bytes,
            super::super::grammar::build_event(b"{}").len()
        );
        outbox.grant_maintenance_send([1; 32], 0).unwrap();
        let due: Vec<_> = outbox
            .due(0, 10)
            .unwrap()
            .iter()
            .map(|r| r.event_id)
            .collect();
        assert_eq!(due, vec![[9; 32], [1; 32]]);
        assert!(!outbox.authorize_send(&[1; 32], 1, 10));
        assert!(outbox.authorize_send(&[1; 32], 0, 10));
        assert!(!outbox.authorize_send(&[1; 32], 0, 10));
        assert_eq!(outbox.work().pending_publications, 2);
        assert_eq!(outbox.work().pending_maintenance, 2);
    }
    #[test]
    fn retirement_never_acknowledges_or_removes_original_obligations() {
        let mut outbox = Outbox::new(2).unwrap();
        outbox.enqueue([9; 32], b"original".to_vec(), 0);
        outbox.enqueue_with_purpose([1; 32], b"{}".to_vec(), 0, purpose());
        outbox.grant_maintenance_send([1; 32], 0).unwrap();
        assert!(outbox.maintenance_candidates(1000).is_empty());
        assert!(!outbox.authorize_send(&[1; 32], 0, 1000));
        assert!(!outbox.retire_maintenance(&[9; 32]));
        assert!(outbox.retire_maintenance(&[1; 32]));
        assert!(outbox.take_published().is_empty());
        assert_eq!(outbox.row(&[9; 32]).unwrap().acknowledged_mask(), 0);
    }
    #[test]
    fn clone_and_failed_connection_cannot_reuse_a_reservation() {
        let mut outbox = Outbox::new(1).unwrap();
        outbox.enqueue_with_purpose([1; 32], b"{}".to_vec(), 0, purpose());
        outbox.grant_maintenance_send([1; 32], 0).unwrap();
        assert!(!outbox.clone().authorize_send(&[1; 32], 0, 10));
        assert!(outbox.authorize_send(&[1; 32], 0, 10));
        outbox.sent(&[1; 32], 0, 10).unwrap();
        outbox.connection_lost(0, 10);
        assert!(outbox.maintenance_candidates(10).is_empty());
        let candidates = outbox.maintenance_candidates(14);
        assert_eq!(candidates.len(), 1);
        assert!(!candidates[0].first_attempt);
        assert!(outbox.due(0, 14).unwrap().is_empty());
    }

    #[test]
    fn unreserved_maintenance_does_not_schedule_an_immediate_retry_wake() {
        let mut outbox = Outbox::new(1).unwrap();
        outbox.enqueue_with_purpose([1; 32], b"{}".to_vec(), 0, purpose());
        assert_eq!(outbox.next_attempt_at(0), None);
        outbox.grant_maintenance_send([1; 32], 0).unwrap();
        assert_eq!(outbox.next_attempt_at(0), Some(0));
        assert!(outbox.authorize_send(&[1; 32], 0, 10));
        outbox.sent(&[1; 32], 0, 10).unwrap();
        assert_eq!(outbox.next_attempt_at(0), Some(40));
        assert!(!outbox.original_timed_out(0, 40));
        assert_eq!(outbox.expire(40), 1);
        assert_eq!(outbox.next_attempt_at(0), None);
    }

    #[test]
    fn relay_gate_revokes_maintenance_grants_preserving_originals_receipts_and_stronger_state() {
        let mut outbox = Outbox::new(1).unwrap();
        outbox.enqueue([9; 32], b"original".to_vec(), 0);
        for id in [1, 2, 3] {
            outbox.enqueue_with_purpose([id; 32], b"{}".to_vec(), u8::from(id == 3), purpose());
        }
        outbox
            .restore_publication(PublicationUpdate {
                event_id: [2; 32],
                relay: 0,
                state: PublicationState::Pending {
                    not_before: 200,
                    failures: 3,
                    reason: Some(Rejection::Transient),
                },
            })
            .unwrap();
        outbox.grant_maintenance_send([1; 32], 0).unwrap();
        outbox
            .apply_maintenance_gate(
                0,
                PublicationState::Pending {
                    not_before: 100,
                    failures: 1,
                    reason: Some(Rejection::RateLimited),
                },
            )
            .unwrap();
        assert!(!outbox.authorize_send(&[1; 32], 0, 150));
        let ids: Vec<_> = outbox
            .maintenance_candidates(150)
            .iter()
            .map(|s| s.event_id)
            .collect();
        assert_eq!(ids, vec![[1; 32]]);
        assert_eq!(outbox.due(0, 10).unwrap()[0].event_id, [9; 32]);
        assert_eq!(outbox.row(&[3; 32]).unwrap().acknowledged_mask(), 1);
        outbox
            .apply_maintenance_gate(
                0,
                PublicationState::Blocked {
                    reason: Rejection::Restricted,
                },
            )
            .unwrap();
        outbox
            .apply_maintenance_gate(
                0,
                PublicationState::Pending {
                    not_before: 0,
                    failures: 0,
                    reason: None,
                },
            )
            .unwrap();
        assert!(outbox.maintenance_candidates(300).is_empty());
        assert_eq!(outbox.work().blocked_publications, 0);
        assert_eq!(outbox.work().blocked_maintenance, 2);
    }
}

#[cfg(test)]
mod proposal_window_tests {
    use super::*;

    /// T4: every allowed relay count has its exact mask, and no count, however
    /// large, overflows the shift. The old `(1u16 << n) - 1` panicked past 15.
    #[test]
    fn route_masks_are_exact_for_every_relay_count_and_never_overflow() {
        for relays in 0..=MAX_RELAYS {
            let mask = route_mask(relays);
            assert_eq!(mask.count_ones() as usize, relays);
            assert_eq!(u32::from(mask) + 1, 1 << relays);
        }
        for relays in [MAX_RELAYS + 1, 15, 16, 64, usize::MAX] {
            assert_eq!(route_mask(relays), u8::MAX);
        }
    }

    /// A payment's messages leave before announcements and nonce windows,
    /// and each class leaves in the order it was queued, not by identifier.
    #[test]
    fn a_payments_messages_are_sent_first_and_each_class_in_queue_order() {
        let mut outbox = Outbox::new(1).unwrap();
        outbox.enable_proposal_window();
        let txid = bitcoin::Txid::from_raw_hash(bitcoin::hashes::Hash::from_byte_array([1; 32]));
        // Queued as: window, payment, window, payment.
        for (id, payment) in [(9u8, false), (7, true), (3, false), (1, true)] {
            outbox.enqueue([id; 32], vec![id], 0);
            if payment {
                outbox.observe_txid(&[id; 32], txid);
            }
        }
        let order = outbox
            .due(0, 0)
            .unwrap()
            .iter()
            .map(|row| row.event_id[0])
            .collect::<Vec<_>>();
        assert_eq!(order, vec![7, 1, 9, 3]);
    }

    #[test]
    fn resident_byte_and_send_bounds_preserve_live_receipts_until_commit() {
        let mut outbox = Outbox::new(2).unwrap();
        outbox.enable_proposal_window();
        for id in 0..80u8 {
            outbox.enqueue([id; 32], vec![id; 65_536], 0);
        }
        assert_eq!(outbox.len(), PROPOSAL_RESIDENT_LIMIT);
        assert_eq!(
            outbox.rows().map(|row| row.event.len()).sum::<usize>(),
            PROPOSAL_RESIDENT_BYTES
        );
        for id in 0..PROPOSAL_IN_FLIGHT_LIMIT as u8 {
            assert!(outbox.authorize_send(&[id; 32], 0, 100));
            outbox.sent(&[id; 32], 0, 100).unwrap();
        }
        assert!(!outbox.authorize_send(&[9; 32], 1, 100));
        outbox.defer_dormant(100, &[120, 101]);
        outbox.release_committed_dormant();
        assert_eq!(outbox.len(), 64, "uncommitted deferral cannot free memory");
        let updates = outbox.take_updates();
        assert!(updates.iter().any(|update| matches!(
            update.state,
            PublicationState::Pending {
                not_before: 120,
                failures: 0,
                reason: None
            }
        )));
        // The owning pump has committed these updates at F3.
        outbox.release_committed_dormant();
        assert_eq!(outbox.len(), PROPOSAL_IN_FLIGHT_LIMIT);
        assert_eq!(outbox.in_flight(), PROPOSAL_IN_FLIGHT_LIMIT);
        assert!(
            outbox.row(&[0; 32]).is_some(),
            "a live socket still owns its receipt"
        );
        assert_eq!(outbox.expire(130), PROPOSAL_IN_FLIGHT_LIMIT);
        outbox.release_committed_dormant();
        assert_eq!(
            outbox.len(),
            PROPOSAL_IN_FLIGHT_LIMIT,
            "timeouts must commit too"
        );
        let updates = outbox.take_updates();
        assert!(updates.iter().all(|update| matches!(update.state,
            PublicationState::Pending { not_before, failures: 1, reason: None } if not_before > 130)));
        outbox.release_committed_dormant();
        assert!(outbox.is_empty());
        assert!(
            outbox.take_published().is_empty(),
            "cache eviction is never an ACK"
        );
    }

    #[test]
    fn proposal_retirement_is_explicit_and_elapsed_time_does_not_end_delivery() {
        let mut formation = Outbox::new(1).unwrap();
        for id in 0..80u8 {
            formation.enqueue([id; 32], vec![id], 0);
        }
        formation.defer_dormant(100, &[101]);
        formation.release_committed_dormant();
        assert_eq!(formation.len(), 80);
        let mut table = Outbox::new(1).unwrap();
        table.enable_proposal_window();
        table.enqueue([1; 32], vec![1], 0);
        assert!(table.authorize_send(&[1; 32], 0, 99));
        assert!(table.authorize_send(&[1; 32], 0, 10_000_000));
        assert!(table.retire_proposal(&[1; 32]));
        assert!(!table.authorize_send(&[1; 32], 0, 10_000_001));
        assert!(!table.retire_proposal(&[1; 32]));
    }
}
