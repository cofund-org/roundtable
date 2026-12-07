//! App-owned Tally supply. Network waits retain no borrowed Member or nonce secret.
use super::{Member, SpendError, BACKDATE_MARGIN};
use crate::{
    crypto::stream::Plane,
    envelope::{build, open, payload::Payload, tally as envelope},
    motion::{
        nonce_window::Scheme,
        signing_context::Preprocessor,
        tally_codec::tagged,
        tally_nonce::Offer,
        tally_policy::{Policy, Timing},
    },
    socket::event::Window,
    store::orderings::{LedgerError, OutboxRow},
    table::{
        nonce_marker,
        runtime::RuntimeLink,
        tally_chain::View,
        tally_exchange::{self, Config, Exchange, Mode, Progress, Writer},
        tally_supply::{self, Creation, CreationFacts, MaintenanceRequest, Owner, Step, Supplier},
    },
};
use bitcoin::{hashes::Hash, Txid};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
mod approval;
mod assessment;
mod observation;
mod proposer;
pub use approval::{TallyApprovalGuard, TallyApprovalReceipt};
mod approval_recovery;
mod delivery;
mod notices;
mod own_use;
mod peers;
mod public_approval;
pub use peers::TallyPeerRead;
mod continuation;
#[cfg(any(test, feature = "test-support"))]
mod preprocessing_probe;
pub(in crate::table) mod repair;
mod signing;
mod supply_material;
pub use signing::{TallyAttemptRecord, TallyPublicCompletion};
mod retirement;
pub use retirement::{
    TallyOwnedMember, TallyRetirement, TallyRetirementStatus, TallySessionPermit,
    TallySessionRefusal, TallySessionRegistry,
};
pub(super) mod status;

/// The first wait after a relay refuses a supply publish, and the longest.
const SUPPLY_REFUSAL_WAIT: std::time::Duration = std::time::Duration::from_secs(30);
const SUPPLY_REFUSAL_WAIT_MAX: std::time::Duration = std::time::Duration::from_secs(300);

pub(super) struct State {
    /// The signing attempts' own records (`signing::TallyAttemptRecord`).
    pub(super) attempts: signing::AttemptLog,
    pub(super) policy: Policy,
    pub(super) view: Option<View>,
    live: Option<Live>,
    // An invoked append and its public result belong to the store, not the
    // replaceable signer. Disconnect must retain this exact completion.
    completion: Option<signing::Completion>,
    // Retain the public continuation without growing Member's inline stack
    // footprint during ownership transfer and shutdown recovery.
    approval: Option<Box<approval::Approval>>,
    // A single bounded public verification slot; other payments keep their
    // fair turns, and an unavailable original releases this advisory slot.
    public_approval: Option<Box<crate::table::tally_signing::Inspection>>,
    proposer: Option<Box<proposer::Proposer>>,
    public_proposer_owner: Option<Arc<()>>,
    /// A successful proposer receipt leaves public work for an ordinary receive
    /// turn. A read-only delivery poll cannot seal or enqueue a proposal.
    pub(super) proposer_to_publish: Option<Txid>,
    // A durable outbox insert needs an ordinary courier turn to load the new envelope.
    proposer_outbox_due: bool,
    #[cfg(test)]
    next_proposer_publication_lane:
        Option<Box<crate::store::orderings::journal_worker::Reservation>>,
    #[cfg(test)]
    next_proposer_lane: Option<Box<crate::store::orderings::journal_worker::Reservation>>,
    #[cfg(test)]
    next_proposer_output_lane: Option<Box<crate::store::orderings::journal_worker::Reservation>>,
    own_use: Option<Box<own_use::Ready>>,
    pub(super) aggregation: Option<Box<super::fixed_session::PendingCompletion>>,
    approval_recovery_resume: Option<Box<crate::store::orderings::fixed_inbox::Object>>,
    #[cfg(test)]
    next_approval_recovery_lane: Option<Box<crate::store::orderings::journal_worker::Reservation>>,
    #[cfg(test)]
    next_consent_lane: Option<Box<crate::store::orderings::journal_worker::Reservation>>,
    #[cfg(test)]
    next_own_use_lane: Option<Box<crate::store::orderings::journal_worker::Reservation>>,
    #[cfg(test)]
    next_test_lane: Option<crate::store::orderings::journal_worker::Reservation>,
    #[cfg(test)]
    next_checkpoint_lane: Option<crate::store::orderings::journal_worker::Reservation>,
    #[cfg(test)]
    next_vector_lane: Option<crate::store::orderings::journal_worker::Reservation>,
    #[cfg(test)]
    next_confirmation_lane: Option<crate::store::orderings::journal_worker::Reservation>,
    #[cfg(test)]
    next_private_confirmation_lane:
        Option<Box<crate::store::orderings::journal_worker::Reservation>>,
    #[cfg(test)]
    next_public_approval_lane: Option<Box<crate::store::orderings::journal_worker::Reservation>>,
    #[cfg(test)]
    next_observation_lane: Option<crate::store::orderings::journal_worker::Reservation>,
    #[cfg(test)]
    next_activation_lane: Option<crate::store::orderings::journal_worker::Reservation>,
    #[cfg(test)]
    next_generation_lane: Option<crate::store::orderings::journal_worker::Reservation>,
    #[cfg(test)]
    next_allocation_lane: Option<crate::store::orderings::journal_worker::Reservation>,
    #[cfg(test)]
    next_domain_lane: Option<crate::store::orderings::journal_worker::Reservation>,
    #[cfg(test)]
    next_maintenance_lane: Option<crate::store::orderings::journal_worker::Reservation>,
    #[cfg(test)]
    next_notice_lane: Option<crate::store::orderings::journal_worker::Reservation>,
    announced: BTreeSet<[u8; 32]>,
    next_maintenance: crate::clock::Instant,
    /// Supply publishes a relay turned away in a row, and the earliest instant
    /// the next may begin. Scheduling only: it grants and changes nothing else.
    supply_refusals: u32,
    supply_retry_after: Option<crate::clock::Instant>,
    tip: Option<crate::table::tally_chain::Tip>,
    want_peers: bool,
    peer_intent: Option<Txid>,
    peer_started: Option<crate::clock::Instant>,
    peer_pending: Option<peers::Pending>,
    peer_next: Option<peers::Pending>,
    peer_failed: BTreeMap<u8, crate::clock::Instant>,
    peers: BTreeMap<u8, tally_exchange::PeerView<RuntimeLink>>,
    peer_after: u8,
    notice_after: Option<[u8; 32]>,
    pub(in crate::table) repair: repair::Repair,
}
struct Live {
    owner: Owner,
    writer: Writer,
    exchange: Option<Exchange<RuntimeLink>>,
    creation: Option<Creation>,
    // Keep the new continuation off the already large Member/retirement stack.
    allocated: Option<Box<([u8; 32], tally_supply::Allocated)>>,
    supply_wait: Option<Box<supply_material::Queued>>,
    supply_ready: Option<Box<supply_material::Ready>>,
    reconciled: bool,
    signing: Option<signing::Signing>,
}
impl Live {
    /// Drop this speculative supply attempt without replacing the wallet owner
    /// or unrelated discovery. An invoked write remains owned by State.completion.
    fn discard_supply(&mut self) {
        self.supply_wait = None;
        self.supply_ready = None;
        self.allocated = None;
        self.creation = None;
        self.exchange = None;
        self.reconciled = false;
    }
}
impl State {
    pub(super) fn supply_read_pending(&self) -> bool {
        self.live
            .as_ref()
            .is_some_and(|live| live.supply_wait.is_some() || live.supply_ready.is_some())
    }
    pub(super) fn supply_local_pending(&self) -> bool {
        self.supply_read_pending()
            || self
                .live
                .as_ref()
                .is_some_and(|live| live.signing.is_none() && live.allocated.is_some())
    }
    /// Evidence belongs to preparation and its first delivery turn. The retained
    /// public review stays available for later reauthentication.
    pub(super) fn approval_needs_chain(&self) -> bool {
        self.approval
            .as_ref()
            .is_some_and(|approval| approval.preparation_pending() || approval.target().is_some())
    }

    pub(super) fn inbox_resume_pending(&self) -> bool {
        self.approval_recovery_resume.is_some()
            || self
                .own_use
                .as_ref()
                .is_some_and(|ready| ready.inbox_pending())
    }
    pub(super) fn completion_pending(&self) -> bool {
        self.completion.as_ref().is_some_and(|completion| {
            !matches!(
                completion,
                signing::Completion::Held(_)
                    | signing::Completion::HeldProposer { .. }
                    | signing::Completion::HeldPublication(_)
                    | signing::Completion::HeldQueue(_)
                    | signing::Completion::Failed
            )
        })
    }

    pub(super) fn new(policy: Policy) -> Self {
        Self {
            attempts: Default::default(),
            policy,
            view: None,
            live: None,
            completion: None,
            approval: None,
            public_approval: None,
            proposer: None,
            public_proposer_owner: None,
            proposer_to_publish: None,
            proposer_outbox_due: false,
            #[cfg(test)]
            next_proposer_publication_lane: None,
            #[cfg(test)]
            next_proposer_lane: None,
            #[cfg(test)]
            next_proposer_output_lane: None,
            own_use: None,
            aggregation: None,
            approval_recovery_resume: None,
            #[cfg(test)]
            next_approval_recovery_lane: None,
            #[cfg(test)]
            next_consent_lane: None,
            #[cfg(test)]
            next_own_use_lane: None,
            #[cfg(test)]
            next_test_lane: None,
            #[cfg(test)]
            next_checkpoint_lane: None,
            #[cfg(test)]
            next_vector_lane: None,
            #[cfg(test)]
            next_confirmation_lane: None,
            #[cfg(test)]
            next_private_confirmation_lane: None,
            #[cfg(test)]
            next_public_approval_lane: None,
            #[cfg(test)]
            next_observation_lane: None,
            #[cfg(test)]
            next_activation_lane: None,
            #[cfg(test)]
            next_generation_lane: None,
            #[cfg(test)]
            next_allocation_lane: None,
            #[cfg(test)]
            next_domain_lane: None,
            #[cfg(test)]
            next_maintenance_lane: None,
            #[cfg(test)]
            next_notice_lane: None,
            announced: BTreeSet::new(),
            next_maintenance: crate::clock::Instant::now(),
            supply_refusals: 0,
            supply_retry_after: None,
            tip: None,
            want_peers: false,
            peer_intent: None,
            peer_started: None,
            peer_pending: None,
            peer_next: None,
            peer_failed: BTreeMap::new(),
            peers: BTreeMap::new(),
            peer_after: 19,
            notice_after: None,
            repair: Default::default(),
        }
    }
    /// A relay turned a supply publish away: it answered OK false or closed
    /// the request, as a relay that rate-limits does. A client that retries
    /// straight into the refusal stays banned, so the next publish waits 30
    /// seconds, doubling each time to five minutes. This only delays the next
    /// attempt. It survives `disconnect`, and a publish that goes through
    /// clears it.
    pub(super) fn note_supply_refusal(&mut self) {
        self.supply_refusals = self.supply_refusals.saturating_add(1);
        let doublings = self.supply_refusals.saturating_sub(1).min(4);
        let wait = SUPPLY_REFUSAL_WAIT
            .saturating_mul(1 << doublings)
            .min(SUPPLY_REFUSAL_WAIT_MAX);
        self.supply_retry_after = Some(crate::clock::Instant::now() + wait);
    }
    pub(super) fn disconnect(&mut self) {
        // Owner drop revokes queued transport writes and every live permit.
        // An admitted local checkpoint write is retained in `completion`.
        // `completion` intentionally survives: it can finish an invoked append
        // but cannot compute without the original live signing continuation.
        self.repair.stop();
        self.approval = None;
        self.public_approval = None;
        self.aggregation = None;
        self.proposer = None;
        self.public_proposer_owner = None;
        self.proposer_to_publish = None;
        self.proposer_outbox_due = false;
        if let Some(signing) = self.live.as_mut().and_then(|live| live.signing.as_mut()) {
            // The session, its transport authority or the policy ended under it.
            signing.observe();
            signing.ending("session_ended");
        }
        self.live = None;
        self.view = None;
        self.announced.clear();
        self.next_maintenance = crate::clock::Instant::now();
        self.tip = None;
        self.peer_pending = None;
        self.peer_next = None;
        self.peer_intent = None;
        self.peer_started = None;
        self.peers.clear();
        self.peer_failed.clear();
    }
}
fn checkpoint_lane(
    reserved: Option<crate::store::orderings::journal_worker::Reservation>,
) -> Result<Option<crate::store::orderings::journal_worker::Reservation>, SpendError> {
    match reserved.map_or_else(
        crate::store::orderings::journal_worker::Reservation::new,
        Ok,
    ) {
        Ok(lane) => Ok(Some(lane)),
        Err(LedgerError::Capacity) => Ok(None),
        Err(error) => Err(error.into()),
    }
}
fn start_maintenance(
    work: MaintenanceRequest,
    ledger: &mut crate::store::orderings::Ledger,
    marker: &std::sync::Arc<dyn nonce_marker::NonceMarker>,
    state: &mut State,
    lane: Option<crate::store::orderings::journal_worker::Reservation>,
) -> Result<(), SpendError> {
    if state.completion.is_some() {
        return Err(LedgerError::Pending.into());
    }
    #[cfg(test)]
    let lane = state.next_maintenance_lane.take().or(lane);
    let Some(lane) = checkpoint_lane(lane)? else {
        return Ok(());
    };
    state.completion = Some(signing::Completion::Maintenance {
        flight: work
            .dispatch(ledger, marker.as_ref(), lane)
            .map_err(supply_error)?,
        marker: marker.clone(),
    });
    Ok(())
}
// Every exchange caller ends its turn as soon as a received original owns
// a write. The completion belongs to Member even if the live exchange is lost.
fn exchange_progress<L: crate::socket::seams::RelayLink>(
    exchange: &mut Exchange<L>,
    ledger: &mut crate::store::orderings::Ledger,
    publisher: &(impl crate::socket::seams::StreamSigner + ?Sized),
    now: u64,
    entropy: &mut impl crate::socket::seams::Entropy,
    completion: &mut Option<signing::Completion>,
) -> Result<Option<Progress>, tally_exchange::Error> {
    if completion.is_some() {
        return Err(LedgerError::Pending.into());
    }
    match exchange.step_owned(ledger, publisher, now, entropy)? {
        tally_exchange::Turn::Progress(progress) => Ok(Some(progress)),
        tally_exchange::Turn::Observation(flight) => {
            *completion = Some(signing::Completion::Observation(flight));
            Ok(None)
        }
        tally_exchange::Turn::Peer(job) => {
            *completion = Some(signing::Completion::Peer(job));
            Ok(None)
        }
    }
}
fn supply_error(e: tally_supply::Error) -> SpendError {
    #[cfg(any(any(test, feature = "test-support"), debug_assertions))]
    if std::env::var_os("MDK_TALLY_TRACE").is_some() {
        eprintln!("Tally supply cause: {e:?}");
    }
    match e {
        tally_supply::Error::Storage(e) => e.into(),
        tally_supply::Error::Chain(_) => SpendError::StaleChain,
        _ => SpendError::Signing,
    }
}
fn exchange_error(e: tally_exchange::Error) -> SpendError {
    #[cfg(any(any(test, feature = "test-support"), debug_assertions))]
    if std::env::var_os("MDK_TALLY_TRACE").is_some() {
        eprintln!("Tally exchange cause: {e:?}");
    }
    match e {
        tally_exchange::Error::Storage(e) => e.into(),
        _ => SpendError::Signing,
    }
}
impl Member {
    pub(in crate::table::member) fn tally_supply_receipt_ready(&self) -> bool {
        self.receive_job.is_none()
            && self.tally.as_ref().is_some_and(|state| {
                state.completion.is_none()
                    && state.live.as_ref().is_some_and(|live| {
                        live.signing.is_none()
                            && live
                                .exchange
                                .as_ref()
                                .is_some_and(Exchange::supply_receipt_ready)
                    })
            })
    }

    /// Metadata only: an existing supply read keeps its ordinary scheduling
    /// opportunity. This creates no exchange, authority or storage operation.
    pub fn tally_supply_exchange_read_pending(&self) -> bool {
        !(self.receive_job.is_some()
            || self.tally.as_ref().is_none_or(|state| {
                state.completion.is_some()
                    || state.live.as_ref().is_none_or(|live| {
                        live.signing.is_some()
                            || live
                                .exchange
                                .as_ref()
                                .is_none_or(|exchange| !exchange.public_read_pending())
                    })
            }))
    }

    /// Progress only an existing supply exchange's nonblocking public work.
    /// Keep its original owner, attempt and deadline, and stop at recovered or
    /// confirmed evidence. Never allocate, retire, activate or advertise supply
    /// here: those steps still require the ordinary chain-checked supply turn.
    /// The host must adopt any queued storage receipt before polling again.
    pub fn poll_tally_supply_exchange_read(&mut self, now: u64) -> Result<bool, SpendError> {
        if !self.tally_supply_exchange_read_pending() {
            return Ok(false);
        }
        self.ensure_usable()?;
        self.validate_tally_policy()?;
        let state = self.tally.as_mut().ok_or(SpendError::NotFormed)?;
        let exchange = state
            .live
            .as_mut()
            .and_then(|live| live.exchange.as_mut())
            .ok_or(SpendError::Signing)?;
        let result = exchange_progress(
            exchange,
            &mut self.ledger,
            &self.publisher,
            now,
            &mut self.runtime,
            &mut state.completion,
        );
        // A poisoned exchange reports the refusal once and `Closed` after it.
        if matches!(result, Err(tally_exchange::Error::Refused)) {
            state.note_supply_refusal();
        }
        // A protocol failure poisons this exact exchange. The ordinary supply
        // turn handles retirement/recovery; this poll never restarts it.
        match result {
            Err(tally_exchange::Error::Storage(error)) => Err(error.into()),
            _ => Ok(true),
        }
    }

    /// Public metadata only for lifecycle qualification; never authority.
    #[cfg(any(test, feature = "test-support"))]
    pub fn tally_test_supply_exchange(
        &self,
    ) -> Option<([u8; 32], crate::elapsed::Deadline, &'static str, bool)> {
        self.tally
            .as_ref()?
            .live
            .as_ref()?
            .exchange
            .as_ref()
            .map(Exchange::test_read_state)
    }

    /// Fixture precondition only: original requests flushed and replies queued.
    #[cfg(any(test, feature = "test-support"))]
    pub fn tally_test_supply_reply_queued(&mut self) -> bool {
        self.tally
            .as_mut()
            .and_then(|state| state.live.as_mut())
            .and_then(|live| live.exchange.as_mut())
            .is_some_and(Exchange::test_reply_queued)
    }

    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_expire_supply_exchange(&mut self) {
        self.tally
            .as_mut()
            .unwrap()
            .live
            .as_mut()
            .unwrap()
            .exchange
            .as_mut()
            .unwrap()
            .test_expire_read();
    }

    #[cfg(test)]
    pub(super) fn tally_test_discovery_state(&self) -> (bool, bool, usize) {
        let state = self.tally.as_ref().unwrap();
        (
            state.want_peers,
            state.peer_pending.is_some(),
            state.peers.len(),
        )
    }

    /// The live Tally owner's identity, whether it still stands, and the
    /// attempt of its supply exchange if it has one. None once disconnected.
    #[cfg(test)]
    pub(super) fn tally_test_supply_owner(&self) -> Option<([u8; 32], bool, Option<[u8; 32]>)> {
        let live = self.tally.as_ref()?.live.as_ref()?;
        Some((
            live.owner.runtime(),
            live.owner.authority().is_current(),
            live.exchange.as_ref().map(Exchange::attempt),
        ))
    }

    /// Supply publishes refused in a row and how long until the next may begin.
    #[cfg(test)]
    pub(super) fn tally_test_supply_refusals(&self) -> (u32, Option<std::time::Duration>) {
        let state = self.tally.as_ref().unwrap();
        (
            state.supply_refusals,
            state
                .supply_retry_after
                .map(|after| after.saturating_duration_since(crate::clock::Instant::now())),
        )
    }

    /// Let the wait after a refusal run out now, keeping the refusal count.
    #[cfg(test)]
    pub(super) fn tally_test_end_supply_wait(&mut self) {
        let state = self.tally.as_mut().unwrap();
        if state.supply_retry_after.is_some() {
            state.supply_retry_after = Some(crate::clock::Instant::now());
        }
    }

    /// End the live Tally owner's own authority, as its parent's end would.
    #[cfg(test)]
    pub(super) fn tally_test_revoke_supply_owner(&self) {
        let live = self.tally.as_ref().unwrap().live.as_ref().unwrap();
        live.owner.authority().revoke();
    }

    /// Whether reads of this member are being skipped after a failed one.
    #[cfg(test)]
    pub(super) fn tally_test_peer_skipped(&self, owner: u8) -> bool {
        self.tally
            .as_ref()
            .unwrap()
            .peer_failed
            .contains_key(&owner)
    }

    #[cfg(test)]
    pub(super) fn tally_test_drive_peer(&mut self, now: u64) -> Result<(), SpendError> {
        let mut state = self.tally.take().unwrap();
        let result = self.tally_peer_turn(&mut state, now);
        self.tally = Some(state);
        result
    }

    #[cfg(test)]
    pub(super) fn tally_test_peer_read_state(
        &self,
        owner: u8,
    ) -> (bool, bool, std::time::Duration) {
        let state = self.tally.as_ref().unwrap();
        let proof = &state.peers[&owner];
        (
            proof.current(&self.ledger),
            proof.cache_current(&self.ledger).unwrap(),
            state.peer_started.unwrap().elapsed(),
        )
    }

    #[cfg(test)]
    pub(super) fn tally_test_shorten_peer_read(
        &mut self,
        owner: u8,
        remaining: std::time::Duration,
    ) {
        self.tally
            .as_mut()
            .unwrap()
            .peers
            .get_mut(&owner)
            .unwrap()
            .test_shorten_lifetime(remaining);
    }
    #[cfg(test)]
    pub(super) fn tally_test_peer_refresh_state(
        &self,
        owner: u8,
    ) -> (Option<crate::elapsed::Deadline>, bool) {
        let state = self.tally.as_ref().unwrap();
        (
            state.peers.get(&owner).map(|p| p.test_deadline()),
            state.peer_pending.is_some(),
        )
    }
    #[cfg(test)]
    pub(super) fn tally_test_expire_discovery(&mut self, txid: Txid) {
        let state = self.tally.as_mut().unwrap();
        assert_eq!(state.peer_intent, Some(txid));
        state.peer_started = Some(
            crate::clock::Instant::now()
                - std::time::Duration::from_millis(u64::from(state.policy.timeout_ms)),
        );
    }

    /// Select the research-preview engine on a fresh, formed software wallet.
    /// Selection and the exact storage policy survive restart. There is no
    /// runtime switch back; use a fresh profile with the baseline binary.
    /// Regtest must specify its fixture's target block interval in seconds.
    pub fn enable_tally_preview(
        &mut self,
        regtest_interval: Option<u32>,
    ) -> Result<(), SpendError> {
        self.ensure_usable()?;
        self.ensure_payment_configuration()?;
        self.fixed_backend_scheme()?;
        if self.plane != Plane::Table {
            return Err(SpendError::NotFormed);
        }
        let timing = Timing::for_chain(
            &self.identity.network.negotiation_chain(),
            regtest_interval
                .map(Timing::from_interval)
                .transpose()
                .map_err(|_| SpendError::InvalidPayment)?,
        )
        .map_err(|_| SpendError::InvalidPayment)?;
        if let Some(state) = &self.tally {
            if state.policy.timing != timing {
                return Err(SpendError::InvalidPayment);
            }
            return self.validate_tally_policy();
        }
        let policy = self.make_tally_policy(timing)?;
        self.ledger.pin_tally_policy(&policy)?;
        self.courier.enable_tally_index();
        if self.tally.is_none() {
            self.tally = Some(State::new(policy));
        }
        self.validate_tally_policy()
    }
    fn make_tally_policy(&self, timing: Timing) -> Result<Policy, SpendError> {
        if self.publishers.len() != self.identity.members
            || self.joins.len() != self.identity.members
        {
            return Err(SpendError::NotFormed);
        }
        let mut relays = self
            .relay_sets
            .wallet()
            .iter()
            .map(|r| {
                nostr::types::url::Url::parse(r)
                    .map(|u| u.to_string())
                    .map_err(|_| SpendError::InvalidPayment)
            })
            .collect::<Result<Vec<_>, _>>()?;
        relays.sort();
        // Duplicate normalized endpoints cannot count as distinct witnesses.
        if relays.windows(2).any(|p| p[0] == p[1]) {
            return Err(SpendError::InvalidPayment);
        }
        let mut roster = Vec::with_capacity(self.identity.members);
        for (seat, publisher) in self.publishers.iter().enumerate() {
            let seal = self
                .joins
                .get(&(seat as u8))
                .ok_or(SpendError::NotFormed)?
                .0;
            roster.push((seal.serialize(), publisher.serialize()));
        }
        let policy = Policy {
            network: crate::table::tally_chain::network_identity(
                &self.identity.network.negotiation_chain(),
            )
            .map_err(|_| SpendError::InvalidPayment)?,
            wallet: self.identity.wallet_id,
            configuration: self
                .ledger
                .current_configuration_id()?
                .ok_or(SpendError::NotFormed)?,
            history: tagged(
                b"Roundtable/Tally/table-history-v1",
                &self.identity.session_id,
            ),
            relays,
            roster,
            page: 128,
            max_page: 8192,
            max_pages: 128,
            max_events: 16_384,
            max_bytes: 64 * 1024 * 1024,
            timeout_ms: 30_000,
            timing,
        };
        policy.validate().map_err(|_| SpendError::InvalidPayment)?;
        Ok(policy)
    }
    pub(super) fn validate_tally_policy(&self) -> Result<(), SpendError> {
        if let Some(state) = &self.tally {
            let mut expected = self.make_tally_policy(state.policy.timing)?;
            expected.relays = state.policy.relays.clone();
            if expected != state.policy
                || self.ledger.tally_policy()?.as_ref() != Some(&state.policy)
            {
                return Err(SpendError::InvalidPayment);
            }
        }
        Ok(())
    }
    /// A member's session record that this store refused for lack of room since this was
    /// last asked. For the host's diagnostic log only: the store has already acted on it.
    pub fn take_tally_record_refusal(&self) -> Option<crate::store::RecordRefusal> {
        self.ledger.take_record_refusal()
    }
    /// Creation heights needed for a new query to the wallet's admitted chain
    /// backend. None means this wallet has not selected Tally.
    pub fn tally_chain_heights(&self) -> Result<Option<Vec<u32>>, SpendError> {
        self.ensure_usable()?;
        if self.tally.is_none() {
            return Ok(None);
        }
        let mut heights = self.ledger.tally_own_creation_heights()?;
        if let Some(state) = &self.tally {
            heights.extend(self.ledger.tally_peer_creation_heights(
                &state.policy,
                &self.stream,
                self.identity.my_slot,
            )?);
            self.ledger
                .tally_extend_session_creation_heights(&state.policy, &mut heights)
                .map_err(|error| match error {
                    LedgerError::Capacity => SpendError::TooLarge,
                    other => SpendError::Store(other),
                })?;
        }
        if heights.len() > crate::table::tally_chain::MAX_CREATIONS {
            return Err(SpendError::TooLarge);
        }
        Ok(Some(heights.into_iter().collect()))
    }
    /// Whether the native host needs a new coherent Bitcoin observation.
    pub fn tally_chain_refresh_needed(&self) -> Result<bool, SpendError> {
        let Some(heights) = self.tally_chain_heights()? else {
            return Ok(false);
        };
        Ok(self
            .tally
            .as_ref()
            .and_then(|s| s.view.as_ref())
            .is_none_or(|v| !v.covers(&heights)))
    }
    /// Public chain acquisition yields to the original completion and local supply work.
    pub fn tally_chain_read_available(&self) -> bool {
        self.tally
            .as_ref()
            .is_some_and(|state| state.completion.is_none() && !state.supply_local_pending())
    }
    /// A stale sample by itself does not schedule work. Signing commands acquire
    /// their own evidence. The relay worker only serves runnable member work.
    pub fn tally_background_chain_needed(&self) -> Result<bool, SpendError> {
        let Some(state) = &self.tally else {
            return Ok(false);
        };
        if !self.tally_chain_read_available() {
            return Ok(false);
        }
        let active = state
            .live
            .as_ref()
            .is_none_or(|live| live.exchange.is_some() || live.signing.is_some())
            || state.approval_needs_chain()
            || state.want_peers && state.peer_pending.is_none();
        if !active {
            self.ledger.ensure_usable()?;
            if !self.tally_supply_needs_view(state)? {
                return Ok(false);
            }
        }
        self.tally_chain_refresh_needed()
    }

    fn tally_supply_needs_view(&self, state: &State) -> Result<bool, SpendError> {
        let now = crate::clock::Instant::now();
        if now >= state.next_maintenance
            && state.supply_retry_after.is_none_or(|after| now >= after)
        {
            return Ok(true);
        }
        Ok(state.live.as_ref().is_some_and(|live| live.reconciled)
            && self
                .ledger
                .tally_supply()?
                .windows
                .iter()
                .any(|(id, window)| !window.retired && !state.announced.contains(id)))
    }

    /// A committed wallet update can wake maintenance but cannot authorize signing.
    pub fn note_tally_tip_hint(&mut self, hash: bitcoin::BlockHash) {
        if let Some(state) = self.tally.as_mut() {
            if state.tip.is_some_and(|known| known.hash != hash) {
                state.view = None;
                state.next_maintenance = crate::clock::Instant::now();
            }
        }
    }

    /// Revoke cached Bitcoin evidence after a failed or canceled acquisition.
    pub fn clear_tally_chain(&mut self) {
        if let Some(s) = &mut self.tally {
            s.view = None;
        }
    }
    pub(super) fn tally_trace_chain(&self, phase: &'static str) {
        if let Some(view) = self.tally.as_ref().and_then(|state| state.view.as_ref()) {
            view.trace_member(self.identity.my_slot, phase);
        }
    }
    pub(super) fn tally_next_wake(&self, now: u64) -> Option<u64> {
        let state = self.tally.as_ref()?;
        if state
                .live
                .as_ref()
                .is_none_or(|l| l.exchange.is_some() || l.signing.is_some())
            || state.peer_pending.is_some()
            || state.want_peers
            || state.repair.pending()
        {
            return Some(now.saturating_add(1));
        }
        let wake = state
            .supply_retry_after
            .map_or(state.next_maintenance, |after| {
                after.max(state.next_maintenance)
            });
        let remaining = wake
            .saturating_duration_since(crate::clock::Instant::now())
            .as_secs()
            .max(1);
        Some(now.saturating_add(remaining))
    }
    /// Supply a live observation acquired outside the Member lock. Cloning it
    /// preserves its original age and source revocation; it cannot renew a permit.
    pub fn observe_tally_chain(&mut self, view: View) -> Result<(), SpendError> {
        self.ensure_usable()?;
        let state = self.tally.as_mut().ok_or(SpendError::NotFormed)?;
        if view.network() != self.identity.network {
            return Err(SpendError::InvalidPayment);
        }
        view.creation(&state.policy)
            .map_err(|_| SpendError::StaleChain)?;
        let tip = view.tip().map_err(|_| SpendError::StaleChain)?;
        if state.tip != Some(tip) {
            state.next_maintenance = crate::clock::Instant::now();
        }
        state.tip = Some(tip);
        view.trace_member(self.identity.my_slot, "adopted");
        state.view = Some(view);
        Ok(())
    }
    pub(super) fn tally_offer_send_allowed(
        &self,
        allocation: [u8; 16],
    ) -> Result<bool, LedgerError> {
        let Some(state) = &self.tally else {
            return Ok(false);
        };
        let (Some(live), Some(view), Some(marker)) =
            (&state.live, &state.view, nonce_marker::installed())
        else {
            return Ok(false);
        };
        let supply = self.ledger.tally_supply()?;
        let Some((id, _)) = supply
            .windows
            .iter()
            .find(|(_, w)| w.allocation == allocation)
        else {
            return Ok(false);
        };
        match live
            .owner
            .advertisable(&self.ledger, marker.as_ref(), *id, &state.policy, view)
        {
            Ok(o) => Ok(o.is_some()),
            Err(tally_supply::Error::Storage(e)) => Err(e),
            Err(_) => Ok(false),
        }
    }
    pub(super) fn tally_prime_supply(
        &mut self,
        now: u64,
        execution: Option<(
            &mut crate::store::TallyIntakeExecution,
            &dyn crate::store::TallyStorageAdmission,
        )>,
    ) -> Result<(), SpendError> {
        if !self.poll_tally_storage_completion()? {
            return Ok(());
        }
        self.validate_tally_policy()?;
        if self.tally.as_ref().is_some_and(State::supply_local_pending) {
            let mut state = self.tally.take().ok_or(SpendError::NotFormed)?;
            let result = if state.supply_read_pending() {
                self.tally_supply_read_turn(&mut state)
            } else {
                self.tally_resume_allocation(&mut state)
            };
            if result.is_err() {
                let owner_stands = state.completion.is_none()
                    && self.ledger.ensure_usable().is_ok()
                    && state.live.as_ref().is_some_and(|live| {
                        live.signing.is_none() && live.owner.authority().is_current()
                    });
                // Refuse the expired captured observation, but do not revoke
                // independent discovery under a still-current wallet owner and
                // a distinct current chain view. Never renew the old allocation.
                let isolated_expiry = matches!(result, Err(SpendError::StaleChain))
                    && owner_stands
                    && state
                        .view
                        .as_ref()
                        .is_some_and(|view| view.creation(&state.policy).is_ok());
                // The refill's own relay exchange has ended under an owner that
                // still stands: a relay closed its socket, its input was lost or
                // its deadline passed. That ends this refill as it ends one in
                // the ordinary supply turn, and nothing else: not the owner, the
                // chain view, reads of other members or an approval in
                // preparation. The refill is never resumed or renewed.
                let isolated_exchange = matches!(result, Err(SpendError::Signing))
                    && owner_stands
                    && state.live.as_ref().is_some_and(|live| {
                        live.exchange.as_ref().is_some_and(Exchange::lost_authority)
                    });
                if isolated_expiry || isolated_exchange {
                    if let Some(live) = &mut state.live {
                        live.discard_supply();
                    }
                } else {
                    state.disconnect();
                }
            }
            self.tally = Some(state);
            return result;
        }
        self.tally_notice_turn(now, execution)?;
        if self.tally.as_ref().is_some_and(|s| s.completion.is_some()) {
            return Ok(());
        }
        let mut state = self.tally.take().ok_or(SpendError::NotFormed)?;
        let peers = self.tally_peer_turn(&mut state, now);
        let result = match peers {
            Err(SpendError::Store(e)) => Err(SpendError::Store(e)),
            _ if state.completion.is_some() => Ok(()),
            _ => self.tally_supply_turn(&mut state, now),
        };
        if result.is_err() && !matches!(result, Err(SpendError::StaleChain)) {
            state.next_maintenance =
                crate::clock::Instant::now() + std::time::Duration::from_secs(5);
            if let Some(live) = &mut state.live {
                live.exchange = None;
                live.creation = None;
                live.allocated = None;
                live.supply_wait = None;
                live.supply_ready = None;
                live.reconciled = false;
            }
        }
        #[cfg(any(any(test, feature = "test-support"), debug_assertions))]
        if std::env::var_os("MDK_TALLY_TRACE").is_some() {
            if let Err(error) = &result {
                eprintln!(
                    "Tally supply seat {} at {now}: {error:?}",
                    self.identity.my_slot
                );
            }
        }
        self.tally = Some(state);
        result
    }
    /// Read-only public supply facts for native lifecycle qualification. The two
    /// flags are durable activation and retirement; no nonce secret or permission
    /// is exposed. Callers must not turn these observations into signing authority.
    #[cfg(any(test, feature = "test-support"))]
    pub fn tally_test_supply_windows(
        &self,
    ) -> Result<Vec<(roundtable_core::motion::tally_nonce::Header, bool, bool)>, SpendError> {
        self.ledger
            .tally_supply()?
            .windows
            .values()
            .map(|window| {
                let header = window.decoded().map_err(|_| SpendError::Signing)?.header;
                Ok((header, window.activated.is_some(), window.retired))
            })
            .collect()
    }

    /// Non-secret counters for integration-test diagnostics; never signing authority.
    #[cfg(any(test, feature = "test-support"))]
    pub fn tally_test_diagnostics(&self) -> Result<String, SpendError> {
        let Some(s) = &self.tally else {
            return Ok("not selected".into());
        };
        let supply = self.ledger.tally_supply()?;
        let windows = supply
            .windows
            .values()
            .map(|w| {
                let o = w.decoded().map_err(|_| SpendError::Signing)?;
                Ok((
                    o.header.proposer,
                    o.header.generation,
                    w.activated.is_some(),
                    w.retired,
                ))
            })
            .collect::<Result<Vec<_>, SpendError>>()?;
        Ok(format!("windows={windows:?} view={:?} peers={} failed={:?} pending_peer={:?} exchange={} signing={}",s.view.as_ref().and_then(|v|v.tip().ok()).map(|t|t.height),s.peers.len(),s.peer_failed.keys().collect::<Vec<_>>(),s.peer_pending.is_some(),s.live.as_ref().is_some_and(|l|l.exchange.is_some()),s.live.as_ref().is_some_and(|l|l.signing.is_some())))
    }
    fn ensure_tally_runtime(&mut self, state: &mut State) -> Result<(), SpendError> {
        if state
            .live
            .as_ref()
            .is_some_and(|l| !l.owner.authority().is_current())
        {
            state.live = None;
        }
        if state.live.is_none() {
            let parent = self.runtime.tally_authority().ok_or(SpendError::Signing)?;
            let owner = Owner::with_authority(&mut self.runtime, parent).map_err(supply_error)?;
            let writer = Writer::for_owner(&owner).map_err(exchange_error)?;
            state.live = Some(Live {
                owner,
                writer,
                exchange: None,
                creation: None,
                allocated: None,
                supply_wait: None,
                supply_ready: None,
                reconciled: false,
                signing: None,
            });
        }
        Ok(())
    }
    fn tally_supply_turn(&mut self, state: &mut State, now: u64) -> Result<(), SpendError> {
        self.ensure_tally_runtime(state)?;
        if let Some(live) = state.live.as_mut() {
            // A signing attempt whose own authority is gone can do nothing
            // more. Its payment's turn would drop it, but that turn first
            // needs a fresh payment-chain check, which a chain outage never
            // supplies. Do not let it keep the single writer meanwhile. No
            // completion is owed here: this turn does not run while one is.
            if live
                .signing
                .as_ref()
                .is_some_and(signing::Signing::lost_authority)
            {
                if let Some(signing) = &mut live.signing {
                    // Its record names what it lost: the deadline, a host signal...
                    signing.observe();
                }
                live.signing = None;
            }
        }
        if state.live.as_ref().is_some_and(|l| l.signing.is_some()) {
            return Ok(());
        }
        let marker = nonce_marker::installed().ok_or(SpendError::Signing)?;
        let live = state.live.as_mut().ok_or(SpendError::Signing)?;
        if live.exchange.is_none() {
            if self.ledger.tally_policy()?.as_ref() != Some(&state.policy) {
                return Err(SpendError::Signing);
            }

            // Interrupted allocations have no published supply header. Retire
            // their exact native state before admitting any new supply work.
            match live
                .owner
                .prepare_orphan_cleanup(&self.ledger, &state.policy, self.identity.my_slot)
                .map_err(supply_error)?
            {
                Step::Ready(()) => {}
                Step::Maintenance(work) => {
                    start_maintenance(work, &mut self.ledger, &marker, state, None)?;
                    return Ok(());
                }
            }
            match live
                .owner
                .prepare_cleanup(&self.ledger, &state.policy, self.identity.my_slot)
                .map_err(supply_error)?
            {
                Step::Ready(0) => {}
                Step::Ready(_) => return Ok(()),
                Step::Maintenance(work) => {
                    start_maintenance(work, &mut self.ledger, &marker, state, None)?;
                    return Ok(());
                }
            }
        }
        if live.exchange.is_none() && !self.tally_supply_needs_view(state)? {
            return Ok(());
        }
        let view = state.view.as_ref().ok_or(SpendError::StaleChain)?;
        view.trace_member(self.identity.my_slot, "supply-check");
        view.creation(&state.policy)
            .map_err(|_| SpendError::StaleChain)?;
        let live = state.live.as_mut().ok_or(SpendError::Signing)?;
        let window = Window {
            table_created: self.identity.table_created,
            backdate_margin: BACKDATE_MARGIN,
            now,
        };
        if live.exchange.is_none() {
            if live.reconciled {
                // Preserve activated windows across restart; only advisory
                // re-advertisement runs here, never private nonce derivation.
                for (id, w) in self.ledger.tally_supply()?.windows {
                    if w.retired || state.announced.contains(&id) {
                        continue;
                    }
                    if let Some(offer) = live
                        .owner
                        .advertisable(&self.ledger, marker.as_ref(), id, &state.policy, view)
                        .map_err(supply_error)?
                    {
                        if self.tally_announce(&state.policy, &offer, now)? {
                            state.announced.insert(id);
                        }
                        return Ok(());
                    }
                }
            }
            // A new block resets `next_maintenance`; it never shortens a wait
            // after a relay's refusal.
            let now_instant = crate::clock::Instant::now();
            if now_instant < state.next_maintenance
                || state
                    .supply_retry_after
                    .is_some_and(|after| now_instant < after)
            {
                return Ok(());
            }
            let links = state
                .policy
                .relays
                .iter()
                .map(|url| self.runtime.tally_connect(url))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| SpendError::Signing)?;
            live.exchange = Some(
                live.writer
                    .begin(
                        Config {
                            policy: &state.policy,
                            stream: &self.stream,
                            owner: self.identity.my_slot,
                            window,
                            mode: Mode::FreshSupply,
                        },
                        &self.ledger,
                        links,
                        &mut self.runtime,
                    )
                    .map_err(exchange_error)?,
            );
            return Ok(());
        }
        let exchange = live.exchange.as_mut().ok_or(SpendError::Signing)?;
        #[cfg(test)]
        if let Some(lane) = state.next_observation_lane.take() {
            exchange.test_observation_lane(lane);
        }
        let progress = match exchange_progress(
            exchange,
            &mut self.ledger,
            &self.publisher,
            now,
            &mut self.runtime,
            &mut state.completion,
        ) {
            Ok(progress) => progress,
            Err(error) => {
                if matches!(error, tally_exchange::Error::Refused) {
                    state.note_supply_refusal();
                }
                return Err(exchange_error(error));
            }
        };
        let Some(progress) = progress else {
            return Ok(());
        };
        match progress {
            Progress::Waiting => Ok(()),
            Progress::Recovered => {
                // Pool exhaustion has not consumed the checkpoint or vector.
                #[cfg(test)]
                let reserved_lane = if live.creation.is_some() {
                    state.next_checkpoint_lane.take()
                } else if !self.ledger.has_nonce_domain(
                    &crate::store::nonce_domain::Scope::from_policy(
                        &state.policy,
                        self.identity.my_slot,
                    )
                    .map_err(|_| SpendError::Signing)?,
                )? {
                    state.next_domain_lane.take()
                } else {
                    state.next_allocation_lane.take()
                };
                #[cfg(not(test))]
                let reserved_lane = None;
                let Some(lane) = checkpoint_lane(reserved_lane)? else {
                    return Ok(());
                };

                let checkpoint = if let Some(created) = live.creation.as_ref() {
                    // Resume the same recorded creation on its original exchange;
                    // never allocate another window merely because the append yielded.
                    live.owner
                        .next_checkpoint_attempt(
                            &self.ledger,
                            &state.policy,
                            self.identity.my_slot,
                            &[created],
                            u32::try_from(now).map_err(|_| SpendError::Signing)?,
                            live.exchange.as_ref().ok_or(SpendError::Signing)?.attempt(),
                        )
                        .map_err(supply_error)?
                } else {
                    if !live
                        .exchange
                        .as_ref()
                        .ok_or(SpendError::Signing)?
                        .can_retain_supply(&self.ledger)
                        .map_err(exchange_error)?
                    {
                        if let Some((id, _)) = self
                            .ledger
                            .tally_supply()?
                            .windows
                            .into_iter()
                            .find(|(_, w)| !w.retired)
                        {
                            state.announced.remove(&id);
                            if let Step::Maintenance(work) = live
                                .owner
                                .prepare_retirement(&mut self.ledger, marker.as_ref(), id)
                                .map_err(supply_error)?
                            {
                                start_maintenance(
                                    work,
                                    &mut self.ledger,
                                    &marker,
                                    state,
                                    Some(lane),
                                )?;
                            }
                            return Ok(());
                        }
                    }
                    match live
                        .owner
                        .prepare_reconciliation(
                            &mut self.ledger,
                            marker.as_ref(),
                            &state.policy,
                            self.identity.my_slot,
                        )
                        .map_err(supply_error)?
                    {
                        Step::Ready(false) => {}
                        Step::Ready(true) => return Ok(()),
                        Step::Maintenance(work) => {
                            start_maintenance(work, &mut self.ledger, &marker, state, Some(lane))?;
                            return Ok(());
                        }
                    }
                    let work = live
                        .owner
                        .maintenance_for(
                            &self.ledger,
                            marker.as_ref(),
                            &state.policy,
                            self.identity.my_slot,
                            self.fixed_scheme()?,
                            view,
                        )
                        .map_err(supply_error)?;
                    if let Some(id) = work.retire.first() {
                        state.announced.remove(id);
                        if let Step::Maintenance(work) = live
                            .owner
                            .prepare_retirement(&mut self.ledger, marker.as_ref(), *id)
                            .map_err(supply_error)?
                        {
                            start_maintenance(work, &mut self.ledger, &marker, state, Some(lane))?;
                        }
                        return Ok(());
                    }
                    let exchange = live.exchange.as_mut().ok_or(SpendError::Signing)?;
                    let checkpoint = live
                        .owner
                        .next_checkpoint_attempt(
                            &self.ledger,
                            &state.policy,
                            self.identity.my_slot,
                            &[],
                            u32::try_from(now).map_err(|_| SpendError::Signing)?,
                            exchange.attempt(),
                        )
                        .map_err(supply_error)?;
                    let scope = (
                        state.policy.id().map_err(|_| SpendError::Signing)?,
                        state.policy.roster[self.identity.my_slot as usize].0,
                    );
                    let slot = self.ledger.tally_checkpoint_slot(scope)?;
                    let latest = slot.latest().map_err(|_| SpendError::Signing)?;
                    let retired = self
                        .ledger
                        .tally_supply()?
                        .windows
                        .values()
                        .any(|w| w.retired);
                    let compact = match latest {
                        Some(head) => {
                            head.checkpoint().map_err(|_| SpendError::Signing)?.windows
                                != checkpoint.windows
                                || (retired
                                    && slot
                                        .confirmed
                                        .as_ref()
                                        .is_none_or(|c| c.event() != head.event()))
                        }
                        None => retired,
                    };
                    if !compact {
                        // Serve the largest remaining deficit first. A cold table
                        // gets one window for each proposer before the first seat
                        // gets its second and third reserve windows.
                        let Some(refill) = work
                            .refill
                            .iter()
                            .filter(|r| r.pairs > 0)
                            .max_by_key(|r| (r.pairs, std::cmp::Reverse(r.proposer)))
                        else {
                            live.exchange = None;
                            live.reconciled = true;
                            state.next_maintenance =
                                crate::clock::Instant::now() + std::time::Duration::from_secs(60);
                            return Ok(());
                        };
                        let facts = CreationFacts {
                            proposer: refill.proposer,
                            count: refill.pairs.min(32) as u8,
                            anchor: u32::try_from(now).map_err(|_| SpendError::Signing)?,
                            view: view.clone(),
                        };
                        return self.tally_queue_supply_read(
                            state,
                            supply_material::Intent::Prepare(facts),
                            lane,
                            marker,
                        );
                    }
                    checkpoint
                };
                let exchange = live.exchange.as_mut().ok_or(SpendError::Signing)?;
                let minted = envelope::build_original(
                    &self.stream,
                    &state.policy,
                    self.identity.my_slot,
                    &self.seal,
                    &self.publisher,
                    &checkpoint,
                    &mut self.runtime,
                )
                .map_err(|_| SpendError::Signing)?;
                let original = envelope::open_original(
                    &minted.event,
                    &self.stream,
                    &state.policy,
                    self.identity.my_slot,
                    self.publisher.public(),
                    window,
                )
                .map_err(|_| SpendError::Signing)?;
                let write = exchange
                    .start_publish(&mut self.ledger, original)
                    .map_err(exchange_error)?;
                state.completion = Some(signing::Completion::Checkpoint(write.dispatch(lane)));
                Ok(())
            }
            Progress::Confirmed => {
                if let Some(created) = &live.creation {
                    view.naming_eligible(&created.offer().header, &state.policy)
                        .map_err(|e| {
                            if matches!(
                                e,
                                crate::table::tally_chain::Error::Stale
                                    | crate::table::tally_chain::Error::Unavailable
                            ) {
                                SpendError::StaleChain
                            } else {
                                SpendError::Signing
                            }
                        })?;
                }
                let exchange = live.exchange.as_mut().ok_or(SpendError::Signing)?;
                if exchange.needs_confirmation_write() {
                    #[cfg(test)]
                    let reserved_lane = state.next_confirmation_lane.take();
                    #[cfg(not(test))]
                    let reserved_lane = None;
                    let Some(lane) = checkpoint_lane(reserved_lane)? else {
                        return Ok(());
                    };
                    let write = exchange
                        .start_confirmation(&mut self.ledger)
                        .map_err(exchange_error)?;
                    state.completion = Some(signing::Completion::Checkpoint(write.dispatch(lane)));
                    return Ok(());
                }
                let activation_lane = if live.creation.is_some() {
                    #[cfg(test)]
                    let reserved_lane = state.next_activation_lane.take();
                    #[cfg(not(test))]
                    let reserved_lane = None;
                    let Some(lane) = checkpoint_lane(reserved_lane)? else {
                        return Ok(());
                    };
                    Some(lane)
                } else {
                    None
                };
                let proof = live
                    .exchange
                    .take()
                    .ok_or(SpendError::Signing)?
                    .finish_recorded(&self.ledger)
                    .map_err(exchange_error)?;
                // Every relay accepted this publish.
                state.supply_refusals = 0;
                state.supply_retry_after = None;
                if let Some(created) = live.creation.take() {
                    let header = created
                        .offer()
                        .header
                        .id()
                        .map_err(|_| SpendError::Signing)?;
                    let checkpoint = proof.event(&self.ledger).map_err(exchange_error)?;
                    let write = live
                        .owner
                        .prepare_activation(&mut self.ledger, marker.as_ref(), created, &proof)
                        .map_err(supply_error)?;
                    state.completion = Some(signing::Completion::Activation {
                        runtime: live.owner.runtime(),
                        header,
                        checkpoint,
                        flight: write.dispatch(activation_lane.ok_or(SpendError::Signing)?),
                    });
                    return Ok(());
                }
                live.reconciled = true;
                Ok(())
            }
        }
    }
    fn tally_announce(
        &mut self,
        policy: &Policy,
        offer: &Offer,
        now: u64,
    ) -> Result<bool, SpendError> {
        let id = offer.header.id().map_err(|_| SpendError::Signing)?;
        let supply = self.ledger.tally_supply()?;
        let allocation = supply
            .windows
            .get(&id)
            .ok_or(SpendError::Signing)?
            .allocation;
        #[cfg(any(any(test, feature = "test-support"), debug_assertions))]
        if std::env::var_os("MDK_TALLY_TRACE").is_some() {
            // Public offer identity only. This records local advertisable supply,
            // never delivery, unused-slot authority, or a signing permission.
            if let Ok(bytes) = offer.encode() {
                eprintln!("Tally available owner={} proposer={} generation={} count={} header={} offer_sha256={}",
                    offer.header.owner, offer.header.proposer, offer.header.generation, offer.header.count,
                    crate::socket::event::lower_hex(&id), bitcoin::hashes::sha256::Hash::hash(&bytes));
                eprintln!(
                    "Tally creation header={} height={} block={} expires={}",
                    crate::socket::event::lower_hex(&id),
                    offer.header.created_height,
                    bitcoin::BlockHash::from_byte_array(offer.header.created_block),
                    offer.header.expires_height
                );
            }
        }
        if self.ledger.fixed_offer_is_owed(allocation)? {
            return Ok(true);
        }
        let slot = self
            .ledger
            .tally_checkpoint_slot((offer.header.policy, offer.header.owner_seal))?;
        let head = slot
            .latest()
            .map_err(|_| SpendError::Signing)?
            .ok_or(SpendError::Signing)?;
        if self.ledger.recently_delivered_tally_supply(
            allocation,
            head.event(),
            &self.relay_list_hash,
            now,
        )? {
            return Ok(true);
        }
        let body = offer.encode().map_err(|_| SpendError::Signing)?;
        let payload = Payload::FixedSigning {
            wallet_id: policy.wallet,
            unsigned_txid: Txid::all_zeros(),
            body,
        };
        let saved = self.ledger.fixed_own_offer(allocation)?;
        let seal = match saved {
            Some((_, seal)) => seal,
            None => build::build_seal(
                &self.stream,
                &self.seal,
                &payload,
                &policy.wallet,
                now,
                &mut self.runtime,
            )
            .map_err(|_| SpendError::Signing)?,
        };
        let opened = open::open_seal(&self.stream, &policy.wallet, &seal)
            .map_err(|_| SpendError::Signing)?;
        // This advisory SQL write has no signing authority. Refused optional
        // admission leaves the activated window intact and lets already
        // reserved payment work run; real storage failures still propagate.
        match self.ledger.tally_save_own_offer(offer, &opened) {
            Ok(_) => {}
            Err(LedgerError::Capacity) => return Ok(false),
            Err(error) => return Err(error.into()),
        }
        let original = envelope::open_original(
            &self.ledger.tally_checkpoint_event(head)?,
            &self.stream,
            policy,
            self.identity.my_slot,
            self.publisher.public(),
            Window {
                table_created: self.identity.table_created,
                backdate_margin: BACKDATE_MARGIN,
                now,
            },
        )
        .map_err(|_| SpendError::Signing)?;
        // This ordinary rewrap is advisory peer evidence. Only the exact c-tagged
        // original is accepted by the signing exchange as witness authority.
        let mut wrap = |sealed: &[u8]| {
            build::wrap_retained_seal(
                &self.stream,
                &self.publisher,
                &policy.wallet,
                sealed,
                now,
                &mut self.runtime,
            )
            .map_err(|_| SpendError::Signing)
        };
        let wraps = [wrap(&seal)?, wrap(original.seal())?];
        let rows = wraps.each_ref().map(|m| OutboxRow {
            event_id: &m.id,
            event_json: &m.event,
            created_at: now,
            size_class: m.event.len() as u32,
            relay_list_hash: &self.relay_list_hash,
        });
        let queued = self
            .ledger
            .enqueue_tally_supply(&rows, allocation, head.event());
        match queued {
            Ok(()) => {}
            // Retain any saved original seal for a later exact queue retry.
            Err(LedgerError::Capacity) => return Ok(false),
            Err(error) => return Err(error.into()),
        }
        for m in wraps {
            self.courier.publish(m.id, m.event, 0);
        }
        Ok(true)
    }
}
