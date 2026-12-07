//! Bounded advisory repair on the existing courier's finite observation lane.
//! Replaying a matching public original cannot create consent or private entry.
use super::super::fixed_status::retired_read::held::{HeldProof, ProofUse};
use super::*;
use crate::elapsed::Deadline as NativeDeadline;
use crate::elapsed::Instant;
use crate::{
    envelope::open::Opened,
    motion::{
        sign_protocol::{self, ManifestOffer},
        signing_context::{ApprovalCheck, Checked},
        tally_codec::Id,
    },
    table::seams::WalletView,
};
use std::{collections::VecDeque, sync::Arc, task::Poll, time::Duration};
const MAX_REQUESTS: usize = 64;
const MAX_QUEUED: usize = 32;
const TIMEOUT: Duration = Duration::from_secs(60);

/// Outcome of a bounded public evidence check, not a signing permission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TallyRepairState {
    /// No check has been requested in this runtime.
    NotRequested,
    /// Waiting for the finite read lane; its original deadline still applies.
    Queued,
    /// Reading and reauthenticating relevant table history.
    Reading,
    /// The bounded read was processed; missing signatures may still exist elsewhere.
    Finished,
    /// Time, capacity, revocation or priority work ended the check early.
    Incomplete,
}
/// Read-only check status; no absent result implies that old nonces are free.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TallyRepairStatus {
    /// Current bounded-check state.
    pub state: TallyRepairState,
    /// Relevant authenticated originals durably processed in this check.
    pub evidence: u32,
}
impl Default for TallyRepairStatus {
    fn default() -> Self {
        Self {
            state: TallyRepairState::NotRequested,
            evidence: 0,
        }
    }
}
struct Pending {
    proof: HeldProof,
    txid: Txid,
    started: Instant,
}
struct Discovery {
    txid: Txid,
    proof: HeldProof,
}

impl Discovery {
    fn new(txid: Txid) -> Self {
        Self {
            txid,
            proof: HeldProof::default(),
        }
    }
}

#[derive(Default)]
pub(in crate::table) struct Repair {
    queue: VecDeque<Pending>,
    reports: BTreeMap<Txid, TallyRepairStatus>,
    automatic: BTreeMap<Txid, BTreeSet<Id>>,
    interrupted: bool,
    discovery_after: Option<Txid>,
    discovery_complete: bool,
    rescan_after_pass: bool,
    discovery_paused: bool,
    discovery: Option<Discovery>,
    pub(in crate::table) active: Option<Scope>,
}
impl Repair {
    fn note_admission(&mut self, txid: Txid) {
        if self.discovery.as_ref().is_some_and(|d| d.txid == txid) {
            // Delivery reads the current set of originals again.
            return;
        }
        if self.discovery_complete && self.discovery.is_none() {
            self.discovery = Some(Discovery::new(txid));
            return;
        }
        // The protected index already contains this admission. Finish the
        // current pass before revisiting an arrival at or behind its cursor.
        // Repeated arrivals cannot rewind an in-progress pass or grow a list.
        if self
            .discovery_after
            .is_some_and(|after| txid.to_byte_array() <= after.to_byte_array())
        {
            self.rescan_after_pass = true;
        }
        self.discovery_complete = false;
    }

    fn interrupt_active(&mut self) {
        if let Some(scope) = self.active.take() {
            self.interrupted = true;
            self.reports.insert(
                scope.txid,
                TallyRepairStatus {
                    state: TallyRepairState::Incomplete,
                    evidence: scope.evidence,
                },
            );
        }
    }
    pub(super) fn stop(&mut self) {
        if self.discovery.take().is_some() {
            self.discovery_after = None;
            self.rescan_after_pass = false;
            self.discovery_complete = false;
        }
        self.interrupt_active();
        for p in self.queue.drain(..) {
            self.reports.insert(
                p.txid,
                TallyRepairStatus {
                    state: TallyRepairState::Incomplete,
                    evidence: 0,
                },
            );
        }
    }
    pub(super) fn pending(&self) -> bool {
        self.active.is_some()
            || !self.queue.is_empty()
            || self.discovery.is_some()
            || !self.discovery_complete
    }
    pub(super) fn status(&self, txid: &Txid) -> TallyRepairStatus {
        self.active
            .as_ref()
            .filter(|s| s.txid == *txid)
            .map_or_else(
                || self.reports.get(txid).copied().unwrap_or_default(),
                |s| TallyRepairStatus {
                    state: TallyRepairState::Reading,
                    evidence: s.evidence,
                },
            )
    }
    fn defer_setup(&mut self, pending: Pending) {
        self.reports.insert(
            pending.txid,
            TallyRepairStatus {
                state: TallyRepairState::Queued,
                evidence: 0,
            },
        );
        self.queue.push_front(pending);
    }

    fn enqueue(&mut self, txid: Txid, automatic: bool, proof: HeldProof) -> Result<(), SpendError> {
        if !automatic && self.active.as_ref().is_some_and(|s| s.txid == txid)
            || self.queue.iter().any(|p| p.txid == txid)
        {
            return Ok(());
        }
        if self.queue.len() >= MAX_QUEUED
            || !self.reports.contains_key(&txid) && self.reports.len() >= MAX_REQUESTS
        {
            return Err(SpendError::Store(LedgerError::Capacity));
        }
        let started = Instant::now().map_err(|_| LedgerError::Io)?;
        self.reports.insert(
            txid,
            TallyRepairStatus {
                state: TallyRepairState::Queued,
                evidence: 0,
            },
        );
        self.queue.push_back(Pending {
            proof,
            txid,
            started,
        });
        Ok(())
    }
}
/// One authenticated replay whose partials must all verify before admission.
struct ReplayApproval {
    event: Id,
    logical: Id,
    checked: Arc<Checked>,
    work: ApprovalCheck<Arc<Checked>>,
    result: Option<bool>,
}

/// Mutable only by the owning member/pump while its exact finite check lives.
pub(in crate::table) struct Scope {
    txid: Txid,
    sessions: Vec<Arc<Checked>>,
    approval: Option<ReplayApproval>,
    policies: BTreeMap<Id, Policy>,
    owners: BTreeSet<(Id, Id)>,
    started: Instant,
    observation: u64,
    seen: BTreeSet<Id>,
    bytes: usize,
    pages: usize,
    max_events: usize,
    max_bytes: usize,
    max_pages: usize,
    limited: bool,
    evidence: u32,
}
impl Scope {
    pub(in crate::table) fn live(&self) -> bool {
        !self.limited
            && self
                .started
                .elapsed()
                .is_ok_and(|elapsed| elapsed < TIMEOUT)
    }
    pub(in crate::table) fn wants(&self, id: &Id) -> bool {
        self.live()
            && (!self.seen.contains(id) || self.approval.as_ref().is_some_and(|a| a.event == *id))
    }
    pub(in crate::table) fn waiting_for_other_replay(&self, id: &Id) -> bool {
        self.live() && self.approval.as_ref().is_some_and(|a| a.event != *id)
    }
    pub(in crate::table) fn admit(&mut self, id: Id, bytes: usize) -> bool {
        if !self.wants(&id) || self.waiting_for_other_replay(&id) {
            return false;
        }
        // The courier retains an unfinished page. Retrying its exact event
        // resumes one proof; it cannot charge the same bytes or event twice.
        if self.approval.as_ref().is_some_and(|a| a.event == id) {
            return true;
        }
        if self.seen.len() >= self.max_events || bytes > self.max_bytes.saturating_sub(self.bytes) {
            self.limited = true;
            return false;
        }
        self.bytes += bytes;
        self.seen.insert(id);
        true
    }
    pub(in crate::table) fn pages(&mut self, count: usize) {
        self.pages = self.pages.saturating_add(count);
        self.limited |= self.pages > self.max_pages;
    }
    pub(in crate::table) fn unavailable(&mut self) {
        self.limited = true;
    }
    pub(in crate::table) fn applied(&mut self) {
        self.evidence = self.evidence.saturating_add(1);
    }
    fn approval_pending(&self) -> bool {
        self.live() && self.approval.as_ref().is_some_and(|a| a.result.is_none())
    }
    fn step_approval(&mut self) -> bool {
        if !self.approval_pending() {
            return false;
        }
        let approval = self.approval.as_mut().expect("pending approval");
        crate::table::member::fixed_session::measure_public_work("repair-approval-step", || {
            match approval.work.step() {
                Ok(Poll::Pending) => {}
                Ok(Poll::Ready(proof)) => {
                    approval.checked.remember_public_approval(&proof);
                    approval.result = Some(true);
                }
                Err(_) => approval.result = Some(false),
            }
        });
        true
    }

    pub(in crate::table) fn matches(&mut self, event: Id, opened: &Opened) -> Poll<bool> {
        if !self.live() {
            return Poll::Ready(false);
        }
        if let Some(read) = &self.approval {
            if read.event != event {
                return Poll::Pending;
            }
            if read.logical != opened.logical_id {
                self.approval = None;
                return Poll::Ready(false);
            }
            let Some(result) = read.result else {
                return Poll::Pending;
            };
            self.approval = None;
            return Poll::Ready(result);
        }
        Poll::Ready(match &opened.payload {
            Payload::FixedSigning {
                wallet_id,
                unsigned_txid,
                body,
            } if *wallet_id == self.sessions[0].profile().wallet => {
                if *unsigned_txid == Txid::all_zeros() {
                    let Ok(cp) = sign_protocol::decode_checkpoint(body) else {
                        return Poll::Ready(false);
                    };
                    let Some(policy) = self.policies.get(&cp.policy) else {
                        return Poll::Ready(false);
                    };
                    self.owners.contains(&(cp.policy, cp.owner))
                        && opened.author.serialize() == cp.owner
                        && policy
                            .roster
                            .iter()
                            .position(|p| p.0 == cp.owner)
                            .is_some_and(|owner| cp.validate_for(policy, owner as u8).is_ok())
                } else if *unsigned_txid == self.txid {
                    let Ok(approval) = sign_protocol::Approval::decode(body) else {
                        return Poll::Ready(false);
                    };
                    let Some(checked) = self.sessions.iter().find(|s| s.id() == approval.manifest)
                    else {
                        return Poll::Ready(false);
                    };
                    if checked.profile().owners.get(approval.author as usize)
                        != Some(&opened.author.serialize())
                    {
                        return Poll::Ready(false);
                    }
                    if checked
                        .cached_public_approval(&approval, approval.author)
                        .is_some()
                    {
                        return Poll::Ready(true);
                    }
                    let checked = Arc::clone(checked);
                    let author = approval.author;
                    let Ok(work) = ApprovalCheck::new(Arc::clone(&checked), approval, author)
                    else {
                        return Poll::Ready(false);
                    };
                    self.approval = Some(ReplayApproval {
                        event,
                        logical: opened.logical_id,
                        checked,
                        work,
                        result: None,
                    });
                    return Poll::Pending;
                } else {
                    false
                }
            }
            // The ordinary production completion verifier still checks every
            // Bitcoin input before this candidate can become a public result.
            Payload::PsbtWithTerms {
                wallet_id,
                unsigned_txid,
                ..
            } => *wallet_id == self.sessions[0].profile().wallet && *unsigned_txid == self.txid,
            _ => false,
        })
    }
}
impl Member {
    fn tally_prune_repairs(&mut self) -> Result<(), SpendError> {
        let keys = self
            .tally
            .as_ref()
            .map(|s| s.repair.reports.keys().copied().collect::<Vec<_>>())
            .unwrap_or_default();
        for txid in keys {
            if self.ledger.is_settled(&txid)?
                || self
                    .ledger
                    .proposal_lifecycle(&txid)?
                    .is_none_or(|s| s.closed() || s.quorum_complete)
            {
                let repair = &mut self.tally.as_mut().ok_or(SpendError::NotFormed)?.repair;
                if repair.active.as_ref().is_none_or(|s| s.txid != txid)
                    && !repair.queue.iter().any(|p| p.txid == txid)
                {
                    repair.reports.remove(&txid);
                    repair.automatic.remove(&txid);
                }
            }
        }
        Ok(())
    }
    #[cfg(test)]
    /// Current outcome of this runtime's bounded check. Never a claim about
    /// unseen signatures or the private usability of a nonce.
    pub fn tally_repair_status(&self, txid: &Txid) -> Option<TallyRepairStatus> {
        self.tally.as_ref().map(|s| s.repair.status(txid))
    }
    /// Borrow only the existing, live public cut. An actual payment continuation
    /// retains priority; expired, interrupted or complete repair cannot create a
    /// new read or acquire a fresh deadline through the chain-pending poll path.
    pub(in crate::table::member) fn tally_repair_public_read(
        &self,
    ) -> Option<(u64, NativeDeadline)> {
        if self.tally_payment_continuation_pending() {
            return None;
        }
        let scope = self.tally.as_ref()?.repair.active.as_ref()?;
        if !scope.live() || !self.courier.observation_pollable(scope.observation) {
            return None;
        }
        Some((
            scope.observation,
            self.courier.observation_deadline(scope.observation)?,
        ))
    }
    /// Read-only qualification diagnostics. This neither services a proof or
    /// storage turn nor renews the original repair deadline.
    #[cfg(any(test, feature = "test-support"))]
    pub fn tally_test_repair_probe(&self, txid: &Txid) -> Option<String> {
        let repair = &self.tally.as_ref()?.repair;
        let queued_ms = repair
            .queue
            .iter()
            .find(|p| p.txid == *txid)
            .and_then(|p| p.started.elapsed().ok())
            .map(|d| d.as_millis());
        let active = repair.active.as_ref().filter(|s| s.txid == *txid).map(|s| {
            let progress = self
                .courier
                .observation_progress(s.observation)
                .map(|p| (p.processed_routes, p.requested_routes));
            (
                s.started.elapsed().ok().map(|d| d.as_millis()),
                s.live(),
                s.limited,
                (s.seen.len(), s.max_events),
                (s.bytes, s.max_bytes),
                (s.pages, s.max_pages),
                s.approval.is_some(),
                progress,
            )
        });
        let approval_pending = repair.active.as_ref().is_some_and(Scope::approval_pending);
        Some(format!("status={:?} queued_ms={queued_ms:?} active_age_live_limited_events_bytes_pages_approval_routes={active:?} discovery_paused={} approval_pending={approval_pending} proof_ready={} fixed_inbox={} vector={} storage={} public_ready={}",
            repair.status(txid), repair.discovery_paused, self.repair_proof_ready(),
            self.fixed_inbox_check.is_some(), self.tally_has_inflight_vector(),
            self.storage_pending(), self.public_inbox_continuation_ready()))
    }
    /// Request one bounded public check. Duplicate clicks join the existing
    /// check; this method never records approval or generates new nonce supply.
    /// Queued acknowledges the request. Its original proofs run on later turns;
    /// a failed proof ends it as Incomplete before any relay observation begins.
    pub fn request_tally_repair(
        &mut self,
        wallet: &impl WalletView,
        txid: &Txid,
    ) -> Result<TallyRepairStatus, SpendError> {
        self.ensure_usable()?;
        self.tally_prune_repairs()?;
        let repair = &self.tally.as_ref().ok_or(SpendError::NotFormed)?.repair;
        if repair
            .active
            .as_ref()
            .is_some_and(|scope| scope.txid == *txid)
            || repair.queue.iter().any(|pending| pending.txid == *txid)
        {
            return Ok(repair.status(txid));
        }
        let sources = self.held_sources(txid)?;
        if sources.is_empty() || self.ledger.is_settled(txid)? {
            return Err(SpendError::NoSuchMotion);
        }
        if self
            .proposal_inputs(txid)?
            .iter()
            .any(|coin| wallet.resolve(coin).is_none())
        {
            return Err(SpendError::UnknownInput);
        }
        let mut originals = BTreeSet::new();
        for source in sources {
            // Hash the current authenticated encoding to suppress duplicate
            // discovery even if this request expires before its public proof.
            // Scope setup reopens and verifies every original before any read.
            let id = sign_protocol::digest(b"object", &source.bytes);
            if source.id.is_some_and(|expected| expected != id) {
                return Err(SpendError::Store(LedgerError::ContextMismatch));
            }
            originals.insert(id);
        }
        let repair = &mut self.tally.as_mut().ok_or(SpendError::NotFormed)?.repair;
        repair.enqueue(*txid, false, HeldProof::default())?;
        repair.automatic.entry(*txid).or_default().extend(originals);
        Ok(repair.status(txid))
    }
    pub(in crate::table::member) fn tally_note_repair_admission(&mut self, txid: Txid) {
        if let Some(state) = &mut self.tally {
            state.repair.note_admission(txid);
        }
    }

    pub(in crate::table::member) fn repair_proof_ready(&self) -> bool {
        self.tally.as_ref().is_some_and(|s| {
            let repair = &s.repair;
            if self.fixed_inbox_check.is_some()
                || self.tally_has_inflight_vector()
                || repair.discovery_paused
            {
                return false;
            }
            if let Some(scope) = &repair.active {
                return scope.approval_pending();
            }
            match repair.queue.front() {
                Some(p) => {
                    p.started.elapsed().is_ok_and(|elapsed| elapsed < TIMEOUT) && p.proof.pending()
                }
                None => repair.discovery.as_ref().is_some_and(|d| d.proof.pending()),
            }
        })
    }

    pub(in crate::table::member) fn step_repair_proof_until(
        &mut self,
        now: u64,
        deadline: NativeDeadline,
    ) -> Result<bool, SpendError> {
        if !self.repair_proof_ready() || deadline.remaining().is_err() {
            return Ok(false);
        }
        if self
            .ledger
            .signing_delivery_other_read(&Txid::all_zeros(), now)?
        {
            self.tally
                .as_mut()
                .ok_or(SpendError::NotFormed)?
                .repair
                .discovery_paused = true;
            return Ok(false);
        }
        if deadline.remaining().is_err() {
            return Ok(false);
        }
        let repair = &mut self.tally.as_mut().ok_or(SpendError::NotFormed)?.repair;
        if let Some(scope) = &mut repair.active {
            return Ok(scope.step_approval());
        }
        Ok(match repair.queue.front_mut() {
            Some(p) => p.started.elapsed().is_ok_and(|elapsed| elapsed < TIMEOUT) && p.proof.step(),
            None => repair.discovery.as_mut().is_some_and(|d| d.proof.step()),
        })
    }

    fn discover_repair(
        &mut self,
        wallet: &impl WalletView,
        budget: &mut super::super::receive::Budget,
    ) -> Result<(), SpendError> {
        self.tally_prune_repairs()?;
        let repair = &mut self.tally.as_mut().ok_or(SpendError::NotFormed)?.repair;
        if repair.discovery.is_none() && !repair.discovery_complete {
            if let Some(txid) = self
                .ledger
                .tally_next_repair_payment(repair.discovery_after)?
            {
                repair.discovery_after = Some(txid);
                repair.discovery = Some(Discovery::new(txid));
            } else if std::mem::take(&mut repair.rescan_after_pass) {
                repair.discovery_after = None;
            } else {
                repair.discovery_complete = true;
            }
        }
        let Some(mut candidate) = repair.discovery.take() else {
            return Ok(());
        };
        let txid = candidate.txid;
        if self.ledger.is_settled(&txid)?
            || self
                .ledger
                .proposal_lifecycle(&txid)?
                .is_none_or(|p| p.closed() || p.quorum_complete)
        {
            return Ok(());
        }

        if !budget.permits_work() {
            self.tally
                .as_mut()
                .ok_or(SpendError::NotFormed)?
                .repair
                .discovery = Some(candidate);
            return Ok(());
        }
        if candidate.proof.step() {
            self.tally
                .as_mut()
                .ok_or(SpendError::NotFormed)?
                .repair
                .discovery = Some(candidate);
            return Ok(());
        }
        let evidence = match self.observe_owned_held_proofs(
            wallet,
            &txid,
            &mut candidate.proof,
            ProofUse::Discovery,
        )? {
            std::task::Poll::Pending => {
                self.tally
                    .as_mut()
                    .ok_or(SpendError::NotFormed)?
                    .repair
                    .discovery = Some(candidate);
                return Ok(());
            }
            std::task::Poll::Ready(evidence) => evidence,
        };
        let mut missing = self.missing_repair_manifests(&evidence);
        let repair = &mut self.tally.as_mut().ok_or(SpendError::NotFormed)?.repair;
        missing.retain(|id| {
            !repair
                .automatic
                .get(&txid)
                .is_some_and(|ids| ids.contains(id))
        });
        if !missing.is_empty() {
            if repair.automatic.get(&txid).map_or(0, |ids| ids.len()) + missing.len() > 20 {
                return Err(SpendError::Store(LedgerError::Capacity));
            }
            repair.enqueue(txid, true, candidate.proof)?;
            repair.automatic.entry(txid).or_default().extend(missing);
        }
        Ok(())
    }
    /// Whether an active repair read owns this courier observation. A repair
    /// ends its own walk when it finishes or runs out of time.
    pub(in crate::table::member) fn tally_repair_owns_observation(&self, observation: u64) -> bool {
        self.tally
            .as_ref()
            .and_then(|state| state.repair.active.as_ref())
            .is_some_and(|scope| scope.observation == observation)
    }
    /// Signing handoff owns priority. Retiring this read cannot restart its
    /// deadline or erase the positive public originals it already retained.
    pub(in crate::table::member) fn tally_interrupt_repair(&mut self) {
        if let Some(state) = &mut self.tally {
            state.repair.discovery_paused = true;
            state.repair.interrupt_active();
            if state.repair.interrupted {
                self.courier.interrupt_observation();
                state.repair.interrupted = false;
            }
        }
    }
    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_expire_repair(&mut self) {
        let repair = &mut self.tally.as_mut().unwrap().repair;
        if let Some(scope) = &mut repair.active {
            scope.started = Instant::now().unwrap().checked_sub(TIMEOUT).unwrap();
        }
        for pending in &mut repair.queue {
            pending.started = Instant::now().unwrap().checked_sub(TIMEOUT).unwrap();
        }
    }
    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_repair_event_limit(&mut self, limit: usize) {
        self.tally
            .as_mut()
            .unwrap()
            .repair
            .active
            .as_mut()
            .unwrap()
            .max_events = limit;
    }
    #[cfg(test)]
    pub(in crate::table::member) fn tally_repair_turn(
        &mut self,
        wallet: &impl WalletView,
        now: u64,
        deadline: Option<NativeDeadline>,
    ) -> Result<(), SpendError> {
        self.tally_repair_turn_with_budget(
            wallet,
            now,
            &mut super::super::receive::Budget::new(deadline),
        )
    }

    pub(in crate::table::member) fn tally_repair_turn_with_budget(
        &mut self,
        wallet: &impl WalletView,
        now: u64,
        budget: &mut super::super::receive::Budget,
    ) -> Result<(), SpendError> {
        let Some(state) = &mut self.tally else {
            return Ok(());
        };
        if state.repair.interrupted {
            self.courier.interrupt_observation();
            state.repair.interrupted = false;
        }
        state.repair.queue.retain(|p| {
            if p.started.elapsed().is_ok_and(|elapsed| elapsed < TIMEOUT) {
                true
            } else {
                state.repair.reports.insert(
                    p.txid,
                    TallyRepairStatus {
                        state: TallyRepairState::Incomplete,
                        evidence: 0,
                    },
                );
                false
            }
        });
        self.courier.observation_processed();
        if let Some(scope) = &state.repair.active {
            let finished = self
                .courier
                .observation_progress(scope.observation)
                .is_some_and(|p| p.processed_routes == p.requested_routes);
            if finished
                || !scope.live()
                || self
                    .courier
                    .observation_progress(scope.observation)
                    .is_none()
            {
                let scope = state.repair.active.take().expect("checked active repair");
                let live = scope.live();
                #[cfg(any(any(test, feature = "test-support"), debug_assertions))]
                if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                    eprintln!(
                        "Tally repair end: txid={} age_ms={:?} finished={finished} live={live} limited={} events={}/{} bytes={}/{} pages={}/{} evidence={} observation_present={}",
                        scope.txid,
                        scope.started.elapsed().ok().map(|d| d.as_millis()),
                        scope.limited,
                        scope.seen.len(), scope.max_events,
                        scope.bytes, scope.max_bytes,
                        scope.pages, scope.max_pages,
                        scope.evidence,
                        self.courier.observation_progress(scope.observation).is_some(),
                    );
                }
                state.repair.reports.insert(
                    scope.txid,
                    TallyRepairStatus {
                        state: if finished && live {
                            TallyRepairState::Finished
                        } else {
                            TallyRepairState::Incomplete
                        },
                        evidence: scope.evidence,
                    },
                );
                self.courier.interrupt_observation();
            }
            return Ok(());
        }
        // Expiration/cancellation above is always cheap and remains live even
        // when another unit consumed the turn. New discovery/verification/read
        // setup must wait for a turn that still has its cooperative budget.
        if !budget.permits_work() {
            return Ok(());
        }
        state.repair.discovery_paused = self
            .ledger
            .signing_delivery_other_read(&Txid::all_zeros(), now)?;
        if state.repair.discovery_paused {
            return Ok(());
        }
        if state.repair.queue.is_empty() {
            if state.repair.discovery.is_some() || !state.repair.discovery_complete {
                match self.discover_repair(wallet, budget) {
                    Ok(()) | Err(SpendError::Store(LedgerError::Capacity)) => {}
                    Err(e) if e.payment_scoped() => {}
                    Err(e) => return Err(e),
                }
            }
            return Ok(());
        }
        let mut pending = state
            .repair
            .queue
            .pop_front()
            .ok_or(SpendError::InvalidPayment)?;
        if pending
            .started
            .elapsed()
            .map_or(true, |elapsed| elapsed >= TIMEOUT)
        {
            state.repair.reports.insert(
                pending.txid,
                TallyRepairStatus {
                    state: TallyRepairState::Incomplete,
                    evidence: 0,
                },
            );
            return Ok(());
        }
        // A popped request must never remain displayed as queued when setup
        // fails. Public evidence remains retryable, but no partial setup owns
        // a live check or a signing permission.
        self.tally
            .as_mut()
            .ok_or(SpendError::NotFormed)?
            .repair
            .reports
            .insert(
                pending.txid,
                TallyRepairStatus {
                    state: TallyRepairState::Incomplete,
                    evidence: 0,
                },
            );
        if self.ledger.is_settled(&pending.txid)? {
            return Ok(());
        }
        if !budget.permits_work() {
            self.tally
                .as_mut()
                .ok_or(SpendError::NotFormed)?
                .repair
                .defer_setup(pending);
            return Ok(());
        }
        let roots = if pending.proof.step() {
            std::task::Poll::Pending
        } else {
            self.observe_owned_held_proofs(
                wallet,
                &pending.txid,
                &mut pending.proof,
                ProofUse::ScopeRoots,
            )?
        };
        let sessions = match roots {
            std::task::Poll::Ready(evidence) => evidence.sessions,
            std::task::Poll::Pending => {
                self.tally
                    .as_mut()
                    .ok_or(SpendError::NotFormed)?
                    .repair
                    .defer_setup(pending);
                return Ok(());
            }
        };
        if sessions.is_empty() {
            return Ok(());
        }
        let mut policies = BTreeMap::new();
        let mut owners = BTreeSet::new();
        for s in &sessions {
            let policy = self.ledger.tally_policy_for_manifest(s.manifest())?;
            for offer in &s.manifest().offers {
                if let ManifestOffer::Tally(o) = offer {
                    owners.insert((o.header.policy, o.header.owner_seal));
                }
            }
            policies.insert(policy.id().map_err(|_| SpendError::InvalidPayment)?, policy);
        }
        if pending
            .started
            .elapsed()
            .map_or(true, |elapsed| elapsed >= TIMEOUT)
        {
            return Ok(());
        }
        // The explicit check shares the finite read lane with ordinary history.
        // Its priority uses the original request start, including queued proof
        // setup. A signing handoff still interrupts it, and neither another
        // turn nor a duplicate request can extend this bound.
        let read_deadline =
            NativeDeadline::from_start(pending.started, TIMEOUT).map_err(|_| LedgerError::Io)?;
        let observation = self.ledger.next_signing_observation()?;
        // Repair does not consume the durable signing-observation sequence.
        // A forced replacement increments the existing page epoch, including
        // when a later signing handoff legitimately uses this same sequence.
        self.courier.interrupt_observation();
        self.courier
            .begin_fresh_observation(observation, now)
            .map_err(|_| SpendError::Signing)?;
        self.courier
            .prioritize_observation(observation, read_deadline);
        let scope = Scope {
            txid: pending.txid,
            sessions,
            approval: None,
            owners,
            max_events: policies
                .values()
                .map(|p| p.max_events as usize)
                .min()
                .unwrap_or(8192)
                .min(8192),
            max_bytes: policies
                .values()
                .map(|p| usize::try_from(p.max_bytes).unwrap_or(usize::MAX))
                .min()
                .unwrap_or(64 * 1024 * 1024)
                .min(64 * 1024 * 1024),
            max_pages: policies
                .values()
                .map(|p| p.max_pages as usize)
                .min()
                .unwrap_or(512)
                .min(512),
            policies,
            started: pending.started,
            observation,
            seen: BTreeSet::new(),
            bytes: 0,
            pages: 0,
            limited: false,
            evidence: 0,
        };
        self.tally
            .as_mut()
            .ok_or(SpendError::NotFormed)?
            .repair
            .active = Some(scope);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tally_repair_new_admissions_preserve_the_finite_scan_cursor() {
        let id = |n| Txid::from_byte_array([n; 32]);
        let mut repair = Repair {
            discovery_complete: true,
            discovery_after: Some(id(5)),
            ..Repair::default()
        };
        repair.note_admission(id(8));
        assert_eq!(repair.discovery.as_ref().unwrap().txid, id(8));
        repair.note_admission(id(9));
        assert!(!repair.discovery_complete && !repair.rescan_after_pass);
        for _ in 0..100 {
            repair.note_admission(id(2));
            repair.note_admission(id(8));
        }
        assert_eq!(repair.discovery_after, Some(id(5)));
        assert_eq!(repair.discovery.as_ref().unwrap().txid, id(8));
        assert!(repair.rescan_after_pass && repair.queue.is_empty() && repair.reports.is_empty());
        repair.stop();
        assert!(repair.discovery.is_none() && repair.discovery_after.is_none());
        assert!(
            repair.pending(),
            "the interrupted cold discovery can be reconstructed on the next pass"
        );
    }

    #[test]
    fn tally_repair_queue_is_bounded_and_clicks_cannot_renew_the_deadline() {
        let mut r = Repair {
            discovery_complete: true,
            ..Repair::default()
        };
        let txid = Txid::from_byte_array([1; 32]);
        r.enqueue(txid, false, HeldProof::default()).unwrap();
        r.queue[0].started = Instant::now()
            .unwrap()
            .checked_sub(Duration::from_secs(30))
            .unwrap();
        let original = r.queue[0].started;
        for _ in 0..100 {
            r.enqueue(txid, false, HeldProof::default()).unwrap();
        }
        assert_eq!(r.queue.len(), 1);
        assert_eq!(r.queue[0].started, original);
        for n in 2..=MAX_QUEUED as u8 {
            r.enqueue(Txid::from_byte_array([n; 32]), false, HeldProof::default())
                .unwrap();
        }
        assert_eq!(
            r.enqueue(Txid::from_byte_array([88; 32]), false, HeldProof::default()),
            Err(SpendError::Store(LedgerError::Capacity))
        );
        r.stop();
        assert!(r.queue.is_empty());
        assert!(r
            .reports
            .values()
            .all(|s| s.state == TallyRepairState::Incomplete));
        assert!(!r.pending());
    }
}
