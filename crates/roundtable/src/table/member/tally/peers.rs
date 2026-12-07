use super::*;
use crate::elapsed::Instant as NativeInstant;
use crate::motion::{
    sign_protocol,
    signing_context::{Context, PreparedProposal},
};
use crate::store::orderings::StoredMotion;
use crate::table::member::TallyProposalReadiness as Readiness;
/// Identity of one in-memory advisory read, not permission to sign or renew it.
/// Retaining this token cannot retain a transport or wallet execution owner.
#[derive(Clone)]
pub struct TallyPeerRead(Arc<()>);

pub(super) struct Pending {
    identity: Arc<()>,
    owner: u8,
    started: NativeInstant,
    exchange: Exchange<RuntimeLink>,
}
impl Member {
    /// Capture only the currently open advisory read. The opaque token cannot
    /// create a read or grant any authority; polling still checks all fences.
    pub fn tally_peer_read_token(&self) -> Option<TallyPeerRead> {
        self.tally
            .as_ref()?
            .peer_pending
            .as_ref()
            .map(|read| TallyPeerRead(read.identity.clone()))
    }

    /// Poll only the original read captured by this admitted host operation.
    /// A completed/replaced read or another Member never matches this token.
    pub fn poll_tally_peer_read_exact(
        &mut self,
        original: &TallyPeerRead,
        now: u64,
    ) -> Result<bool, SpendError> {
        if self
            .tally
            .as_ref()
            .and_then(|s| s.peer_pending.as_ref())
            .is_none_or(|read| !Arc::ptr_eq(&read.identity, &original.0))
        {
            return Ok(false);
        }
        self.poll_tally_peer_read(now)
    }

    /// Test-only flush observation; it does not consume the queued reply.
    #[cfg(any(test, feature = "test-support"))]
    pub fn tally_test_peer_request_flushed(&self) -> bool {
        self.tally
            .as_ref()
            .and_then(|s| s.peer_pending.as_ref())
            .is_some_and(|p| p.exchange.test_request_flushed())
    }

    pub(in crate::table::member) fn tally_peer_receipt_ready(&self) -> bool {
        self.receive_job.is_none()
            && self.tally.as_ref().is_some_and(|state| {
                state.want_peers
                    && state.completion.is_none()
                    && state.peer_pending.as_ref().is_some_and(|pending| {
                        pending.started.elapsed().is_ok_and(|age| {
                            age < std::time::Duration::from_millis(u64::from(
                                state.policy.timeout_ms,
                            ))
                        }) && pending.exchange.peer_receipt_ready()
                    })
            })
    }

    /// Integration fixture: start the ordinary read without inventing a payment
    /// or approval. The read still uses real policy, owner and transport leases.
    #[cfg(any(test, feature = "test-support"))]
    pub fn tally_test_begin_peer_read(&mut self, now: u64) -> Result<(), SpendError> {
        self.ensure_usable()?;
        let mut state = self.tally.take().ok_or(SpendError::NotFormed)?;
        assert!(state.peer_pending.is_none());
        state.want_peers = true;
        state.peers.clear();
        state.peer_failed.clear();
        let result = self.tally_peer_turn(&mut state, now);
        self.tally = Some(state);
        result
    }

    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_has_prefetched_peer(&self) -> bool {
        self.tally
            .as_ref()
            .is_some_and(|state| state.peer_next.is_some())
    }

    /// Integration fixture: identify the original read without exposing payloads.
    #[cfg(any(test, feature = "test-support"))]
    pub fn tally_test_pending_peer(&self) -> Option<(u8, NativeInstant)> {
        self.tally
            .as_ref()?
            .peer_pending
            .as_ref()
            .map(|p| (p.owner, p.started))
    }

    /// Integration fixture: inspect a completed read using its real live checks.
    #[cfg(any(test, feature = "test-support"))]
    pub fn tally_test_peer_current(&self, owner: u8) -> bool {
        self.tally
            .as_ref()
            .and_then(|s| s.peers.get(&owner))
            .is_some_and(|p| p.current(&self.ledger))
    }

    /// Fixture precondition only: flushed request and unconsumed incoming prefix.
    /// Does not consume a response or construct any usable peer proof.
    #[cfg(any(test, feature = "test-support"))]
    pub fn tally_test_peer_reply_queued(&mut self) -> bool {
        self.tally
            .as_mut()
            .and_then(|s| s.peer_pending.as_mut())
            .is_some_and(|p| p.exchange.test_reply_queued())
    }

    #[cfg(test)]
    pub(in crate::table::member) fn tally_test_expire_pending_peer(&mut self) {
        let state = self.tally.as_mut().unwrap();
        state.peer_pending.as_mut().unwrap().started = NativeInstant::now()
            .unwrap()
            .checked_sub(std::time::Duration::from_millis(u64::from(
                state.policy.timeout_ms,
            )))
            .unwrap();
    }

    /// Poll one already-open public peer read on nonblocking links. No new
    /// discovery, chain acquisition, nonce allocation or signing is started.
    /// The host must dispatch any queued peer storage under its original
    /// execution token and adopt its receipt before polling this read again.
    /// Returns false when no eligible read exists or a completion is still owed.
    pub fn poll_tally_peer_read(&mut self, now: u64) -> Result<bool, SpendError> {
        if self.receive_job.is_some()
            || self.tally.as_ref().is_none_or(|state| {
                !state.want_peers
                    || state.completion.is_some()
                    || state
                        .peer_pending
                        .as_ref()
                        .is_none_or(|p| !p.exchange.asynchronous())
            })
        {
            return Ok(false);
        }
        self.ensure_usable()?;
        self.validate_tally_policy()?;
        let mut state = self.tally.take().ok_or(SpendError::NotFormed)?;
        let result = self.tally_progress_pending_peer(&mut state, now);
        self.tally = Some(state);
        result.map(|()| true)
    }

    fn tally_progress_pending_peer(
        &mut self,
        state: &mut State,
        now: u64,
    ) -> Result<(), SpendError> {
        if let Some(mut pending) = state.peer_pending.take() {
            // Use the already-bound read deadline. A separate five-second
            // cutoff could expire between real host turns while Bitcoin I/O ran.
            if pending.started.elapsed().map_or(true, |age| {
                age >= std::time::Duration::from_millis(u64::from(state.policy.timeout_ms))
            }) {
                #[cfg(any(test, feature = "test-support"))]
                if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                    eprintln!(
                        "Tally peer {} timed out for seat {}",
                        pending.owner, self.identity.my_slot
                    );
                }
                state
                    .peer_failed
                    .insert(pending.owner, crate::clock::Instant::now());
                return Ok(());
            }
            #[cfg(test)]
            if let Some(lane) = state.next_observation_lane.take() {
                pending.exchange.test_observation_lane(lane);
            }
            let progress = exchange_progress(
                &mut pending.exchange,
                &mut self.ledger,
                &self.publisher,
                now,
                &mut self.runtime,
                &mut state.completion,
            );
            // Adoption checks the read's authority once more. A relay can close
            // its socket, or the read's deadline can pass, between the last
            // relay's answer and that check. That is the same unavailable read
            // as a loss one step earlier, never a fault of this member: the
            // host ends the session on an error from this poll.
            let failure = match progress {
                Ok(Some(Progress::Recovered)) => match pending.exchange.finish_peer(&self.ledger) {
                    Ok(proof) => {
                        state.peers.insert(proof.owner(), proof);
                        return Ok(());
                    }
                    Err(error) => error,
                },
                Ok(None) | Ok(Some(Progress::Waiting)) => {
                    state.peer_pending = Some(pending);
                    return Ok(());
                }
                Ok(Some(Progress::Confirmed)) => return Err(SpendError::Signing),
                Err(error) => error,
            };
            if let tally_exchange::Error::Storage(e) = failure {
                return Err(e.into());
            }
            #[cfg(any(test, feature = "test-support"))]
            if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                eprintln!(
                    "Tally peer {} for seat {}: {failure:?}",
                    pending.owner, self.identity.my_slot
                );
            }
            state
                .peer_failed
                .insert(pending.owner, crate::clock::Instant::now());
        }
        Ok(())
    }

    pub(super) fn tally_peer_turn(
        &mut self,
        state: &mut State,
        now: u64,
    ) -> Result<(), SpendError> {
        if !state.want_peers {
            return Ok(());
        }
        self.ensure_tally_runtime(state)?;
        state.peers.retain(|_, p| p.current(&self.ledger));
        state
            .peer_failed
            .retain(|_, t| t.elapsed() < std::time::Duration::from_secs(30));
        if state.peer_pending.is_none() {
            state.peer_pending = state.peer_next.take();
        }
        if state.peer_pending.is_none() {
            state.peer_pending = self.tally_start_peer_read(state, now)?;
            return Ok(());
        }

        // A 3-of-5 proposer needs two *simultaneously live* remote proofs.
        // Overlap two independent network reads. Their storage completions
        // are still serialized by Member, and each keeps its original owner,
        // token and deadline. A narrow exact poll never starts a successor.
        if state.policy.roster.len() > 3
            && state
                .peer_pending
                .as_ref()
                .is_some_and(|p| p.exchange.asynchronous())
        {
            if state.peer_next.is_none() {
                state.peer_next = self.tally_start_peer_read(state, now)?;
            }
            if state.peer_next.is_some()
                && !state
                    .peer_pending
                    .as_ref()
                    .is_some_and(|p| p.exchange.peer_receipt_ready())
            {
                std::mem::swap(&mut state.peer_pending, &mut state.peer_next);
            }
        }
        self.tally_progress_pending_peer(state, now)
    }

    fn tally_start_peer_read(
        &mut self,
        state: &mut State,
        now: u64,
    ) -> Result<Option<Pending>, SpendError> {
        let n = state.policy.roster.len() as u8;
        // One bounded visit per owner, including explicit unavailable results.
        // Healthy FROST alternatives are all considered; one unavailable owner
        // may remove itself from selection but cannot grant stale cached supply.
        let owner = (1..=n).map(|i| (state.peer_after + i) % n).find(|owner| {
            *owner != self.identity.my_slot
                && !state
                    .peer_pending
                    .as_ref()
                    .is_some_and(|p| p.owner == *owner)
                && !state.peer_failed.contains_key(owner)
                && state
                    .peers
                    .get(owner)
                    .is_none_or(|p| p.refresh_due(&self.ledger))
        });
        let Some(owner) = owner else {
            return Ok(None);
        };
        let started = NativeInstant::now().map_err(|_| crate::store::LedgerError::Io)?;
        state.peer_after = owner;
        let links = match state
            .policy
            .relays
            .iter()
            .map(|url| self.runtime.tally_connect(url))
            .collect::<Result<Vec<_>, _>>()
        {
            Ok(links) => links,
            Err(_) => {
                state
                    .peer_failed
                    .insert(owner, crate::clock::Instant::now());
                return Ok(None);
            }
        };
        let live = state.live.as_mut().ok_or(SpendError::Signing)?;
        let exchange = live
            .writer
            .begin(
                Config {
                    policy: &state.policy,
                    stream: &self.stream,
                    owner,
                    window: Window {
                        table_created: self.identity.table_created,
                        backdate_margin: BACKDATE_MARGIN,
                        now,
                    },
                    mode: Mode::PeerInventory {
                        reader: self.identity.my_slot,
                    },
                },
                &self.ledger,
                links,
                &mut self.runtime,
            )
            .map_err(exchange_error)?;
        Ok(Some(Pending {
            identity: Arc::new(()),
            owner,
            started,
            exchange,
        }))
    }
    pub(in crate::table::member) fn tally_proposer_plan(
        &mut self,
        context: &Context,
        stored: &StoredMotion,
    ) -> Result<Option<PreparedProposal>, SpendError> {
        match self.tally_select_proposer_plan(context, stored) {
            Ok(plan) => Ok(Some(plan)),
            Err(SpendError::SigningDataNotReady(_)) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Schedule discovery for the selected payment without assessing a plan.
    /// Repeating the same intent preserves its pending read and original dates;
    /// only ordinary owned service performs network work. This grants no
    /// readiness or signing permission. Hosts must obtain current status and
    /// approval through their existing independently authenticated paths.
    pub fn schedule_tally_proposal_discovery(
        &mut self,
        txid: &bitcoin::Txid,
    ) -> Result<(), SpendError> {
        if self.tally.is_none() {
            return Ok(());
        }
        self.ledger.motion(txid)?.ok_or(SpendError::NoSuchMotion)?;
        self.tally_begin_proposer_discovery(txid).map(|_| ())
    }

    /// The seats this device holds no usable signing data from, when that is what stops it
    /// starting a payment now. Empty when a one-input payment could be prepared, when the
    /// answer is not known (no chain reading or a failed store read),
    /// when a member's saved history is incomplete or contradictory (a visit would not help),
    /// and on a table that does not use posted signing data.
    ///
    /// Advice for display only. It is computed from what this device has already received
    /// and saved; it reads nothing from the relays, starts no discovery and reserves nothing.
    /// The real check is made when a payment is prepared.
    pub fn tally_send_waiting_seats(&self) -> Vec<u8> {
        let Some(state) = self.tally.as_ref() else {
            return Vec::new();
        };
        let Some(view) = state.view.as_ref().filter(|v| v.tip().is_ok()) else {
            return Vec::new();
        };
        if self.ledger.ensure_usable().is_err() {
            return Vec::new();
        }
        let Ok(profile) = self.fixed_profile(self.identity.my_slot, 1) else {
            return Vec::new();
        };
        let Ok(supply) =
            self.ledger
                .tally_peer_supply(&state.policy, &self.stream, self.identity.my_slot, view)
        else {
            return Vec::new();
        };
        // A member whose history is incomplete or contradicts itself is not waiting to open
        // the app: opening it would change nothing. Say nothing then.
        if supply.incomplete || supply.conflicted {
            return Vec::new();
        }
        match crate::motion::nonce_selection::select_tally(
            &profile,
            &state.policy,
            view,
            &supply.candidates,
        ) {
            Ok(None) => {}
            // A plan exists, or the question could not be answered.
            Ok(Some(_)) | Err(_) => return Vec::new(),
        }
        (0..state.policy.roster.len() as u8)
            .filter(|seat| {
                *seat != self.identity.my_slot
                    && !supply.candidates.iter().any(|(owner, _, _)| owner == seat)
            })
            .collect()
    }

    /// Start/inspect bounded discovery without recording approval or allocating
    /// a private signing action. Repeated observations keep current live reads.
    pub fn tally_proposal_readiness(
        &mut self,
        wallet: &impl crate::table::seams::WalletView,
        txid: &bitcoin::Txid,
    ) -> Result<Option<Readiness>, SpendError> {
        if self.tally.is_none() {
            return Ok(None);
        }
        let stored = self.ledger.motion(txid)?.ok_or(SpendError::NoSuchMotion)?;
        if !self.tally_begin_proposer_discovery(txid)? {
            // Missing/expired evidence cannot become Ready by rebuilding the
            // same expensive payment context. Yield first so discovery can
            // complete within its unchanged original peer-read lifetimes.
            let psbt =
                bitcoin::Psbt::deserialize(&stored.psbt).map_err(|_| SpendError::InvalidPayment)?;
            let profile = self.fixed_profile(self.identity.my_slot, psbt.inputs.len())?;
            match self.tally_candidate_inventory(&profile, txid) {
                Ok(_) => {}
                Err(SpendError::SigningDataNotReady(state)) => return Ok(Some(state)),
                Err(error) => return Err(error),
            }
        }
        // Positive inventory is not permission. Resolve the wallet now, then
        // select again against live proofs and current local negative evidence.
        let context = self.fixed_context(wallet, &stored.psbt, self.identity.my_slot)?;
        match self.tally_select_proposer_plan(&context, &stored) {
            Ok(_) => Ok(Some(Readiness::Ready)),
            Err(SpendError::SigningDataNotReady(state)) => Ok(Some(state)),
            Err(error) => Err(error),
        }
    }

    /// Diagnostic selection shape, without starting discovery or binding it.
    /// Commitment must independently reselect and validate current evidence.
    #[cfg(any(test, feature = "test-support"))]
    pub fn tally_test_selection_groups(
        &self,
        wallet: &impl crate::table::seams::WalletView,
        txid: &bitcoin::Txid,
    ) -> Result<Vec<u32>, SpendError> {
        let stored = self.ledger.motion(txid)?.ok_or(SpendError::NoSuchMotion)?;
        let context = self.fixed_context(wallet, &stored.psbt, self.identity.my_slot)?;
        Ok(self
            .tally_inspect_proposer_plan(&context, &stored)?
            .group_masks()
            .collect())
    }

    pub(in crate::table::member) fn tally_select_proposer_plan(
        &mut self,
        context: &Context,
        stored: &StoredMotion,
    ) -> Result<PreparedProposal, SpendError> {
        self.tally_begin_proposer_discovery(&stored.header.txid)?;
        self.tally_inspect_proposer_plan(context, stored)
    }

    /// Return whether a plan is already bound. Discovery remains advisory and
    /// cannot reserve nonces or save consent, even for an unready wallet view.
    fn tally_begin_proposer_discovery(&mut self, txid: &bitcoin::Txid) -> Result<bool, SpendError> {
        let state = self.tally.as_mut().ok_or(SpendError::NotFormed)?;
        if self
            .ledger
            .fixed_proposer_for_payment(txid, self.identity.my_slot)?
            .is_some()
        {
            state.want_peers = false;
            state.peers.clear();
            state.peer_pending = None;
            state.peer_next = None;
            Ok(true)
        } else {
            if state.peer_intent != Some(*txid) {
                state.peers.clear();
                state.peer_failed.clear();
                state.peer_pending = None;
                state.peer_next = None;
                state.peer_after = 19;
                state.peer_intent = Some(*txid);
                state.peer_started = Some(crate::clock::Instant::now());
            }
            state.want_peers = true;
            Ok(false)
        }
    }

    /// Read-only candidate inspection. A UI snapshot never starts or replaces
    /// discovery, and only actual commitment binds any selected resources.
    pub(super) fn tally_inspect_proposer_plan(
        &self,
        context: &Context,
        stored: &StoredMotion,
    ) -> Result<PreparedProposal, SpendError> {
        let unavailable = SpendError::SigningDataNotReady;
        let state = self.tally.as_ref().ok_or(SpendError::NotFormed)?;
        if let Some(held) = self
            .ledger
            .fixed_proposer_for_payment(&stored.header.txid, self.identity.my_slot)?
        {
            return crate::table::fixed_proposing::restore_plan(
                &self.ledger,
                context,
                &self.ledger.fixed_read(&held.plan)?,
            )
            .map_err(|_| SpendError::InvalidPayment);
        }
        let selection = self.tally_candidate_inventory(context.profile(), &stored.header.txid)?;
        let view = state
            .view
            .as_ref()
            .filter(|v| v.tip().is_ok())
            .ok_or(unavailable(Readiness::ChainUnavailable))?;
        let origin = self
            .ledger
            .proposal_lifecycle(&stored.header.txid)?
            .and_then(|s| s.origin)
            .ok_or(SpendError::InvalidPayment)?;
        let offers = selection
            .offers
            .into_iter()
            .map(|o| match o {
                sign_protocol::ManifestOffer::Tally(o) => Ok(o),
                _ => Err(SpendError::InvalidPayment),
            })
            .collect::<Result<Vec<_>, _>>()?;
        let prepared = context
            .prepare_tally_proposal(
                sign_protocol::Proposal {
                    proposer: self.identity.my_slot,
                    psbt: stored.psbt.clone(),
                    origin_stamp: origin.proof,
                    memo: if stored.first_seen_from == crate::motion::header::FirstSeenFrom::Mine {
                        stored.header.memo.clone()
                    } else {
                        String::new()
                    },
                    replaces: stored.header.replaces,
                },
                offers,
                selection.groups,
                &state.policy,
                view,
            )
            .map_err(|_| SpendError::InvalidPayment)?;
        match self
            .ledger
            .tally_proposal_capacity(&stored.header.txid, context.profile())
        {
            Ok(()) => {}
            Err(LedgerError::Capacity) => return Err(unavailable(Readiness::CapacityUnavailable)),
            Err(error) => return Err(error.into()),
        }
        // Observation does not consume discovery. The commit reselects from
        // these same still-current proofs and the latest protected assignments.
        Ok(prepared)
    }
    /// Necessary public selection only. A positive result is never a prepared
    /// proposal or approval; the full caller rechecks it with current context.
    fn tally_candidate_inventory(
        &self,
        profile: &crate::motion::signing_layout::Profile,
        txid: &bitcoin::Txid,
    ) -> Result<crate::motion::nonce_selection::ManifestSelection, SpendError> {
        let unavailable = SpendError::SigningDataNotReady;
        let state = self.tally.as_ref().ok_or(SpendError::NotFormed)?;
        // Selection is advisory, but must not promise an executable first
        // approval while this device already knows custody is unavailable.
        let marker = nonce_marker::installed().ok_or(unavailable(Readiness::StorageUnavailable))?;
        let binding = marker
            .installation_binding(self.ledger.history_identity())
            .map_err(|_| unavailable(Readiness::StorageUnavailable))?;
        if binding == [0; 32]
            || self
                .runtime
                .tally_authority()
                .is_none_or(|a| !a.is_current())
        {
            return Err(unavailable(Readiness::StorageUnavailable));
        }
        let expected =
            crate::motion::nonce_window::installation(self.ledger.history_identity(), binding);
        if self
            .ledger
            .nonce_windows()?
            .host_installation
            .is_some_and(|old| old != expected)
            || self
                .ledger
                .tally_checkpoint_hold(state.policy.roster[self.identity.my_slot as usize].0)?
        {
            return Err(unavailable(Readiness::RecoveryRequired));
        }
        if state.peer_intent != Some(*txid) {
            return Err(unavailable(Readiness::Checking));
        }
        // Give healthy alternatives one bounded discovery round. Requiring
        // every reader to be fresh at the same instant can otherwise starve a
        // threshold behind an absent member. After this unchanged policy-sized
        // budget, select from current positive proofs only. This is discovery
        // scheduling, never an extension of any reader or signing authority.
        let discovery_elapsed = state.peer_started.is_some_and(|started| {
            started.elapsed()
                >= std::time::Duration::from_millis(u64::from(state.policy.timeout_ms))
        });
        let mut inventory_changed = false;
        let mut missing_reads = false;
        for owner in 0..state.policy.roster.len() as u8 {
            if owner == self.identity.my_slot
                || state
                    .peer_failed
                    .get(&owner)
                    .is_some_and(|at| at.elapsed() < std::time::Duration::from_secs(30))
            {
                continue;
            }
            let Some(proof) = state.peers.get(&owner).filter(|p| p.current(&self.ledger)) else {
                if !discovery_elapsed {
                    return Err(unavailable(Readiness::Checking));
                }
                // The discovery budget permits a healthy threshold to
                // proceed. It cannot turn missing/expired reads into proof
                // of shortage when no such threshold exists.
                missing_reads = true;
                continue;
            };
            // A newer inventory head still schedules background discovery,
            // but it cannot hide unchanged windows covered by this live
            // read. Selection below intersects its evidence with current
            // local burns, retirements and protected assignments.
            inventory_changed |= proof.cache_current(&self.ledger) != Ok(true);
        }

        let Some(view) = state.view.as_ref().filter(|v| v.tip().is_ok()) else {
            return Err(unavailable(Readiness::ChainUnavailable));
        };
        let supply = self.ledger.tally_peer_supply(
            &state.policy,
            &self.stream,
            self.identity.my_slot,
            view,
        )?;
        let mut fresh = Vec::new();
        #[cfg(any(any(test, feature = "test-support"), debug_assertions))]
        let candidates = supply.candidates.len();
        for (owner, offer, local) in supply.candidates {
            let available = state
                .peers
                .get(&owner)
                .and_then(|proof| {
                    proof
                        .available_mask(&self.ledger, &offer.header, local)
                        .ok()
                })
                .unwrap_or(0);
            if available != 0 {
                fresh.push((owner, offer, available));
            }
        }
        let selection =
            crate::motion::nonce_selection::select_tally(profile, &state.policy, view, &fresh)
                .map_err(|_| SpendError::InvalidPayment)?;
        #[cfg(any(any(test, feature = "test-support"), debug_assertions))]
        if std::env::var_os("MDK_TALLY_TRACE").is_some() {
            // Counters/seat indices only; no nonce bodies or checkpoint IDs.
            let proofs: Vec<_> = (0..state.policy.roster.len() as u8)
                .filter(|owner| *owner != self.identity.my_slot)
                .map(|owner| {
                    (
                        owner,
                        state.peers.get(&owner).map(|p| p.trace_state(&self.ledger)),
                    )
                })
                .collect();
            eprintln!("Tally readiness selection: ready={} discovery_elapsed={discovery_elapsed} missing_reads={missing_reads} inventory_changed={inventory_changed} candidates={} usable={} proofs={proofs:?} failed={:?}",
                selection.is_some(), candidates, fresh.len(), state.peer_failed.keys().collect::<Vec<_>>());
            #[cfg(any(test, feature = "test-support"))]
            {
                // Qualification scheduling hint only. A later approval must
                // independently select current evidence; the saved original
                // remains the authority for the accepted workload's shape.
                let groups = selection
                    .as_ref()
                    .map(|value| {
                        value
                            .groups
                            .iter()
                            .map(|group| group.mask)
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                // Use every peer for the all-group qualification schedule.
                // A changed cache does not invalidate still-covered windows;
                // missing or expired evidence contributes no remaining time.
                let peer_remaining_ms = proofs
                    .iter()
                    .map(|(_, proof)| match proof {
                        Some((true, _, remaining)) => *remaining,
                        _ => 0,
                    })
                    .min()
                    .unwrap_or(0);
                eprintln!(
                    "Tally selection hint: txid={} inputs={} groups={groups:?} peer_remaining_ms={peer_remaining_ms}",
                    txid, profile.inputs
                );
            }
        }
        let Some(selection) = selection else {
            return Err(unavailable(if inventory_changed || missing_reads {
                // No usable covered plan exists yet. Missing/expired reads and
                // unread new windows need discovery, not a shortage label.
                Readiness::Checking
            } else if supply.conflicted || supply.incomplete || !state.peer_failed.is_empty() {
                // A retained contradiction fences that owner's supply. Fresh
                // transport completion cannot turn it into a routine shortage.
                // A sufficient healthy FROST selection bypasses this refusal.
                Readiness::EvidenceUnavailable
            } else {
                Readiness::InsufficientSupply
            }));
        };
        Ok(selection)
    }
}
