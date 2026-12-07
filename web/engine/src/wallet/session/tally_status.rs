//! Typed native presentation of the shared core's advisory Tally assessment.
//! Refreshes are bounded; rendering never starts relay reads or private work.
// Bind the existing FFI names directly to shared Rust observation values.
pub use roundtable::app::observations::TallyReadiness as BrowserTableTallyReadiness;
pub use roundtable::app::observations::TallyRepairStatus as BrowserTableTallyRepairStatus;
pub use roundtable::app::observations::TallyStatus as BrowserTableTallyStatus;
pub use roundtable::app::observations::TallyWorkState as BrowserTableTallyWorkState;

use super::*;

use std::sync::atomic::{AtomicBool, Ordering};

/// One reading of whether the table's Tally chain view still covers its
/// sessions, shared by the rows of a projection and taken when first needed
/// (`SessionState::tally_chain_source`).
#[derive(Default)]
pub(super) struct TallyChainSource(
    std::cell::OnceCell<Result<bool, roundtable::table::member::SpendError>>,
);

pub(super) fn tally_repair_projection(
    r: roundtable::table::member::TallyRepairStatus,
) -> BrowserTableTallyRepairStatus {
    r.into_observation()
}

const CACHE_LIMIT: usize = 64;
/// How long an approval stays on offer with no assessment under a current chain
/// reading to renew it. While the chain source answers, a reading is renewed
/// within a few seconds and the offer the last complete assessment made stands
/// in between. When none has come for this long the source is away: the offer
/// goes, and the screen says why, instead of offering an approval whose own
/// reading would fail. Ten lifetimes of a reading.
const OFFER_STANDS: Duration = Duration::from_secs(30);
/// A sample that is not a complete assessment may keep the offer of one this old.
fn stands(assessed: &NativeObservation) -> bool {
    assessed.elapsed().is_ok_and(|age| age <= OFFER_STANDS)
}

struct ReviewRefresh {
    payment: Txid,
    observation_available: bool,
}
#[derive(Default)]
pub(super) struct Cache {
    /// One public Bitcoin read for explicit review openings. The transport can
    /// return an unserved request here without holding Member during network I/O.
    review_chain: Arc<AtomicBool>,

    review_refresh: Option<ReviewRefresh>,
    /// Each payment's sample, when it was taken, and when what it says about
    /// approval was last assessed under a current chain reading.
    entries: BTreeMap<
        Txid,
        (
            BrowserTableTallyStatus,
            NativeObservation,
            NativeObservation,
        ),
    >,
    interests: Vec<Txid>,
    cursor: usize,
    selected: Option<Txid>,
}
impl Cache {
    pub(super) fn review_opened(&mut self, opening: &BrowserTableProposalOpening) {
        self.review_refresh = None;
        let Some(motion) = opening.review.as_ref().map(|r| &r.detail.motion) else {
            return;
        };
        if let Some(tally) = motion.tally.as_ref().filter(|_| motion.needs_review) {
            self.review_chain.store(true, Ordering::Relaxed);
            // An offer can expire while its card stays open. waiting_review()
            // suppresses reads for as long as the current offer stands.
            if !motion.signed_by_me
                && !tally.signature_saved
                && !tally.approved
                && !tally.completion_known
            {
                self.review_refresh = opening.txid.parse().ok().map(|payment| ReviewRefresh {
                    payment,
                    observation_available: false,
                });
            }
        }
    }

    // One fresh Bitcoin observation can wake the exact, already-open review.
    // Each selected screen must still assess the payment and pass normal delivery checks.

    pub(super) fn chain_observed(&mut self) {
        if let Some(review) = &mut self.review_refresh {
            review.observation_available = true;
        }
    }

    pub(super) fn wallet_inputs_observed(&mut self) {
        self.chain_observed();
        if self.waiting_review().is_some() {
            // The opening's one-shot Tally read may have failed during an outage.
            // Pair these fresh inputs with a current Tally view for that same review.
            // The relay worker checks freshness and its own backoff before any I/O.
            self.review_chain.store(true, Ordering::Relaxed);
        }
    }

    pub(super) fn review_screen_available(&self, txid: &str) -> bool {
        self.review_refresh.as_ref().is_some_and(|r| {
            self.selected == Some(r.payment)
                && txid.parse::<Txid>() == Ok(r.payment)
                && (r.observation_available || self.current_review_offer(&r.payment))
        })
    }

    fn current_review_offer(&self, payment: &Txid) -> bool {
        self.entries
            .get(payment)
            .is_some_and(|(tally, _, assessed)| tally.can_approve && stands(assessed))
    }

    pub(super) fn waiting_review(&self) -> Option<Txid> {
        let payment = self.review_refresh.as_ref()?.payment;
        (self.selected == Some(payment) && !self.current_review_offer(&payment)).then_some(payment)
    }

    pub(super) fn take_review_observation(&mut self) {
        if let Some(review) = &mut self.review_refresh {
            review.observation_available = false;
        }
    }

    pub(super) fn screen_delivered(&mut self, detail: &BrowserTableProposalDetail) {
        let Some(waiting) = &self.review_refresh else {
            return;
        };
        let motion = &detail.motion;
        // The host can discard a fully computed screen if a newer revision
        // reached it first. While this exact offer stands, another local screen
        // may read it on a later public-delivery turn. It requests no Bitcoin I/O.
        if motion.txid.parse::<Txid>() == Ok(waiting.payment)
            && !motion.needs_review
            && !motion.can_sign
        {
            self.review_refresh = None;
        }
    }

    pub(super) fn backend_recovered(&self) {
        let selected = self.selected.and_then(|id| self.entries.get(&id));
        if selected.is_some_and(|(tally, _, _)| {
            !tally.can_approve
                && !tally.approved
                && !tally.signature_saved
                && !tally.completion_known
        }) {
            // The opening's read may have failed. Only the selected review can ask
            // again on recovery. The regular worker checks whether a read is needed.
            self.review_chain.store(true, Ordering::Relaxed);
        }
    }

    pub(super) fn take_review_chain_request(&self) -> Option<Arc<AtomicBool>> {
        // An idle relay turn only reads the flag.
        (self.review_chain.load(Ordering::Relaxed)
            && self.review_chain.swap(false, Ordering::Relaxed))
        .then(|| self.review_chain.clone())
    }

    pub(super) fn select(&mut self, id: Txid) {
        if self.selected == Some(id) {
            return;
        }
        self.set_selection(Some(id));
        self.interests.retain(|old| *old != id);
        self.interests.insert(0, id);
        self.interests.truncate(CACHE_LIMIT);
        self.entries.retain(|id, _| self.interests.contains(id));
    }
    pub(super) fn include(&mut self, ids: impl IntoIterator<Item = Txid>) {
        for id in ids {
            if self.interests.len() >= CACHE_LIMIT {
                break;
            }
            if !self.interests.contains(&id) {
                self.interests.push(id);
            }
        }
    }
    /// Prioritize the selected payment; rotate the other visible entries.
    pub(super) fn watch(&mut self, ids: impl IntoIterator<Item = Txid>, selected: Option<Txid>) {
        self.set_selection(selected);
        let mut ordered = selected.into_iter().chain(ids).collect::<Vec<_>>();
        let mut seen = BTreeSet::new();
        ordered.retain(|id| seen.insert(*id));
        ordered.truncate(CACHE_LIMIT);
        if ordered != self.interests {
            self.cursor = 0;
        }
        self.interests = ordered;
        self.entries.retain(|id, _| self.interests.contains(id));
    }
    fn set_selection(&mut self, id: Option<Txid>) {
        if self
            .review_refresh
            .as_ref()
            .is_some_and(|r| Some(r.payment) != id)
        {
            self.review_refresh = None;
        }
        self.selected = id;
    }

    fn next(&mut self) -> Vec<Txid> {
        let mut ids = self.selected.into_iter().collect::<Vec<_>>();
        let len = self.interests.len();
        for _ in 0..len {
            if ids.len() >= 8 {
                break;
            }
            let id = self.interests[self.cursor % len];
            self.cursor = (self.cursor + 1) % len;
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
        ids
    }
}
impl SessionState {
    /// Assess only the open review while its Bitcoin observations overlap.
    /// The screen still reopens the exact proposal and checks its delivery revision.

    pub(super) fn project_waiting_review(&mut self) -> Result<(), BrowserError> {
        let Some(payment) = self.tally_projection.waiting_review() else {
            return Ok(());
        };
        if self.protocol_storage_pending()
            || self.wallet_open.pending()
            || self.local_continuation_ready()
            || !self.chain.review_inputs_actionable(&payment)
        {
            return Ok(());
        }
        let Some(row) = self.member.proposal_summary(&payment).map_err(core_error)? else {
            return Ok(());
        };
        let evidence = self.evidence.clone();
        self.refresh_tally_projection(&evidence, &payment)?;
        // Public repair can retain the snapshot rows after this assessment.
        let txid = payment.to_string();
        if let Some(index) = self.motions.iter().position(|m| m.txid == txid) {
            self.motions[index] = self.proposal_row(&row)?;
        }
        Ok(())
    }

    pub(super) fn refresh_tally_projections(
        &mut self,
        wallet: &impl WalletView,
    ) -> Result<(), BrowserError> {
        self.member.retain_tally_display_interests(
            self.tally_projection.selected,
            &self.tally_projection.interests,
        );
        for txid in self.tally_projection.next() {
            if self
                .member
                .proposal_summary(&txid)
                .map_err(core_error)?
                .is_none()
            {
                self.tally_projection.entries.remove(&txid);
                continue;
            }
            if self.tally_projection.selected == Some(txid)
                && self
                    .member
                    .proposal_private_hint(&txid)
                    .map_err(core_error)?
            {
                // Schedule only the selected intent. The assessment below must
                // resolve the current wallet and evidence once; constructing
                // and discarding another plan here delays its freshness window.
                // Socket work still belongs to the ordinary owned member turn.
                let _ = self.member.schedule_tally_proposal_discovery(&txid);
            }
            self.refresh_tally_projection(wallet, &txid)?;
        }
        Ok(())
    }
    /// Refresh one exact display sample from authenticated local facts only.
    /// Discovery remains in the ordinary owned refresh above, never detail reads.

    pub(super) fn refresh_tally_projection(
        &mut self,
        wallet: &impl WalletView,
        txid: &Txid,
    ) -> Result<(), BrowserError> {
        let selected = self.tally_projection.selected.as_ref() == Some(txid);
        let (mut value, wants_reading) =
            match self
                .member
                .assess_tally_payment_with_chain(wallet, &self.chain, txid, selected)
            {
                Ok(Some(assessed)) => assessed,
                Ok(None) => {
                    self.tally_projection.entries.remove(txid);
                    return Ok(());
                }
                Err(error) if error.payment_scoped() => {
                    #[cfg(debug_assertions)]
                    if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                        // Payment-scoped SpendError contains closed enum facts;
                        // no custody, transaction bytes or remote error prose.
                        eprintln!("Tally projection refused: {error:?}");
                    }
                    // A stale clock sample may keep the last public facts. Losing
                    // a current authenticated source must withdraw its signer credit.
                    // An assessment that fails while there is no current chain
                    // reading is taken between two readings, like one refused for
                    // want of a reading: the sample says so, and an earlier offer
                    // stands on it below. Under a current reading it withdraws.
                    match self.member.assess_pending_tally_payment(wallet, txid) {
                        Ok(Some(assessed)) => assessed,
                        Ok(None) => {
                            self.tally_projection.entries.remove(txid);
                            return Ok(());
                        }
                        Err(error) if error.payment_scoped() => {
                            if self.tally_projection.entries.remove(txid).is_some() {
                                self.revision = self
                                    .revision
                                    .checked_add(1)
                                    .ok_or_else(|| invalid("projection revision exhausted"))?;
                            }
                            return Ok(());
                        }
                        Err(error) => return Err(core_error(error)),
                    }
                }
                Err(error) => return Err(core_error(error)),
            };
        let now = NativeObservation::now().map_err(|_| invalid("native clock unavailable"))?;
        let mut assessed = now.clone();
        let old = self.tally_projection.entries.get(txid);
        if let (true, Some((last, _, since))) = (wants_reading, old) {
            // Refused for want of a current chain reading and nothing else: the
            // reading runs out every few seconds and this sample is taken in
            // between. It says nothing new about approval, so an offer the last
            // sample made stands until an assessment under a reading replaces
            // it, for as long as readings are being renewed at all.
            if stands(since) {
                value.stand_on(last);
            }
            assessed = since.clone();
        }
        if let Some((last, _, since)) = old {
            // Taken between two readings: what the chain decides is the last reading's
            // verdict, held for as long as an offer would be (see hold_chain_verdict).
            if stands(since) && value.hold_chain_verdict(last) {
                assessed = since.clone();
            }
        }
        let old = old.map(|(v, _, _)| v);
        value.revision = old.map_or(self.revision, |v| v.revision);
        if old != Some(&value) {
            #[cfg(debug_assertions)]
            if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                eprintln!("Tally projection progress: work={:?} approved={} saved={} queued={} accepted={} complete={} signatures={}",
                    value.work, value.approved, value.signature_saved, value.signature_queued,
                    value.signature_accepted, value.completion_known, value.signatures);
                for session in &value.sessions {
                    for author in &session.authors {
                        eprintln!("Tally projection author: proposer={} owner={} unavailable={} unknown={} reasons={:?}",
                            session.proposer, author.owner, author.unavailable, author.unknown, author.reasons);
                    }
                }
            }
            self.revision = self
                .revision
                .checked_add(1)
                .ok_or_else(|| invalid("projection revision exhausted"))?;
            value.revision = self.revision;
        }
        self.tally_projection
            .entries
            .insert(*txid, (value, now, assessed));
        Ok(())
    }

    pub(super) fn uses_tally_status(&self) -> bool {
        {
            self.member.tally_is_enabled()
        }
    }
    /// An explicit first-approval check can observe expired peer reads after the
    /// screen was painted. Publish that verdict until discovery reassesses this draft.

    pub(super) fn draft_approval_checking(&mut self, payment: &Txid) {
        let Some((status, _, _)) = self.tally_projection.entries.get_mut(payment) else {
            return;
        };
        if status.work == BrowserTableTallyWorkState::Unbound && status.can_approve {
            status.expire();
            status.draft = Some(BrowserTableTallyReadiness::Checking);
            self.revision = self.revision.saturating_add(1);
            status.revision = self.revision;
        }
    }

    pub(super) fn expire_tally_projections(&mut self) -> bool {
        // Already-pending advice cannot be revoked again. Avoid rebuilding
        // nonce inventory only when no cached entry can change; any fresh
        // entry still requires the current chain check below.
        if self
            .tally_projection
            .entries
            .values()
            .all(|(value, _, _)| value.projection_pending)
        {
            return false;
        }

        let source = self.member.tally_chain_refresh_needed();

        let (source_lost, unreadable) = (source != Ok(false), source.is_err());

        let mut changed = false;
        for (v, at, assessed) in self.tally_projection.entries.values_mut() {
            if !v.projection_pending
                && (source_lost
                    || at
                        .elapsed()
                        .map_or(true, |age| age > Duration::from_secs(3)))
            {
                // A reading that has run out leaves an offered approval standing.
                // Not being able to tell which readings are needed withdraws it.
                if unreadable || !stands(assessed) {
                    v.expire();
                } else {
                    v.lapse();
                }
                v.revision = self.revision.saturating_add(1);
                changed = true;
            }
        }
        changed
    }
    /// Whether this table's Tally chain view still covers its sessions, read
    /// at most once for a whole projection: each reading walks every active
    /// session, and one instant serves every row. Read only when a row has a
    /// Tally entry.
    pub(super) fn tally_chain_source(&self) -> TallyChainSource {
        TallyChainSource::default()
    }

    pub(super) fn cached_tally_status_with(
        &self,
        txid: &Txid,
        source: &TallyChainSource,
    ) -> Option<BrowserTableTallyStatus> {
        let (value, at, assessed) = self.tally_projection.entries.get(txid)?;
        let mut value = value.clone();

        let source = source
            .0
            .get_or_init(|| self.member.tally_chain_refresh_needed());

        let source_lost = *source != Ok(false);

        if source_lost
            || at
                .elapsed()
                .map_or(true, |age| age > Duration::from_secs(3))
        {
            #[cfg(debug_assertions)]
            if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                // Closed diagnostic labels only; never refresh or extend this sample.
                let reason = match source {
                    Ok(false) => "current",
                    Ok(true) => "refresh",
                    Err(_) => "unavailable",
                };
                eprintln!(
                    "Tally cached projection: owner={} source={reason} age_ms={:?} pending={}",
                    self.member.identity().my_slot,
                    at.elapsed().map(|age| age.as_millis()),
                    value.projection_pending
                );
            }

            let unreadable = source.is_err();

            if unreadable || !stands(assessed) {
                value.expire();
            } else {
                value.lapse();
            }
        }
        Some(value)
    }
}

impl BrowserTableSession {}
