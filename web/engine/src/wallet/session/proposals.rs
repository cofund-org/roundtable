//! Bounded proposal collections and exact native action contracts shared by
//! Android and desktop. Display rows never grant Bitcoin signing authority.

// Bind the existing FFI names directly to shared Rust observation values.
pub use roundtable::app::observations::BroadcastAttempt as BrowserTableBroadcastAttempt;
pub use roundtable::app::observations::BroadcastRejectReason as BrowserTableBroadcastRejectReason;
pub use roundtable::app::observations::BroadcastResult as BrowserTableBroadcastResult;
pub use roundtable::app::observations::ClosureReason as BrowserTableClosureReason;
pub use roundtable::app::observations::OwnContribution as BrowserTableOwnContribution;
pub use roundtable::app::observations::PageDirection as BrowserTablePageDirection;
pub use roundtable::app::observations::PaymentDelivery as BrowserTablePaymentDelivery;
pub use roundtable::app::observations::PaymentDeliveryKind as BrowserTablePaymentDeliveryKind;
pub use roundtable::app::observations::PaymentDeliveryPhase as BrowserTablePaymentDeliveryPhase;
pub use roundtable::app::observations::Projection as BrowserTableProjection;
pub use roundtable::app::observations::ProposalClosureNotice as BrowserTableProposalClosureNotice;
pub use roundtable::app::observations::ProposalComment as BrowserTableProposalComment;
pub use roundtable::app::observations::ProposalDetail as BrowserTableProposalDetail;
pub use roundtable::app::observations::ProposalMemberDecision as BrowserTableProposalMemberDecision;
pub use roundtable::app::observations::ProposalNotices as BrowserTableProposalNotices;
pub use roundtable::app::observations::ProposalOverview as BrowserTableProposalOverview;
pub use roundtable::app::observations::ProposalPage as BrowserTableProposalPage;
pub use roundtable::app::observations::ProposalWindow as BrowserTableProposalWindow;

use super::*;
use roundtable::elapsed::Deadline as NativeDeadline;

/// These existing native bookkeeping calls may write. An owned restoration
/// checks its original authority before each call and retains Member through it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum DetailEffect {
    Maintenance,
    VerifiedIndex,
    DetailsChecked,
}

fn payment_delivery_projection(
    value: roundtable::table::member::PaymentDelivery,
) -> BrowserTablePaymentDelivery {
    use roundtable::table::member::{PaymentDeliveryKind as K, PaymentDeliveryPhase as P};
    BrowserTablePaymentDelivery {
        kind: match value.kind {
            K::Contribution => BrowserTablePaymentDeliveryKind::Contribution,
            K::Decline => BrowserTablePaymentDeliveryKind::Decline,
        },
        phase: match value.phase {
            P::Unavailable => BrowserTablePaymentDeliveryPhase::Unavailable,
            P::Preparing => BrowserTablePaymentDeliveryPhase::Preparing,
            P::Sharing => BrowserTablePaymentDeliveryPhase::Sharing,
            P::Shared => BrowserTablePaymentDeliveryPhase::Shared,
            P::Checking => BrowserTablePaymentDeliveryPhase::Checking,
            P::Checked => BrowserTablePaymentDeliveryPhase::Checked,
        },
        relay_count: value.relay_count,
        minimum_acknowledged_relays: value.minimum_acknowledged_relays,
        required_messages: value.required_messages,
        handed_off_messages: value.handed_off_messages,
        work_active: value.work_active,
    }
}

use roundtable::store::proposals::{ClosureCause, MotionFilter, MotionPageRequest, MotionSummary};
use roundtable::store::{BroadcastAttemptStatus, BroadcastResultKind};
use roundtable::table::member::SpendError;
use roundtable::table::seams::BroadcastRejectReason;

fn broadcast_attempt_to_native(status: BroadcastAttemptStatus) -> BrowserTableBroadcastAttempt {
    BrowserTableBroadcastAttempt {
        attempted_at: Some(status.attempted_at),
        result: match status.kind {
            BroadcastResultKind::Pending => BrowserTableBroadcastResult::Pending,
            BroadcastResultKind::Accepted => BrowserTableBroadcastResult::Accepted,
            BroadcastResultKind::Rejected => BrowserTableBroadcastResult::Rejected,
            BroadcastResultKind::Unknown => BrowserTableBroadcastResult::Unknown,
        },
        reason: status.reason.map(|reason| match reason {
            BroadcastRejectReason::NonFinal => BrowserTableBroadcastRejectReason::NonFinal,
            BroadcastRejectReason::FeePolicy => BrowserTableBroadcastRejectReason::FeePolicy,
            BroadcastRejectReason::InputsUnavailable => {
                BrowserTableBroadcastRejectReason::InputsUnavailable
            }
            BroadcastRejectReason::Other => BrowserTableBroadcastRejectReason::Other,
        }),
        prior_possibly_sent: status.prior_possibly_sent,
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct VerifiedSummary {
    payment: BrowserTablePayment,
    header_sha256: String,
}

pub(super) fn parse_ack(value: Option<&str>) -> Result<Option<[u8; 32]>, BrowserError> {
    value.map(parse_digest).transpose()
}
fn parse_digest(value: &str) -> Result<[u8; 32], BrowserError> {
    if value.len() != 64 || !value.is_ascii() {
        return Err(invalid("proposal acknowledgement is invalid"));
    }
    let mut bytes = [0; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
            .map_err(|_| invalid("proposal acknowledgement is invalid"))?;
    }
    Ok(bytes)
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
pub(super) fn request(
    cursor: Option<&str>,
    limit: u32,
    filter: MotionFilter,
) -> Result<MotionPageRequest, BrowserError> {
    if limit == 0 || limit > 64 {
        return Err(invalid("proposal pages contain between 1 and 64 items"));
    }
    let after_sequence = cursor
        .map(|cursor| {
            cursor
                .strip_prefix("p1:")
                .ok_or_else(|| invalid("invalid proposal cursor"))?
                .parse::<u64>()
                .map_err(|_| invalid("invalid proposal cursor"))
        })
        .transpose()?
        .unwrap_or(0);
    Ok(MotionPageRequest {
        after_sequence,
        limit: limit as usize,
        filter,
        search: None,
    })
}

impl BrowserTableSession {
    /// Return one coherent local projection, or None when a command owns the
    /// session. A busy owner never queues a UI reader behind network/device work.
    pub fn try_project(
        &self,
        anchor: Option<String>,
        selected_txid: Option<String>,
        direction: BrowserTablePageDirection,
        limit: u32,
        current_time_seconds: u64,
    ) -> Result<Option<BrowserTableProjection>, BrowserError> {
        let mut state = match self.inner.try_lock() {
            Ok(state) => state,
            Err(std::sync::TryLockError::WouldBlock) => return Ok(None),
            Err(std::sync::TryLockError::Poisoned(_)) => {
                return Err(invalid("session projection is unavailable"))
            }
        };
        state.execution_now = current_time_seconds;
        if state.protocol_storage_pending() || state.proposal_advice_deferred()? {
            return Ok(None);
        }
        state.poll_wallet_open()?;
        if state.wallet_open.pending() {
            return Ok(None);
        }
        state
            .screen_projection_native(
                anchor,
                selected_txid,
                direction,
                limit,
                current_time_seconds,
                || self.wallet_freshness(),
                |_| Ok(()),
            )
            .map(Some)
    }
    pub fn proposal_window(
        &self,
        anchor: Option<String>,
        direction: BrowserTablePageDirection,
        limit: u32,
        current_time_seconds: u64,
    ) -> Result<BrowserTableProposalWindow, BrowserError> {
        let mut state = self.try_projection_state()?;
        state.query_proposal_window(anchor, direction, limit, current_time_seconds, |_| Ok(()))
    }
    /// Browse proposals this device hid, retaining exact detail access and a
    /// new-activity marker until the person explicitly restores each one.
    pub fn dismissed_proposal_window(
        &self,
        anchor: Option<String>,
        direction: BrowserTablePageDirection,
        limit: u32,
        current_time_seconds: u64,
    ) -> Result<BrowserTableProposalWindow, BrowserError> {
        let mut state = self.try_projection_state()?;
        state.query_dismissed_proposal_window(
            anchor,
            direction,
            limit,
            current_time_seconds,
            |_| Ok(()),
        )
    }
    pub fn proposal_overview(
        &self,
        current_time_seconds: u64,
    ) -> Result<BrowserTableProposalOverview, BrowserError> {
        let mut state = self.try_projection_state()?;
        state.execution_now = current_time_seconds;
        state.maintain_proposal_projection(current_time_seconds)?;
        let evidence = state.evidence.clone();
        let chain = state.chain.clone();
        state.backfill_proposal_summaries(&evidence, &chain)?;
        state.proposal_overview_native()
    }
    pub fn proposal_page(
        &self,
        cursor: Option<String>,
        limit: u32,
        current_time_seconds: u64,
    ) -> Result<BrowserTableProposalPage, BrowserError> {
        let mut state = self.try_projection_state()?;
        state.query_proposal_page(cursor, limit, current_time_seconds, |_| Ok(()))
    }
    pub fn proposal_detail(
        &self,
        txid: String,
        current_time_seconds: u64,
    ) -> Result<BrowserTableProposalDetail, BrowserError> {
        let mut state = self.try_projection_state()?;
        state.query_proposal_detail(txid, current_time_seconds, |_| Ok(()))
    }
    /// Set a local display preference. The payment continues under its
    /// existing Bitcoin, signing and relay policy.
    pub fn hide_proposal(
        &self,
        txid: String,
        current_time_seconds: u64,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        local_actions::synchronous(
            self,
            BrowserTableLocalAction::Hide { txid },
            current_time_seconds,
        )?
        .snapshot()
    }
    /// Restore a locally hidden proposal to ordinary proposal presentation.
    pub fn restore_proposal(
        &self,
        txid: String,
        current_time_seconds: u64,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        local_actions::synchronous(
            self,
            BrowserTableLocalAction::Restore { txid },
            current_time_seconds,
        )?
        .snapshot()
    }
    pub fn proposal_overlaps(
        &self,
        txid: String,
        cursor: Option<String>,
        limit: u32,
        current_time_seconds: u64,
    ) -> Result<BrowserTableProposalPage, BrowserError> {
        let mut state = self.try_projection_state()?;
        state.query_proposal_overlaps(txid, cursor, limit, current_time_seconds, |_| Ok(()))
    }
    pub fn decline_motion(
        &self,
        review: Arc<BrowserTableReview>,
        operation_id: String,
        current_time_seconds: u64,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        let token = self.execution.capture()?;
        self.decline_motion_captured(review, operation_id, current_time_seconds, &token, None)
    }
    pub fn resume_motion(
        &self,
        review: Arc<BrowserTableReview>,
        overlap_acknowledgement: Option<String>,
        operation_id: String,
        electrum_endpoint: String,
        current_time_seconds: u64,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        let token = self.execution.capture()?;
        self.resume_motion_captured(
            review,
            overlap_acknowledgement,
            operation_id,
            electrum_endpoint,
            current_time_seconds,
            &token,
            None,
        )
    }

    pub fn discard_preparation(
        &self,
        txid: String,
        incarnation: u64,
        current_time_seconds: u64,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        let token = self.execution.capture()?;
        let mut state = self.lock()?;
        let _command = token.begin()?;
        state
            .member
            .discard_preparation(&parse_txid(&txid)?, incarnation)
            .map_err(core_error)?;
        state.execution_now = current_time_seconds;
        state.revision = state.revision.saturating_add(1);
        let evidence = state.evidence.clone();
        let chain = state.chain.clone();
        state.project_motions(&evidence, &chain)?;
        state.snapshot()
    }
    /// D9: stop this device's work on a payment nobody finished, once its
    /// delivery window is over. It frees the payment's place and stops its
    /// delivery; it sends nothing and does not withdraw this device's
    /// approval, and a later completion by the others is still recognised.
    pub fn stop_payment_work(
        &self,
        txid: String,
        current_time_seconds: u64,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        let token = self.execution.capture()?;
        let mut state = self.lock()?;
        let _command = token.begin()?;
        state
            .member
            .stop_payment_work(&parse_txid(&txid)?, current_time_seconds)
            .map_err(core_error)?;
        state.execution_now = current_time_seconds;
        state.revision = state.revision.saturating_add(1);
        let evidence = state.evidence.clone();
        let chain = state.chain.clone();
        state.project_motions(&evidence, &chain)?;
        state.snapshot()
    }
    pub fn acknowledge_proposal_closures(
        &self,
        high_water: u64,
        current_time_seconds: u64,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        local_actions::synchronous(
            self,
            BrowserTableLocalAction::AcknowledgeClosures { high_water },
            current_time_seconds,
        )?
        .snapshot()
    }
}

fn operation_digest(operation: &str) -> Result<[u8; 32], BrowserError> {
    if operation.is_empty() || operation.len() > 128 || !operation.is_ascii() {
        return Err(invalid("proposal operation identifier is invalid"));
    }
    Ok(sha256::Hash::hash(operation.as_bytes()).to_byte_array())
}
impl SessionState {
    pub(super) fn screen_projection_native(
        &mut self,
        anchor: Option<String>,
        selected_txid: Option<String>,
        direction: BrowserTablePageDirection,
        limit: u32,
        current_time_seconds: u64,
        freshness: impl FnOnce() -> Result<BrowserTableWalletFreshness, BrowserError>,
        mut admit: impl FnMut(screen_projection::Effect) -> Result<(), BrowserError>,
    ) -> Result<BrowserTableProjection, BrowserError> {
        // A Post-quantum table's proposals live in its own P2MR database, not in the
        // proposal index: its window is its motions, and the selected one is opened there.
        if self.context.wallet_kind == BrowserTableWalletKind::PostQuantum {
            let selected_detail = match selected_txid.as_deref() {
                Some(txid) => self
                    .p2mr_opening(txid, current_time_seconds)
                    .ok()
                    .and_then(|opening| opening.detail),
                None => None,
            };
            admit(screen_projection::Effect::Snapshot)?;
            let snapshot = self.execution_snapshot()?;
            return Ok(BrowserTableProjection {
                overview: self.proposal_overview_native()?,
                window: self.p2mr_window(),
                wallet_freshness: freshness()?,
                selected_detail,
                snapshot,
            });
        }
        let focus = selected_txid.as_deref().map(parse_txid).transpose()?;
        let interest = self
            .member
            .proposal_window_at(
                &request(anchor.as_deref(), limit, MotionFilter::DisplayActive)?,
                direction == BrowserTablePageDirection::Before,
            )
            .map_err(core_error)?;
        self.tally_projection
            .watch(interest.items.iter().map(|r| r.txid), focus);
        // A payment that settled while selected is history: the selection
        // clears instead of failing the whole projection (S17).
        let selected_detail = match selected_txid.as_deref().map(parse_txid).transpose()? {
            Some(txid)
                if self
                    .member
                    .settled_payment(&txid)
                    .map_err(core_error)?
                    .is_some() =>
            {
                None
            }
            Some(txid) => Some(self.proposal_detail_with_effect_gate(
                &txid,
                current_time_seconds,
                |effect| admit(screen_projection::Effect::Detail(effect)),
            )?),
            None => None,
        };
        admit(screen_projection::Effect::Snapshot)?;
        let snapshot = self.execution_snapshot()?;
        let overview = self.proposal_overview_native()?;
        let window = self
            .member
            .proposal_window_at(
                &request(anchor.as_deref(), limit, MotionFilter::DisplayActive)?,
                direction == BrowserTablePageDirection::Before,
            )
            .map_err(core_error)?;
        let window = BrowserTableProposalWindow {
            row_cursors: self
                .live_rows(&window.items)?
                .into_iter()
                .map(|row| format!("p1:{}", row.first_seen_sequence))
                .collect(),
            first_cursor: window
                .items
                .first()
                .map(|row| format!("p1:{}", row.first_seen_sequence)),
            last_cursor: window
                .items
                .last()
                .map(|row| format!("p1:{}", row.first_seen_sequence)),
            motions: self
                .live_rows(&window.items)?
                .into_iter()
                .map(self.proposal_rows())
                .collect::<Result<_, _>>()?,
            has_previous: window.has_previous,
            has_next: window.has_next,
            revision: self
                .member
                .proposal_window_revision(false)
                .map_err(core_error)?,
        };
        let wallet_freshness = freshness()?;
        let projection = BrowserTableProjection {
            snapshot,
            overview,
            window,
            wallet_freshness,
            selected_detail,
        };
        if self.uses_tally_status() {
            projection
                .consistent_tally_advice()
                .ok_or_else(screen_projection::deferred)
        } else {
            Ok(projection)
        }
    }
    pub(super) fn query_proposal_window(
        &mut self,
        anchor: Option<String>,
        direction: BrowserTablePageDirection,
        limit: u32,
        current_time_seconds: u64,
        mut admit: impl FnMut(proposal_queries::Effect) -> Result<(), BrowserError>,
    ) -> Result<BrowserTableProposalWindow, BrowserError> {
        self.execution_now = current_time_seconds;
        if self.context.wallet_kind == BrowserTableWalletKind::PostQuantum {
            return Ok(self.p2mr_window());
        }
        admit(proposal_queries::Effect::Maintenance)?;
        self.maintain_proposal_projection(current_time_seconds)?;
        let window = self
            .member
            .proposal_window_at(
                &request(anchor.as_deref(), limit, MotionFilter::DisplayActive)?,
                direction == BrowserTablePageDirection::Before,
            )
            .map_err(core_error)?;
        Ok(BrowserTableProposalWindow {
            row_cursors: self
                .live_rows(&window.items)?
                .into_iter()
                .map(|row| format!("p1:{}", row.first_seen_sequence))
                .collect(),
            first_cursor: window
                .items
                .first()
                .map(|row| format!("p1:{}", row.first_seen_sequence)),
            last_cursor: window
                .items
                .last()
                .map(|row| format!("p1:{}", row.first_seen_sequence)),
            motions: self
                .live_rows(&window.items)?
                .into_iter()
                .map(self.proposal_rows())
                .collect::<Result<_, _>>()?,
            has_previous: window.has_previous,
            has_next: window.has_next,
            revision: self
                .member
                .proposal_window_revision(false)
                .map_err(core_error)?,
        })
    }
    pub(super) fn query_dismissed_proposal_window(
        &mut self,
        anchor: Option<String>,
        direction: BrowserTablePageDirection,
        limit: u32,
        current_time_seconds: u64,
        mut admit: impl FnMut(proposal_queries::Effect) -> Result<(), BrowserError>,
    ) -> Result<BrowserTableProposalWindow, BrowserError> {
        self.execution_now = current_time_seconds;
        admit(proposal_queries::Effect::Maintenance)?;
        self.maintain_proposal_projection(current_time_seconds)?;
        let window = self
            .member
            .proposal_window_at(
                &request(anchor.as_deref(), limit, MotionFilter::Dismissed)?,
                direction == BrowserTablePageDirection::Before,
            )
            .map_err(core_error)?;
        Ok(BrowserTableProposalWindow {
            row_cursors: self
                .live_rows(&window.items)?
                .into_iter()
                .map(|row| format!("p1:{}", row.first_seen_sequence))
                .collect(),
            first_cursor: window
                .items
                .first()
                .map(|row| format!("p1:{}", row.first_seen_sequence)),
            last_cursor: window
                .items
                .last()
                .map(|row| format!("p1:{}", row.first_seen_sequence)),
            motions: self
                .live_rows(&window.items)?
                .into_iter()
                .map(self.proposal_rows())
                .collect::<Result<_, _>>()?,
            has_previous: window.has_previous,
            has_next: window.has_next,
            revision: self
                .member
                .proposal_window_revision(true)
                .map_err(core_error)?,
        })
    }
    pub(super) fn query_proposal_page(
        &mut self,
        cursor: Option<String>,
        limit: u32,
        current_time_seconds: u64,
        mut admit: impl FnMut(proposal_queries::Effect) -> Result<(), BrowserError>,
    ) -> Result<BrowserTableProposalPage, BrowserError> {
        self.execution_now = current_time_seconds;
        admit(proposal_queries::Effect::Maintenance)?;
        self.maintain_proposal_projection(current_time_seconds)?;
        let page = self
            .member
            .proposal_page_at(&request(
                cursor.as_deref(),
                limit,
                MotionFilter::DisplayActive,
            )?)
            .map_err(core_error)?;
        Ok(BrowserTableProposalPage {
            motions: page
                .items
                .iter()
                .map(self.proposal_rows())
                .collect::<Result<_, _>>()?,
            next_cursor: page.next_sequence.map(|next| format!("p1:{next}")),
            revision: self
                .member
                .proposal_window_revision(false)
                .map_err(core_error)?,
        })
    }
    pub(super) fn query_proposal_detail(
        &mut self,
        txid: String,
        current_time_seconds: u64,
        mut admit: impl FnMut(proposal_queries::Effect) -> Result<(), BrowserError>,
    ) -> Result<BrowserTableProposalDetail, BrowserError> {
        self.execution_now = current_time_seconds;
        self.proposal_detail_with_effect_gate(&parse_txid(&txid)?, current_time_seconds, |effect| {
            admit(proposal_queries::Effect::Detail(effect))
        })
    }
    pub(super) fn query_proposal_overlaps(
        &mut self,
        txid: String,
        cursor: Option<String>,
        limit: u32,
        current_time_seconds: u64,
        mut admit: impl FnMut(proposal_queries::Effect) -> Result<(), BrowserError>,
    ) -> Result<BrowserTableProposalPage, BrowserError> {
        admit(proposal_queries::Effect::Maintenance)?;
        self.maintain_proposal_projection(current_time_seconds)?;
        let txid = parse_txid(&txid)?;
        let page = self
            .member
            .proposal_overlaps(
                &txid,
                &request(cursor.as_deref(), limit, MotionFilter::OverlapRisk)?,
            )
            .map_err(core_error)?;
        Ok(BrowserTableProposalPage {
            motions: page
                .items
                .iter()
                .filter(|row| row.txid != txid)
                .map(self.proposal_rows())
                .collect::<Result<_, _>>()?,
            next_cursor: page.next_sequence.map(|next| format!("p1:{next}")),
            revision: self.revision,
        })
    }
    pub(super) fn maintain_proposal_projection(&mut self, now: u64) -> Result<(), BrowserError> {
        macro_rules! mark_maintenance {
            ($phase:literal) => {
                #[cfg(all(test, feature = "owned-network-qualification"))]
                cost.mark($phase);
            };
        }
        self.wallet_open.require()?;
        self.member.maintain_proposals(now).map_err(core_error)?;
        mark_maintenance!("protocol");
        let chain_expired = self.chain.expire_display();
        mark_maintenance!("chain-display");
        let tally_expired = self.expire_tally_projections();
        mark_maintenance!("tally-display");
        if chain_expired || tally_expired {
            #[cfg(all(debug_assertions, feature = "owned-network-qualification"))]
            if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                eprintln!("Proposal display revision: cause=expiry chain={chain_expired} tally={tally_expired} before={}", self.revision);
            }
            self.revision = self.revision.saturating_add(1);
        }
        Ok(())
    }
    /// Eight independent decodes per turn; unknown evidence rotates to the next
    /// page instead of pinning backfill at its first unavailable transaction.
    pub(super) fn backfill_proposal_summaries(
        &mut self,
        wallet: &impl WalletView,
        chain: &impl ChainView,
    ) -> Result<(), BrowserError> {
        if !self.member.is_formed() {
            return Ok(());
        }
        let page = self
            .member
            .proposal_page(&MotionPageRequest {
                after_sequence: self.proposal_backfill_cursor,
                limit: 8,
                filter: MotionFilter::Dirty,
                search: None,
            })
            .map_err(core_error)?;
        self.proposal_backfill_cursor = page.next_sequence.unwrap_or(0);
        for row in page.items {
            match self
                .member
                .motion_state(wallet, chain, &row.txid)
                .map_err(core_error)?
                .snapshot
            {
                Ok(snapshot) => {
                    let display = payment_projection(
                        row.txid,
                        &snapshot.payment,
                        self.context.identity.network.bitcoin(),
                    )
                    .ok()
                    .map(|payment| {
                        let summary = VerifiedSummary {
                            header_sha256: header_digest(&snapshot.header),
                            payment: payment.clone(),
                        };
                        serde_json::to_vec(&summary)
                            .map(|bytes| (bytes, payment.amount_sat, payment.recipient))
                            .map_err(|_| invalid("proposal summary could not be stored"))
                    })
                    .transpose()?;
                    self.member
                        .index_verified_proposal(wallet, &row.txid, display)
                        .map_err(core_error)?;
                    self.member
                        .mark_proposal_details_checked(&row.txid)
                        .map_err(core_error)?;
                    #[cfg(all(debug_assertions, feature = "owned-network-qualification"))]
                    if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                        eprintln!(
                            "Proposal display revision: cause=backfill before={}",
                            self.revision
                        );
                    }
                    self.revision = self.revision.saturating_add(1);
                }
                Err(SpendError::UnknownInput) => {}
                Err(error) => return Err(core_error(error)),
            }
        }
        Ok(())
    }
    /// Rows of payments that are not settled. Settlement normally removes a
    /// payment's rows in the same pass; this covers a cleanup a full journal
    /// deferred (S17).
    pub(super) fn live_rows<'a>(
        &self,
        rows: &'a [MotionSummary],
    ) -> Result<Vec<&'a MotionSummary>, BrowserError> {
        let mut live = Vec::with_capacity(rows.len());
        for row in rows {
            if self
                .member
                .settled_payment(&row.txid)
                .map_err(core_error)?
                .is_none()
            {
                live.push(row);
            }
        }
        Ok(live)
    }
    pub(super) fn proposal_row(
        &self,
        row: &MotionSummary,
    ) -> Result<BrowserTableMotion, BrowserError> {
        self.proposal_row_with(row, &self.tally_chain_source())
    }
    /// Project a list's rows with one Tally chain reading for all of them.
    pub(super) fn proposal_rows(
        &self,
    ) -> impl Fn(&MotionSummary) -> Result<BrowserTableMotion, BrowserError> + '_ {
        let source = self.tally_chain_source();
        move |row| self.proposal_row_with(row, &source)
    }
    fn proposal_row_with(
        &self,
        row: &MotionSummary,
        source: &TallyChainSource,
    ) -> Result<BrowserTableMotion, BrowserError> {
        let state = self
            .member
            .proposal_lifecycle(&row.txid)
            .map_err(core_error)?
            .ok_or_else(|| invalid("proposal is unavailable"))?;
        let dismissal = self
            .member
            .proposal_dismissal(&row.txid)
            .map_err(core_error)?;
        let summary = row
            .summary
            .as_ref()
            .and_then(|bytes| serde_json::from_slice::<VerifiedSummary>(bytes).ok());
        let header_sha256 = summary
            .as_ref()
            .map(|summary| summary.header_sha256.clone())
            .unwrap_or_default();
        let payment = summary.map(|summary| summary.payment);
        let is_private_draft = self
            .member
            .proposal_private_hint(&row.txid)
            .map_err(core_error)?;
        let inputs = self.member.proposal_inputs(&row.txid).map_err(core_error)?;
        let observed = self.chain.display_observe(&row.txid, &inputs);
        let musig2 = self
            .member
            .musig2_status(&row.txid)
            .map_err(core_error)?
            .map(musig2_status_projection);
        let frost = self.frost_status_projection(&row.txid)?;
        let mut tally = self.cached_tally_status_with(&row.txid, source);
        let inputs_known = !inputs.is_empty()
            && inputs
                .iter()
                .all(|input| self.evidence.inputs.contains_key(input));
        if !inputs_known {
            if let Some(tally) = &mut tally {
                tally.expire();
            }
        }
        // An approval on offer may be sent whether or not its sample is still
        // current: the approval takes its own chain reading and repeats every check.
        let tally_can_approve =
            !self.uses_tally_status() || tally.as_ref().is_some_and(|s| s.can_approve);
        let approved = musig2.as_ref().is_some_and(|s| s.approved)
            || frost.as_ref().is_some_and(|s| s.approved);
        if let Some(tally) = &mut tally {
            // A later durable local receipt cannot regress behind a cached
            // resource assessment. These are the existing core projections.
            tally.approved |= approved;
            tally.prepared |= musig2.as_ref().is_some_and(|s| s.prepared)
                || frost.as_ref().is_some_and(|s| s.prepared);
            tally.signature_saved |= musig2.as_ref().is_some_and(|s| s.signature_saved)
                || frost.as_ref().is_some_and(|s| s.signature_saved);
            tally.signature_queued = musig2.as_ref().is_some_and(|s| s.signature_queued)
                || frost.as_ref().is_some_and(|s| s.signature_queued);
            tally.signature_accepted |= musig2.as_ref().is_some_and(|s| s.signature_accepted)
                || frost.as_ref().is_some_and(|s| s.signature_accepted);
            if approved || tally.signature_saved {
                tally.can_approve = false;
            }
            if !state.permits_dispatch()
                || state.chain_suppressed
                || state.chain_own_present
                || row.quorum_complete
            {
                tally.can_review_replacement = false;
            }
            if row.quorum_complete {
                tally.completion_known = true;
                tally.signatures = u32::from(self.context.identity.threshold);
                tally.can_approve = false;
            }
        }
        let open = state.permits_signing() && !state.chain_suppressed && !state.chain_own_present;
        let needs_resume =
            open && state.dispatch_paused && (approved || row.own_complete || row.quorum_complete);
        let needs_review = open && !row.quorum_complete && !approved && !row.own_complete;
        let mut phase = if observed.confirmations > 0 {
            BrowserTableMotionPhase::Confirmed
        } else if observed.spender == Some(row.txid) {
            BrowserTableMotionPhase::Broadcast
        } else if state.chain_suppressed {
            BrowserTableMotionPhase::InputAlreadySpent
        } else if state.local_stopped {
            BrowserTableMotionPhase::StoppedHere
        } else if state.closed() {
            BrowserTableMotionPhase::CannotComplete
        } else if row.quorum_complete {
            BrowserTableMotionPhase::Finalizing
        } else if state.local_declined {
            BrowserTableMotionPhase::DeclinedHere
        } else if approved || row.own_complete {
            BrowserTableMotionPhase::WaitingForOthers
        } else if payment.is_some() {
            BrowserTableMotionPhase::ReviewRequired
        } else {
            BrowserTableMotionPhase::Unknown
        };
        // Chain uncertainty is the same on snapshots, every list page and the
        // detail view. Passive attention and durable suppression remain intact;
        // signing still requires the action path's exact backend evidence.
        if !observed.is_fresh
            && !matches!(
                phase,
                BrowserTableMotionPhase::Unknown
                    | BrowserTableMotionPhase::CannotComplete
                    | BrowserTableMotionPhase::StoppedHere
                    | BrowserTableMotionPhase::DeclinedHere
            )
        {
            phase = BrowserTableMotionPhase::Unknown;
        }
        Ok(BrowserTableMotion {
            txid: row.txid.to_string(),
            header_sha256,
            details: if payment.is_some() {
                BrowserTablePaymentDetails::Available
            } else if !row.dirty {
                BrowserTablePaymentDetails::Unsupported
            } else {
                BrowserTablePaymentDetails::AwaitingEvidence
            },
            can_sign: open
                && inputs_known
                && tally_can_approve
                && !approved
                && !needs_resume
                && !row.own_complete
                && !row.quorum_complete
                && payment.is_some(),
            payment,
            proposed_by_me: row.proposer_slot == Some(self.context.identity.my_slot),
            signed_by_me: row.own_complete,
            signatures: tally.as_ref().map_or(row.signatures, |s| s.signatures),
            threshold: u32::from(self.context.identity.threshold),
            nonce_seats: if self.member.musig2_policy().is_some() {
                self.member
                    .musig2_counts(&row.txid)
                    .map(|(nonces, _)| nonces as u32)
                    .unwrap_or(0)
            } else {
                0
            },
            partial_seats: if self.member.musig2_policy().is_some() {
                self.member
                    .musig2_counts(&row.txid)
                    .map(|(_, partials)| partials as u32)
                    .unwrap_or(row.signatures)
            } else {
                0
            },
            phase,
            confirmations: observed.confirmations,
            incarnation: state.incarnation,
            needs_review,
            needs_resume,
            is_private_draft,
            proposer_slot: row.proposer_slot.map(u32::from),
            dismissed_new_activity: dismissal.new_activity,
            musig2,
            frost,
            tally,
        })
    }
    pub(super) fn proposal_detail_native(
        &mut self,
        txid: &Txid,
        now: u64,
    ) -> Result<BrowserTableProposalDetail, BrowserError> {
        self.proposal_detail_with_effect_gate(txid, now, |_| Ok(()))
    }
    pub(super) fn proposal_detail_with_effect_gate(
        &mut self,
        txid: &Txid,
        now: u64,
        mut admit: impl FnMut(DetailEffect) -> Result<(), BrowserError>,
    ) -> Result<BrowserTableProposalDetail, BrowserError> {
        admit(DetailEffect::Maintenance)?;
        self.maintain_proposal_projection(now)?;
        self.tally_projection.select(*txid);
        let before = self.member.proposal_summary(txid).map_err(core_error)?;
        let review = self.member.review_motion(&self.evidence, txid);
        if let Ok(review) = &review {
            let payment = payment_projection(
                *txid,
                review.payment(),
                self.context.identity.network.bitcoin(),
            )
            .ok();
            let display = payment
                .map(|payment| {
                    serde_json::to_vec(&VerifiedSummary {
                        header_sha256: header_digest(review.header()),
                        payment: payment.clone(),
                    })
                    .map(|bytes| (bytes, payment.amount_sat, payment.recipient))
                    .map_err(|_| invalid("proposal summary could not be stored"))
                })
                .transpose()?;
            admit(DetailEffect::VerifiedIndex)?;
            self.member
                .index_verified_proposal(&self.evidence, txid, display)
                .map_err(core_error)?;
            admit(DetailEffect::DetailsChecked)?;
            self.member
                .mark_proposal_details_checked(txid)
                .map_err(core_error)?;
        }
        let state = self
            .member
            .proposal_lifecycle(txid)
            .map_err(core_error)?
            .ok_or_else(|| invalid("proposal is unavailable"))?;
        let dismissal = self.member.proposal_dismissal(txid).map_err(core_error)?;
        let row = self
            .member
            .proposal_summary(txid)
            .map_err(core_error)?
            .ok_or_else(|| invalid("proposal is unavailable"))?;
        // Indexing records an attempt even when the verified facts are equal.
        // Only semantic changes invalidate native pages and exact detail reads.
        if before.is_none_or(|mut before| {
            before.revision = row.revision;
            before != row
        }) {
            self.revision = self.revision.saturating_add(1);
        }
        // Include the selected payment's local Tally facts in this exact
        // detail/revision. Otherwise its first background projection can
        // invalidate an opening that was just computed from the same facts.
        let evidence = self.evidence.clone();
        self.refresh_tally_projection(&evidence, txid)?;
        let mut motion = self.proposal_row(&row)?;

        if self.delivery_read_priority()? {
            // The ordinary snapshot retains its rows during a public read. Bring
            // its copy of the selected row up to the same assessment as this detail.
            if let Some(retained) = self.motions.iter_mut().find(|m| m.txid == motion.txid) {
                retained.clone_from(&motion);
            }
        }

        let observed = self
            .member
            .observe_proposal_contributions(&self.evidence, txid);

        let contributions = match observed {
            Ok(std::task::Poll::Ready(rows)) => Some(rows),
            Ok(std::task::Poll::Pending) => {
                motion.can_sign = false;
                if let Some(tally) = &mut motion.tally {
                    tally.expire();
                }
                None
            }
            Err(SpendError::UnknownInput) => None,
            Err(error) => return Err(core_error(error)),
        };
        let interactive = self.member.musig2_policy().is_some() || motion.frost.is_some();
        let member_decisions = (0..self.context.identity.members as u8)
            .map(|slot| {
                let facts = contributions
                    .as_ref()
                    .and_then(|rows| rows.iter().find(|row| row.0 == slot));
                BrowserTableProposalMemberDecision {
                    slot: u32::from(slot),
                    preparation_received: interactive
                        && facts.is_some_and(|(_, prepared, _)| *prepared),
                    own_contribution: match facts {
                        Some((_, _, true)) => BrowserTableOwnContribution::Complete,
                        Some((_, true, _)) if !interactive => BrowserTableOwnContribution::Partial,
                        None if contributions.is_none() => BrowserTableOwnContribution::Unknown,
                        _ => BrowserTableOwnContribution::None,
                    },
                    declined: state.declines.iter().any(|proof| proof.slot == slot),
                }
            })
            .collect();
        let overlaps = self
            .member
            .proposal_overlaps(
                txid,
                &MotionPageRequest {
                    limit: 9,
                    filter: MotionFilter::OverlapRisk,
                    ..Default::default()
                },
            )
            .map_err(core_error)?
            .items
            .iter()
            .filter(|row| row.txid != *txid)
            .take(8)
            .map(self.proposal_rows())
            .collect::<Result<_, _>>()?;
        let (authority_fingerprint, overlap_fingerprint, overlap_count) = match review {
            Ok(review) => (
                hex(&self.member.review_authority_id(&review)),
                review
                    .overlap_fingerprint()
                    .as_ref()
                    .map(|bytes| hex(bytes)),
                count_u32(review.overlap_count()),
            ),
            Err(SpendError::UnknownInput) => (String::new(), None, 0),
            Err(error) => return Err(core_error(error)),
        };
        Ok(BrowserTableProposalDetail {
            incarnation: state.incarnation,
            lifecycle_generation: state.generation,
            authority_fingerprint,
            member_decisions,
            comments: self
                .member
                .proposal_comments(txid)
                .map_err(core_error)?
                .into_iter()
                .map(|note| BrowserTableProposalComment {
                    seat: u32::from(note.slot) + 1,
                    text: note.text,
                })
                .collect(),
            can_decline: !motion.is_private_draft
                && self
                    .member
                    .proposal_decline_eligible(txid)
                    .map_err(core_error)?
                && motion.payment.is_some(),
            can_stop_work: self
                .member
                .payment_work_stoppable(txid, now)
                .map_err(core_error)?,
            can_discard: motion.is_private_draft
                && self.member.proposal_is_private(txid).map_err(core_error)?,
            can_resume: motion.needs_resume && motion.payment.is_some(),
            visible: !state.closed()
                && !state.local_declined
                && !state.discarded
                && !state.chain_suppressed
                && !state.chain_own_present,
            dismissed: dismissal.dismissed,
            dismissed_new_activity: dismissal.new_activity,
            pause_generation: state.dispatch_pause_generation,
            overlap_count,
            overlap_fingerprint,
            overlaps,
            delivery: self
                .member
                .payment_delivery(txid, now)
                .map_err(core_error)?
                .map(payment_delivery_projection),
            closure_reason: if state.closed_by_declines {
                Some(BrowserTableClosureReason::Declined)
            } else if state.local_stopped {
                Some(BrowserTableClosureReason::StoppedHere)
            } else {
                None
            },
            last_broadcast_attempt: self
                .member
                .last_broadcast_result(txid)
                .map_err(core_error)?
                .map(broadcast_attempt_to_native)
                .or_else(|| {
                    state
                        .broadcast_attempted
                        .then_some(BrowserTableBroadcastAttempt {
                            attempted_at: None,
                            result: BrowserTableBroadcastResult::Unknown,
                            reason: None,
                            prior_possibly_sent: true,
                        })
                }),
            motion,
        })
    }
    fn proposal_overview_native(&self) -> Result<BrowserTableProposalOverview, BrowserError> {
        // A Post-quantum table's proposals are not in the proposal index: count its motions.
        if self.context.wallet_kind == BrowserTableWalletKind::PostQuantum {
            return Ok(self.p2mr_overview());
        }
        let counts = self.member.display_proposal_counts().map_err(core_error)?;
        let attention = self
            .member
            .proposal_page_at(&MotionPageRequest {
                limit: 8,
                filter: MotionFilter::DisplayNeedsAttention,
                ..Default::default()
            })
            .map_err(core_error)?
            .items
            .iter()
            .map(self.proposal_rows())
            .collect::<Result<_, _>>()?;
        let notices = self.member.proposal_display_notices().map_err(core_error)?;
        let details = notices
            .recent
            .iter()
            .map(|notice| {
                let summary = self
                    .member
                    .proposal_summary(&notice.txid)
                    .map_err(core_error)?;
                let state = self
                    .member
                    .proposal_lifecycle(&notice.txid)
                    .map_err(core_error)?;
                Ok(BrowserTableProposalClosureNotice {
                    sequence: notice.sequence,
                    txid: notice.txid.to_string(),
                    amount_sat: summary.as_ref().and_then(|row| row.amount_sat),
                    recipient: summary.and_then(|row| row.recipient),
                    reason: match notice.cause {
                        ClosureCause::Declines => BrowserTableClosureReason::Declined,
                    },
                    declining_slots: state
                        .map(|state| {
                            state
                                .declines
                                .iter()
                                .map(|proof| u32::from(proof.slot))
                                .collect()
                        })
                        .unwrap_or_default(),
                })
            })
            .collect::<Result<_, BrowserError>>()?;
        Ok(BrowserTableProposalOverview {
            total_current: counts.active.min(u64::from(u32::MAX)) as u32,
            needs_review: counts.needs_review.min(u64::from(u32::MAX)) as u32,
            needs_resume: counts.needs_resume.min(u64::from(u32::MAX)) as u32,
            needs_attention: counts.needs_attention.min(u64::from(u32::MAX)) as u32,
            attention,
            revision: self
                .member
                .proposal_collection_revision()
                .map_err(core_error)?,
            backfill_pending: !self
                .member
                .proposal_page(&MotionPageRequest {
                    limit: 1,
                    filter: MotionFilter::Dirty,
                    ..Default::default()
                })
                .map_err(core_error)?
                .items
                .is_empty(),
            notices: BrowserTableProposalNotices {
                unread: notices.total_unacknowledged,
                high_water: notices.high_water,
                details,
            },
        })
    }
}

impl BrowserTableSession {
    pub(super) fn decline_motion_captured(
        &self,
        review: Arc<BrowserTableReview>,
        operation_id: String,
        now: u64,
        token: &crate::wallet::network_runtime::ExecutionToken,
        command: Option<command_outcomes::RecordedCommand>,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        let started = Instant::now();
        let delivery_end = NativeDeadline::after(Duration::from_secs(12))
            .map_err(|_| crate::wallet::network_runtime::ExecutionError::Deadline)?;
        let saved = {
            let mut state = self.lock()?;
            let _invocation = self.begin_recorded_command(token, command)?;
            let evidence = state.evidence.clone();
            let operation = operation_digest(&operation_id)?;
            state
                .member
                .decline_motion(&evidence, review.review.payment()?, operation, now)
                .map_err(|error| {
                    BrowserError::protocol(&format!("decline.{}", spend_reason(error)))
                })?;
            state.execution_now = now;
            state.revision = state.revision.saturating_add(1);
            let chain = state.chain.clone();
            state.project_motions(&evidence, &chain)?;
            state.snapshot()?
        };
        // Public delivery uses the captured owner. Failure cannot unsave the
        // decline, and we never extend the overall action budget here.
        if delivery_end.remaining().is_err() {
            return Ok(saved);
        }
        Ok(self
            .deliver_owed_captured(
                delivery_end,
                None,
                now.saturating_add(started.elapsed().as_secs()),
                token,
            )
            .unwrap_or(saved))
    }

    pub(super) fn resume_motion_captured(
        &self,
        review: Arc<BrowserTableReview>,
        overlap_acknowledgement: Option<String>,
        operation_id: String,
        electrum_endpoint: String,
        current_time_seconds: u64,
        token: &crate::wallet::network_runtime::ExecutionToken,
        command: Option<command_outcomes::RecordedCommand>,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        let native_start = roundtable::elapsed::Instant::now()
            .map_err(|_| crate::wallet::network_runtime::ExecutionError::Deadline)?;
        let phase_deadline = NativeDeadline::from_start(native_start, Duration::from_secs(6))
            .map_err(|_| crate::wallet::network_runtime::ExecutionError::Deadline)?;
        let delivery_end = NativeDeadline::from_start(native_start, Duration::from_secs(12))
            .map_err(|_| crate::wallet::network_runtime::ExecutionError::Deadline)?;
        let operation_started = Instant::now();
        let operation = operation_digest(&operation_id)?;
        let (wallet, evidence) = {
            let state = self.lock()?;
            (state.require_wallet()?, state.evidence.clone())
        };
        let client = self.backend_client_until(
            &electrum_endpoint,
            wallet.network()?,
            phase_deadline,
            token,
        )?;
        let reader = ElectrumChain {
            developer_log: self.developer_log(),
            client: &client,
            wallet: evidence.clone(),
            deadline: phase_deadline,
            remaining_requests: Cell::new(256),
            input_facts: Default::default(),
        };
        let chain = ObservedChain::for_approval(&reader, review.review.payment()?)
            .ok_or_else(|| invalid("fresh Bitcoin input evidence is unavailable"))?;
        client.check()?;
        let evidence_epoch = client.evidence_epoch();
        drop(reader);
        drop(client);
        let mut state = self.lock()?;
        check_preflight_current(&evidence_epoch, phase_deadline)?;
        let ack = parse_ack(overlap_acknowledgement.as_deref())?;
        let _resume = self.begin_recorded_command(token, command)?;
        let evidence = state.evidence.clone();
        let current_time_seconds =
            current_time_seconds.saturating_add(operation_started.elapsed().as_secs());
        state
            .member
            .resume_motion_with_operation(
                &evidence,
                &chain,
                review.review.payment()?,
                ack,
                operation,
                current_time_seconds,
            )
            .map_err(core_error)?;
        state.execution_now = current_time_seconds;
        state.chain.merge_display(&chain);
        state.acquisition_generation = state.acquisition_generation.saturating_add(1);
        state.revision = state.revision.saturating_add(1);
        let display = state.chain.clone();
        state.project_motions(&evidence, &display)?;
        let saved = state.snapshot()?;
        drop(_resume);
        drop(state);
        if delivery_end.remaining().is_err() {
            return Ok(saved);
        }
        Ok(self
            .deliver_owed_captured(
                delivery_end,
                Some(&electrum_endpoint),
                current_time_seconds,
                token,
            )
            .unwrap_or(saved))
    }
}
