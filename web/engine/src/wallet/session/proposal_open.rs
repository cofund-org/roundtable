//! One local proposal opening. Display/index bookkeeping is an invoked effect;
//! it must drain, and must never be retried after an ambiguous result.
use super::*;
#[derive(Clone, Copy, Debug)]
pub(super) enum Effect {
    InitialDetail(proposals::DetailEffect),
    Viewed,
    ReviewDetail(proposals::DetailEffect),
}

pub struct BrowserTableProposalOpening {
    pub txid: String,
    pub settled: bool,
    pub detail: Option<BrowserTableProposalDetail>,
    pub review: Option<Arc<BrowserTableReview>>,
    pub needs_wallet_refresh: bool,
}
pub(super) struct Ready {
    pub value: BrowserTableProposalOpening,
    pub revision: u64,
    pub completed: Completed,
}
/// Only a successfully completed opening exports this receipt. It carries no
/// review/approval authority, just whether the explicit visit was saved.
#[derive(Clone, Copy, Default)]
pub(super) struct Completed {
    viewed: bool,
}
// Shared with the original compatibility API; no chain acquisition or signing.
pub(super) fn review(
    state: &mut SessionState,
    txid: &str,
    admit: impl FnMut(Effect) -> Result<(), BrowserError>,
) -> Result<Arc<BrowserTableReview>, BrowserError> {
    review_with_receipt(state, txid, &mut Completed::default(), admit)
}
fn review_with_receipt(
    state: &mut SessionState,
    txid: &str,
    completed: &mut Completed,
    mut admit: impl FnMut(Effect) -> Result<(), BrowserError>,
) -> Result<Arc<BrowserTableReview>, BrowserError> {
    state.wallet_open.require()?;
    let txid = parse_txid(txid)?;
    let now = state.execution_now;
    if !completed.viewed {
        admit(Effect::Viewed)?;
        state
            .member
            .remember_proposal_viewed(&txid)
            .map_err(|error| invalid(&format!("review.{}", spend_reason(error))))?;
        completed.viewed = true;
    }
    // Project display first so the retained handle matches the indexed
    // terms. Stamp authority from that same review: a nested re-review in
    // `proposal_detail_native` can yield UnknownInput (empty fingerprint)
    // after this hold already succeeded, which hid Decline in the host.
    let mut detail = state.proposal_detail_with_effect_gate(&txid, now, |effect| {
        admit(Effect::ReviewDetail(effect))
    })?;
    let review = state
        .member
        .review_motion(&state.evidence, &txid)
        .map_err(|error| invalid(&format!("review.{}", spend_reason(error))))?;
    let facts = payment_projection(
        txid,
        review.payment(),
        state.context.identity.network.bitcoin(),
    )?;
    detail.authority_fingerprint = hex(&state.member.review_authority_id(&review));
    detail.overlap_fingerprint = review
        .overlap_fingerprint()
        .as_ref()
        .map(|bytes| hex(bytes));
    detail.overlap_count = count_u32(review.overlap_count());
    Ok(Arc::new(BrowserTableReview {
        review: Reviewed::Payment(review),
        facts,
        detail,
    }))
}
pub(super) fn logged(
    parent: &developer_log::DeveloperLogContext,
    run: impl FnOnce() -> Result<Arc<BrowserTableReview>, BrowserError>,
) -> Result<Arc<BrowserTableReview>, BrowserError> {
    let log = parent.operation("payment.review");
    let started = Instant::now();
    let result = run();
    match &result {
        Ok(review) => bitcoin_event(
            &log,
            "payment.review",
            "completed",
            Some(&review.facts.txid),
            "Review acquired",
            || serde_json::json!({"elapsed_ms": elapsed_millis(started)}),
        ),
        Err(error) => record_bitcoin_failure(&log, "payment.review", None, started, error),
    }
    result
}
pub(super) fn open(
    state: &mut SessionState,
    txid: &str,
    now: u64,
    admit: impl FnMut(Effect) -> Result<(), BrowserError>,
) -> Result<Ready, BrowserError> {
    refresh(state, txid, now, Completed::default(), admit)
}
/// Recompute current display/index facts only after the preceding opening
/// completed successfully. Errors never export a receipt. The caller retains
/// its original action, owner and bound; the old opaque review is discarded.
pub(super) fn refresh(
    state: &mut SessionState,
    txid: &str,
    now: u64,
    mut completed: Completed,
    mut admit: impl FnMut(Effect) -> Result<(), BrowserError>,
) -> Result<Ready, BrowserError> {
    // A Post-quantum table's proposals live in its own P2MR database.
    if state.context.wallet_kind == BrowserTableWalletKind::PostQuantum {
        let value = state.p2mr_opening(txid, now)?;
        return Ok(Ready {
            completed,
            revision: state.revision,
            value,
        });
    }
    let id = parse_txid(txid)?;
    if state
        .member
        .settled_payment(&id)
        .map_err(core_error)?
        .is_some()
    {
        return Ok(Ready {
            completed,
            revision: state.revision,
            value: BrowserTableProposalOpening {
                txid: txid.into(),
                settled: true,
                detail: None,
                review: None,
                needs_wallet_refresh: false,
            },
        });
    }
    state.wallet_open.require()?;
    // An error may follow a saved view/index write. Invalidate older projections
    // before the sequence, and retain exactly this revision through delivery.
    state.revision = state
        .revision
        .checked_add(1)
        .ok_or_else(|| invalid("proposal revision exhausted"))?;
    state.execution_now = now;
    let detail = state.proposal_detail_with_effect_gate(&id, now, |effect| {
        admit(Effect::InitialDetail(effect))
    })?;
    let mut needs_wallet_refresh = false;
    let review = if detail.visible && detail.motion.details == BrowserTablePaymentDetails::Available
    {
        match review_with_receipt(state, txid, &mut completed, &mut admit) {
            Ok(review) => Some(review),
            Err(BrowserError::InvalidInput { details })
                if details == "review.unknown_input" && completed.viewed =>
            {
                needs_wallet_refresh = true;
                None
            }
            Err(error) => return Err(error),
        }
    } else {
        None
    };
    Ok(Ready {
        completed,
        revision: state.revision,
        value: BrowserTableProposalOpening {
            txid: txid.into(),
            settled: false,
            detail: Some(detail),
            review,
            needs_wallet_refresh,
        },
    })
}
