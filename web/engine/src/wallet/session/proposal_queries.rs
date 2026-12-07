//! Retained public proposal queries. Existing bookkeeping runs once; the result
//! contains display facts only and can never construct a native signing review.
use super::*;
pub use roundtable::app::local::ProposalQuery as BrowserTableProposalQuery;
use roundtable::store::proposals::MotionFilter;

pub use roundtable::app::local::ProposalQueryResult as BrowserTableProposalQueryResult;

#[derive(Clone, Copy, Debug)]
pub(super) enum Effect {
    Maintenance,
    Detail(proposals::DetailEffect),
}
pub(super) struct Ready {
    pub value: BrowserTableProposalQueryResult,
    pub revision: u64,
}
pub(super) fn validate(query: &BrowserTableProposalQuery) -> Result<(), BrowserError> {
    use BrowserTableProposalQuery::*;
    match query {
        Page { cursor, limit } => {
            proposals::request(cursor.as_deref(), *limit, MotionFilter::DisplayActive)?;
        }
        Window { anchor, limit, .. } | DismissedWindow { anchor, limit, .. } => {
            proposals::request(anchor.as_deref(), *limit, MotionFilter::DisplayActive)?;
        }
        Detail { txid } => {
            parse_txid(txid)?;
        }
        Overlaps {
            txid,
            cursor,
            limit,
        } => {
            parse_txid(txid)?;
            proposals::request(cursor.as_deref(), *limit, MotionFilter::OverlapRisk)?;
        }
    }
    Ok(())
}
pub(super) fn run(
    state: &mut SessionState,
    query: &BrowserTableProposalQuery,
    now: u64,
    mut admit: impl FnMut(Effect) -> Result<(), BrowserError>,
) -> Result<Ready, BrowserError> {
    use BrowserTableProposalQuery as Q;
    use BrowserTableProposalQueryResult as R;
    state.wallet_open.require()?;
    // Even a refused delivery may follow saved maintenance/index writes. Invalidate
    // previous projections before invocation and never repeat this body on error.
    state.revision = state
        .revision
        .checked_add(1)
        .ok_or_else(|| invalid("proposal revision exhausted"))?;
    let value = match query {
        Q::Page { cursor, limit } => R::Page {
            page: state.query_proposal_page(cursor.clone(), *limit, now, &mut admit)?,
        },
        Q::Window {
            anchor,
            direction,
            limit,
        } => R::Window {
            window: state.query_proposal_window(
                anchor.clone(),
                *direction,
                *limit,
                now,
                &mut admit,
            )?,
        },
        Q::DismissedWindow {
            anchor,
            direction,
            limit,
        } => R::Window {
            window: state.query_dismissed_proposal_window(
                anchor.clone(),
                *direction,
                *limit,
                now,
                &mut admit,
            )?,
        },
        Q::Detail { txid } => R::Detail {
            detail: state.query_proposal_detail(txid.clone(), now, &mut admit)?,
        },
        Q::Overlaps {
            txid,
            cursor,
            limit,
        } => R::Page {
            page: state.query_proposal_overlaps(
                txid.clone(),
                cursor.clone(),
                *limit,
                now,
                &mut admit,
            )?,
        },
    };
    Ok(Ready {
        value,
        revision: state.revision,
    })
}
