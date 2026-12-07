//! One asynchronous public screen refresh. Busy owners/capacity defer the display;
//! invoked bookkeeping drains and never replays. No native review is returned.
use super::*;
use crate::wallet::network_runtime::ExecutionToken;
use std::task::Poll;

pub struct BrowserTableScreenProjection {
    pub snapshot: BrowserTableSnapshot,
    pub projection: Option<BrowserTableProjection>,
    pub diagnostics: Option<BrowserTableInvitationDiagnostics>,
}
#[derive(Clone, Copy)]
pub(super) enum Effect {
    Detail(proposals::DetailEffect),
    Snapshot,
}
pub(super) struct Ready {
    pub value: BrowserTableScreenProjection,
    pub revision: u64,
}
pub(super) struct Context {
    freshness: Arc<Mutex<BrowserTableWalletFreshness>>,
    original_execution: Option<ExecutionToken>,
}
impl Context {
    pub(super) fn capture(session: &BrowserTableSession) -> Self {
        Self {
            freshness: session.freshness.clone(),
            original_execution: session.execution.capture().ok(),
        }
    }
    fn observe(&self) -> Result<BrowserTableWalletFreshness, BrowserError> {
        let mut facts = self
            .freshness
            .lock()
            .map_err(|_| invalid("wallet freshness unavailable"))?
            .clone();
        wallet_freshness::project(&mut facts, self.original_execution.as_ref());
        Ok(facts)
    }
    pub(super) fn can_deliver(&self, ready: &Ready) -> Poll<Result<(), BrowserError>> {
        let Some(projection) = &ready.value.projection else {
            return Poll::Ready(Ok(()));
        };
        let mut facts = match self.freshness.try_lock() {
            Ok(facts) => facts.clone(),
            Err(std::sync::TryLockError::WouldBlock) => return Poll::Pending,
            Err(_) => return Poll::Ready(Err(invalid("wallet freshness unavailable"))),
        };
        wallet_freshness::project(&mut facts, self.original_execution.as_ref());
        let observed = &projection.wallet_freshness;
        Poll::Ready(
            if facts.state == observed.state
                && facts.completed_at_seconds == observed.completed_at_seconds
                && facts.execution_generation == observed.execution_generation
                && facts.network_epoch == observed.network_epoch
                && facts.revision == observed.revision
            {
                Ok(())
            } else {
                Err(deferred())
            },
        )
    }
    pub(super) fn run(
        &self,
        state: &mut SessionState,
        selected_txid: Option<String>,
        now: u64,
        mut admit: impl FnMut(Effect) -> Result<(), BrowserError>,
    ) -> Result<Ready, BrowserError> {
        state.execution_now = now;
        if state.protocol_storage_pending() || state.wallet_open.pending() {
            admit(Effect::Snapshot)?;
            // The existing snapshot helper returns retained, action-disabled facts
            // while storage owns the journal; never query fresh detail/window here.
            let snapshot = state.snapshot()?;
            if snapshot.storage_pending {
                return Ok(Ready {
                    revision: state.revision,
                    value: BrowserTableScreenProjection {
                        snapshot,
                        projection: None,
                        diagnostics: None,
                    },
                });
            }
        }
        state.wallet_open.require()?;
        let result = state.screen_projection_native(
            None,
            selected_txid,
            BrowserTablePageDirection::Before,
            32,
            now,
            || self.observe(),
            admit,
        );
        let projection = match result {
            Ok(value) => value,
            Err(error) => {
                // A refused result may follow saved bookkeeping. Invalidate earlier
                // observations without inventing progress for successful unchanged reads.
                state.revision = state.revision.saturating_add(1);
                return Err(error);
            }
        };
        let diagnostics = local_actions::invitation_diagnostics(state).ok();
        Ok(Ready {
            revision: state.revision,
            value: BrowserTableScreenProjection {
                snapshot: projection.snapshot.clone(),
                projection: Some(projection),
                diagnostics,
            },
        })
    }
}
#[cfg_attr(test, track_caller)]
pub(super) fn deferred() -> BrowserError {
    BrowserError::Execution {
        status: crate::wallet::BrowserExecutionStatus::Deferred,
        details: "screen projection is deferred".into(),
    }
}
