//! Wallet synchronization completion is separate from server reachability.
// Bind the existing FFI names directly to shared Rust observation values.
pub use roundtable::app::observations::WalletFreshness as BrowserTableWalletFreshness;
pub use roundtable::app::observations::WalletSyncState as BrowserTableWalletSyncState;

use super::*;

pub(super) fn initial() -> BrowserTableWalletFreshness {
    BrowserTableWalletFreshness {
        state: BrowserTableWalletSyncState::NeverSynced,
        completed_at_seconds: None,
        execution_generation: None,
        network_epoch: crate::wallet::electrum_transport::network_epoch(),
        revision: 0,
    }
}

impl BrowserTableSession {
    /// Complete means the most recent wallet refresh fully finished in the
    /// currently adopted generation and route epoch. It does not authorize a
    /// payment; signing/broadcast still require their own fresh input preflight.
    pub fn wallet_freshness(&self) -> Result<BrowserTableWalletFreshness, BrowserError> {
        let mut facts = self
            .freshness
            .lock()
            .map_err(|_| invalid("wallet freshness unavailable"))?
            .clone();
        let current = if facts.state == BrowserTableWalletSyncState::Complete {
            self.execution.capture().ok()
        } else {
            None
        };
        project(&mut facts, current.as_ref());
        Ok(facts)
    }
}

// A retained observer checks only its originally captured foreground token.
// This is display freshness, never a new signing or network permission.
pub(super) fn project(
    facts: &mut BrowserTableWalletFreshness,
    current: Option<&crate::wallet::network_runtime::ExecutionToken>,
) {
    if facts.state == BrowserTableWalletSyncState::Complete
        && (current
            .filter(|token| token.is_current())
            .map(|token| token.generation())
            != facts.execution_generation
            || facts.network_epoch != crate::wallet::electrum_transport::network_epoch())
    {
        facts.state = BrowserTableWalletSyncState::Incomplete;
    }
}

// Native transitions retain the actual execution token and route epoch.
pub(super) trait WalletFreshnessExt {
    fn started(
        &mut self,
        token: &crate::wallet::network_runtime::ExecutionToken,
        network_epoch: u64,
    ) -> Result<u64, BrowserError>;
    fn finished(
        &mut self,
        token: &crate::wallet::network_runtime::ExecutionToken,
        ticket: u64,
        error: Option<&BrowserError>,
    );
}
impl WalletFreshnessExt for BrowserTableWalletFreshness {
    fn started(
        &mut self,
        token: &crate::wallet::network_runtime::ExecutionToken,
        network_epoch: u64,
    ) -> Result<u64, BrowserError> {
        token.check()?;
        self.state = BrowserTableWalletSyncState::Incomplete;
        self.execution_generation = Some(token.generation());
        self.network_epoch = network_epoch;
        self.revision = self.revision.saturating_add(1);
        Ok(self.revision)
    }

    fn finished(
        &mut self,
        token: &crate::wallet::network_runtime::ExecutionToken,
        ticket: u64,
        error: Option<&BrowserError>,
    ) {
        if self.execution_generation != Some(token.generation()) || self.revision != ticket {
            return;
        }
        self.state = match error {
            None if token.is_current()
                && self.network_epoch == crate::wallet::electrum_transport::network_epoch() =>
            {
                self.completed_at_seconds = Some(WallClock.now_unix());
                BrowserTableWalletSyncState::Complete
            }
            Some(BrowserError::Execution {
                status: crate::wallet::BrowserExecutionStatus::NeedsReconcile,
                ..
            }) => BrowserTableWalletSyncState::NeedsReconcile,
            _ => BrowserTableWalletSyncState::Incomplete,
        };
        self.revision = self.revision.saturating_add(1);
    }
}

// Controlled competing-scan fixtures use the same transitions as the job.
