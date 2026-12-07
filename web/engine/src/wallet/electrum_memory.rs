//! Native process budget and BDK candidate estimates over the shared reservation.
use roundtable_core::transport::memory as shared;
const LIMIT: usize = 64 * 1024 * 1024;
#[derive(Debug)]
pub(crate) struct MemoryBudget(shared::MemoryBudget);
static PROCESS: MemoryBudget = MemoryBudget(shared::MemoryBudget::new(LIMIT));

#[derive(Clone, Debug)]
pub(crate) struct MemoryGuard {
    reservation: shared::MemoryGuard,
    budget: &'static MemoryBudget,
}
impl MemoryGuard {
    pub(crate) fn shared(&self) -> shared::MemoryGuard {
        self.reservation.clone()
    }
    pub(crate) fn shared_budget(&self) -> &'static shared::MemoryBudget {
        &self.budget.0
    }
    pub(crate) fn new() -> Self {
        Self::new_in(&PROCESS)
    }
    pub(crate) fn new_in(budget: &'static MemoryBudget) -> Self {
        Self {
            reservation: shared::MemoryGuard::new_in(&budget.0),
            budget,
        }
    }
    pub(crate) fn budget(&self) -> &'static MemoryBudget {
        self.budget
    }
    pub(crate) fn charge(&self, bytes: usize) -> bool {
        self.reservation.charge(bytes)
    }
    pub(crate) fn require(&self, bytes: usize) -> Result<(), crate::wallet::BrowserError> {
        if self.charge(bytes) {
            Ok(())
        } else {
            Err(crate::wallet::BrowserError::Execution {
                status: crate::wallet::BrowserExecutionStatus::Limited,
                details: "process Electrum retained-work budget exceeded".to_owned(),
            })
        }
    }
    pub(crate) fn reserve_candidate(
        &self,
        wallet: &bdk_wallet::Wallet,
    ) -> Result<(), crate::wallet::BrowserError> {
        // Charge before loading a second owned wallet from SQLite. Existing
        // committed transaction Arcs themselves are baseline; the new candidate
        // and its decoded/indexed copies are work. Bounds deliberately include
        // vector capacity, witness offsets, graph/index nodes and signer metadata.
        let tx_bytes = wallet
            .tx_graph()
            .full_txs()
            .try_fold(0usize, |total, node| {
                total.checked_add(node.tx.total_size().saturating_mul(8))
            })
            .unwrap_or(usize::MAX);
        let scripts = wallet
            .spk_index()
            .revealed_spks(..)
            .count()
            .saturating_mul(512);
        self.require(tx_bytes.saturating_add(scripts).saturating_add(1024 * 1024))
    }
}
