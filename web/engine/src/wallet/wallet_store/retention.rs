//! Completion-only operation binding for an immutable held-row write. This
//! retains no candidate and has no promotion or private-continuation method.
use super::*;

pub(crate) struct Retention(Effect);
impl Operation {
    pub(in crate::wallet::wallet_store) fn retain(
        self: &Arc<Self>,
        runtime: &WalletRuntime,
        request: &crate::changes::Commit,
    ) -> Result<Retention, BrowserError> {
        ensure_resolved(runtime)?;
        if request.staged().is_some() || !Arc::ptr_eq(&self.store, &runtime.store_identity) {
            return Err(refused());
        }
        let mut state = self.lock()?;
        state.reap_read();
        if state.active.is_some()
            || state.read.is_some()
            || state
                .lane
                .as_ref()
                .is_some_and(|lane| !lane.ready_to_release())
        {
            return Err(refused());
        }
        let key = EffectKey::new(
            self.key,
            StoreKind::Wallet,
            state.next,
            request.expected_revision() as u64,
            &request.digest(),
        );
        let next = state.next.next().map_err(|_| refused())?;
        let expected =
            ExpectedCommit::wallet_metadata(key, request.digest()).map_err(|_| refused())?;
        // A CAS loser may now observe a newer committed graph. Replace only a
        // terminal lane, from the revision freshly read on this store owner.
        // This metadata-only operation cannot rebase or promote its old candidate.
        let mut lane = CommitLane::new(
            self.key.scope(),
            self.key.owner(),
            StoreKind::Wallet,
            request.expected_revision() as u64,
        );
        let handle = lane.offer_retention(expected).map_err(|_| refused())?;
        state.stopped = true;
        state.next = next;
        state.lane = Some(lane);
        state.active = Some((key, handle));
        Ok(Retention(Effect {
            operation: self.clone(),
            receipt: CommitReceipt {
                key,
                resulting_revision: request.resulting_revision() as u64,
                records: request.digest(),
            },
            invoked: false,
            committed: false,
            finished: false,
            promoted: false,
            permit: None,
        }))
    }
}
impl Retention {
    pub(in crate::wallet::wallet_store) fn invoke(&mut self) -> Result<(), BrowserError> {
        let mut state = self.0.operation.lock()?;
        let (lane, handle) = state.active(self.0.receipt.key)?;
        lane.invoke_retention(handle, self.0.operation.key.owner())
            .map_err(|_| refused())?;
        self.0.invoked = true;
        Ok(())
    }
    pub(in crate::wallet::wallet_store) fn aborted(&mut self) -> Result<(), BrowserError> {
        self.0.aborted()
    }
    pub(in crate::wallet::wallet_store) fn complete(&mut self) -> Result<(), BrowserError> {
        self.0.committed()?;
        let mut state = self.0.operation.lock()?;
        let (lane, handle) = state.active(self.0.receipt.key)?;
        lane.finish(handle).map_err(|_| refused())?;
        state.active = None;
        self.0.finished = true;
        Ok(())
    }
}
