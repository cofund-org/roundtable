//! Original scoped read attempt; dropping a result stops that attempt without
//! inventing a durable completion obligation. Drop never waits on a mutex.
use super::*;
use roundtable::runtime::reads::{PendingRead, ReadReceipt};
use std::task::Poll;

pub(crate) struct ReadEffect {
    operation: Arc<Operation>,
    pending: Option<PendingRead>,
    alive: Arc<AtomicBool>,
    key: ReadKey,
}
impl Operation {
    pub(in crate::wallet::wallet_store) fn offer_read(
        self: &Arc<Self>,
        query: Query,
        token: &network_runtime::ExecutionToken,
    ) -> Result<ReadEffect, BrowserError> {
        self.current()?;
        if token.generation() != self.token.generation() {
            return Err(refused());
        }
        let mut state = self.state.try_lock().map_err(|error| match error {
            std::sync::TryLockError::WouldBlock => BrowserError::Execution {
                status: BrowserExecutionStatus::Deferred,
                details: "wallet read bookkeeping is busy".into(),
            },
            std::sync::TryLockError::Poisoned(_) => refused(),
        })?;
        state.reap_read();
        if state.stopped
            || state.read.is_some()
            || state.active.is_some()
            || state
                .lane
                .as_ref()
                .is_some_and(|lane| !lane.ready_to_release())
        {
            return Err(refused());
        }
        let key = ReadKey::new(
            self.key,
            StoreKind::Wallet,
            state.next,
            query.expected_revision(),
            &query.digest(),
        );
        let next = state.next.next().map_err(|_| refused())?;
        let alive = Arc::new(AtomicBool::new(true));
        let pending = PendingRead::offered(key, state.deadline);
        state.read = Some((key, alive.clone()));
        state.next = next;
        Ok(ReadEffect {
            operation: self.clone(),
            pending: Some(pending),
            alive,
            key,
        })
    }
}
impl ReadEffect {
    pub(in crate::wallet::wallet_store) fn invoke(
        &mut self,
        runtime: &WalletRuntime,
    ) -> Result<(), BrowserError> {
        ensure_resolved(runtime)?;
        if !Arc::ptr_eq(&runtime.store_identity, &self.operation.store) {
            return Err(refused());
        }
        let mut state = self.operation.lock()?;
        let now = state.now()?;
        self.operation.current()?;
        if state.stopped || state.read.as_ref().map(|r| r.0) != Some(self.key) {
            return Err(refused());
        }
        self.pending
            .as_mut()
            .ok_or_else(refused)?
            .invoke(self.operation.key.owner(), now)
            .map_err(|_| refused())
    }
    pub(in crate::wallet::wallet_store) fn observed(
        &mut self,
        revision: u64,
    ) -> Result<(), BrowserError> {
        self.pending
            .as_mut()
            .ok_or_else(refused)?
            .observed(ReadReceipt {
                key: self.key,
                revision,
            })
            .map_err(|_| refused())
    }
    pub(in crate::wallet::wallet_store) fn poll_accept(
        &mut self,
    ) -> Poll<Result<(), BrowserError>> {
        // The result is owned already. Waiting for bookkeeping must not renew
        // its original authority or block the controller's poll.
        if let Err(error) = self.operation.current() {
            return Poll::Ready(Err(error));
        }
        let mut state = match self.operation.state.try_lock() {
            Ok(state) => state,
            Err(std::sync::TryLockError::WouldBlock) => return Poll::Pending,
            Err(_) => return Poll::Ready(Err(refused())),
        };
        let result = (|| {
            let now = state.now()?;
            self.operation.current()?;
            if state.stopped || state.read.as_ref().map(|r| r.0) != Some(self.key) {
                return Err(refused());
            }
            let _receipt = self
                .pending
                .take()
                .ok_or_else(refused)?
                .accept(self.operation.key.owner(), now)
                .map_err(|_| refused())?;

            state.read = None;
            Ok(())
        })();
        Poll::Ready(result)
    }
}
impl Drop for ReadEffect {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::Release);
    }
}
