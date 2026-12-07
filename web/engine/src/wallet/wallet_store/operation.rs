//! Original table operation carried by the native completion worker. This is
//! volatile accounting; neither its scope nor a receipt is recovered as consent.
use super::*;
use roundtable::elapsed::Deadline as NativeDeadline;
#[path = "read_effect.rs"]
mod read_effect;
#[path = "retention.rs"]
mod retention;
pub(super) use read_effect::ReadEffect;
use roundtable::runtime::{
    effects::{CommitReceipt, ExpectedCommit},
    identity::{EffectKey, OperationId, OperationKey, Phase, ReadKey, Scope, StoreKind},
    lane::{CommitLane, EffectHandle},
    time::{Deadline, Moment},
    NativeClock,
};

struct State {
    clock: NativeClock,
    deadline: Deadline,
    next: Phase,
    lane: Option<CommitLane>,
    active: Option<(EffectKey, EffectHandle)>,
    read: Option<(ReadKey, Arc<AtomicBool>)>,
    stopped: bool,
}
pub(crate) struct Operation {
    key: OperationKey,
    token: network_runtime::ExecutionToken,
    deadline: NativeDeadline,
    route: u64,
    store: Arc<()>,
    state: Mutex<State>,
}
fn refused() -> BrowserError {
    BrowserError::Execution {
        status: BrowserExecutionStatus::NeedsReconcile,
        details: "wallet effect binding or completion requires reconciliation".into(),
    }
}
impl Operation {
    /// Caller obtains scope from the original protected Member, on its native
    /// worker. Cross-check against the loaded wallet before constructing work.
    pub(crate) fn new(
        scope: Scope,
        runtime: &WalletRuntime,
        token: &network_runtime::ExecutionToken,
        deadline: NativeDeadline,
        route: u64,
    ) -> Result<Arc<Self>, BrowserError> {
        if runtime.committed_wallet_id()? != scope.wallet()
            || runtime.network()? != crate::wallet::session::mobile_network(scope.network())?
        {
            return Err(refused());
        }
        let deadline = token
            .deadline()
            .map_or(deadline, |limit| limit.intersect(deadline));
        let owner = token.portable_owner()?;
        let mut id = [0; 32];
        roundtable::entropy::fill(&mut id).map_err(|_| refused())?;
        let operation = OperationId::from_id(id).map_err(|_| refused())?;
        let mut clock = NativeClock::new().map_err(|_| refused())?;
        let portable_deadline = clock.deadline_at(deadline).map_err(|error| match error {
            roundtable::runtime::ClockError::Continuity(
                roundtable::runtime::time::TimeError::Expired,
            ) => BrowserError::Execution {
                status: BrowserExecutionStatus::Deadline,
                details: "wallet operation deadline expired before binding".into(),
            },
            _ => refused(),
        })?;
        let value = Arc::new(Self {
            key: OperationKey::new(scope, owner, operation),
            token: token.clone(),
            deadline,
            route,
            store: runtime.store_identity.clone(),
            state: Mutex::new(State {
                clock,
                deadline: portable_deadline,
                next: Phase::FIRST,
                lane: None,
                active: None,
                read: None,
                stopped: false,
            }),
        });
        value.current()?;
        Ok(value)
    }
    fn current(&self) -> Result<(), BrowserError> {
        self.token.check()?;
        if self.deadline.remaining().is_err() {
            return Err(BrowserError::Execution {
                status: BrowserExecutionStatus::Deadline,
                details: "wallet operation deadline expired".into(),
            });
        }
        if electrum_transport::network_epoch() != self.route {
            return Err(BrowserError::Execution {
                status: BrowserExecutionStatus::Deferred,
                details: "wallet operation route changed".into(),
            });
        }
        Ok(())
    }
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, State>, BrowserError> {
        self.state.lock().map_err(|_| refused())
    }
    pub(super) fn unresolved(&self) -> bool {
        self.lock().map_or(true, |state| {
            state
                .lane
                .as_ref()
                .is_some_and(|lane| !lane.ready_to_release())
        })
    }
    pub(super) fn offer(
        self: &Arc<Self>,
        runtime: &WalletRuntime,
        request: &crate::changes::Commit,
    ) -> Result<Effect, BrowserError> {
        self.current()?;
        if !Arc::ptr_eq(&self.store, &runtime.store_identity) {
            return Err(refused());
        }
        let mut state = self.lock()?;
        state.reap_read();
        if state.stopped || state.active.is_some() || state.read.is_some() {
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
        let expected = if request.staged().is_some() {
            ExpectedCommit::new(key, request.resulting_revision() as u64, request.digest())
        } else {
            ExpectedCommit::wallet_metadata(key, request.digest())
        }
        .map_err(|_| refused())?;
        let deadline = state.deadline;
        let lane = state.lane.get_or_insert_with(|| {
            CommitLane::new(
                self.key.scope(),
                self.key.owner(),
                StoreKind::Wallet,
                request.expected_revision() as u64,
            )
        });
        let handle = lane.offer(expected, deadline).map_err(|_| refused())?;
        state.next = next;
        state.active = Some((key, handle));
        Ok(Effect {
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
        })
    }
}
impl State {
    fn reap_read(&mut self) {
        if self
            .read
            .as_ref()
            .is_some_and(|(_, alive)| !alive.load(Ordering::Acquire))
        {
            self.read = None;
            self.stopped = true;
        }
    }
    fn now(&mut self) -> Result<Moment, BrowserError> {
        self.clock
            .sample()
            .map(|sample| sample.monotonic)
            .map_err(|_| refused())
    }
    fn active(&mut self, key: EffectKey) -> Result<(&mut CommitLane, &EffectHandle), BrowserError> {
        let (actual, handle) = self.active.as_ref().ok_or_else(refused)?;
        if *actual != key {
            self.stopped = true;
            return Err(refused());
        }
        Ok((self.lane.as_mut().ok_or_else(refused)?, handle))
    }
}
pub(super) struct Effect {
    operation: Arc<Operation>,
    receipt: CommitReceipt,
    invoked: bool,
    committed: bool,
    finished: bool,
    promoted: bool,
    permit: Option<network_runtime::ExecutionPermit>,
}
impl Effect {
    /// Called after BEGIN, immediately before any candidate/metadata mutation.
    pub(super) fn invoke(&mut self) -> Result<(), BrowserError> {
        self.operation.current()?;
        let permit = self.operation.token.begin()?;
        let mut state = self.operation.lock()?;
        let now = state.now()?;
        self.operation.current()?;
        let (lane, handle) = state.active(self.receipt.key)?;
        lane.invoke(handle, self.operation.key.owner(), now)
            .map_err(|_| refused())?;
        self.invoked = true;
        self.permit = Some(permit);
        Ok(())
    }
    /// Positive SQLite commit result. Revocation cannot discard completion duty.
    pub(super) fn committed(&mut self) -> Result<(), BrowserError> {
        let mut state = self.operation.lock()?;
        let (lane, handle) = state.active(self.receipt.key)?;
        if self.operation.current().is_err() {
            lane.stop(handle).map_err(|_| refused())?;
        }
        lane.committed(handle, self.receipt)
            .map_err(|_| refused())?;

        self.committed = true;
        Ok(())
    }
    /// Only called after the original transaction positively rolled back.
    pub(super) fn aborted(&mut self) -> Result<(), BrowserError> {
        let mut state = self.operation.lock()?;
        state.stopped = true;
        let (lane, handle) = state.active(self.receipt.key)?;
        lane.aborted(handle).map_err(|_| refused())?;
        lane.finish(handle).map_err(|_| refused())?;
        state.active = None;
        self.finished = true;
        Ok(())
    }
    /// Consume the exact receipt under its original owner; a receipt alone
    /// cannot promote a candidate or extend the operation's permission.
    pub(super) fn accept(
        &mut self,
        owner: Option<&network_runtime::ExecutionToken>,
    ) -> Result<(), BrowserError> {
        let mut state = self.operation.lock()?;
        let now = state.now()?;
        let current = self.operation.current().and_then(|()| {
            if owner.is_some_and(|owner| owner.generation() != self.operation.token.generation()) {
                Err(refused())
            } else {
                Ok(())
            }
        });
        let (lane, handle) = state.active(self.receipt.key)?;
        if current.is_err() {
            lane.stop(handle).map_err(|_| refused())?;
        }
        let allowed = lane
            .can_continue(handle, self.operation.key.owner(), now)
            .map_err(|_| refused())?;
        lane.finish(handle).map_err(|_| refused())?;
        state.active = None;
        self.finished = true;
        if !allowed {
            state.stopped = true;
            return Err(current.err().unwrap_or_else(refused));
        }
        current
    }
}
impl Effect {
    pub(super) fn promotion_permit(
        &self,
    ) -> Result<network_runtime::ExecutionPermit, BrowserError> {
        self.operation.current()?;
        Ok(self.operation.token.begin()?)
    }
    pub(super) fn promoted(&mut self) {
        self.promoted = true;
    }
}
impl Drop for Effect {
    fn drop(&mut self) {
        if self.finished {
            if !self.promoted {
                if let Ok(mut state) = self.operation.lock() {
                    state.stopped = true;
                }
            }
            return;
        }
        let Ok(mut state) = self.operation.lock() else {
            return;
        };
        state.stopped = true;
        let Ok((lane, handle)) = state.active(self.receipt.key) else {
            return;
        };
        let _ = lane.stop(handle);
        if self.invoked && !self.committed {
            // Retain the unresolved lane. A replacement operation cannot erase
            // it; the native owner must stop and reopen/reconcile without replay.
            let _ = lane.indeterminate(handle);
        } else if lane.finish(handle).is_ok() {
            state.active = None;
        }
    }
}

/// Install only for one reserved worker effect under the original wallet mutex.
/// An unresolved predecessor is sticky; no unscoped compatibility call can
/// silently replace it. A panic poisons that same native mutex.
pub(super) fn run<T>(
    runtime: &mut WalletRuntime,
    operation: Option<Arc<Operation>>,
    effect: impl FnOnce(&mut WalletRuntime) -> Result<T, BrowserError>,
) -> Result<T, BrowserError> {
    super::ensure_resolved(runtime)?;
    if runtime.store_operation.is_some() {
        return Err(refused());
    }
    runtime.unresolved_operation = None;
    runtime.store_operation = operation;
    let result = effect(runtime);
    if let Some(operation) = runtime.store_operation.take() {
        if operation.unresolved() {
            runtime.unresolved_operation = Some(operation);
        }
    }
    result
}

pub(crate) fn ensure_resolved(runtime: &WalletRuntime) -> Result<(), BrowserError> {
    if runtime
        .store_operation
        .as_ref()
        .is_some_and(|active| active.unresolved())
        || runtime
            .unresolved_operation
            .as_ref()
            .is_some_and(|old| old.unresolved())
    {
        return Err(refused());
    }
    Ok(())
}
