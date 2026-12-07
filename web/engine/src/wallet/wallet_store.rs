//! Native wallet transaction boundary. A successful transaction produces an
//! owned, non-cloneable completion carrying the exact candidate it persisted.
//! SQL completion and live promotion are separate operations; neither a queued
//! write nor an observed revision can manufacture this receipt.
use super::*;
use roundtable::elapsed::Deadline as NativeDeadline;

mod held;

mod operation;
mod read;
mod read_task;
mod schema;
mod sql;
pub(crate) use crate::changes::query::Query;
pub(super) use held::retain_evidence;

pub(crate) use operation::Operation;
pub(super) use read::{read_error, read_only};
pub(super) use read_task::ReadTask;
pub(crate) use read_task::Stamp;
pub(super) use schema::initialize;
use std::sync::atomic::{AtomicBool, Ordering};

pub(super) fn ensure_resolved(runtime: &WalletRuntime) -> Result<(), BrowserError> {
    if runtime.store_uncertain {
        return Err(completion_unknown());
    }

    operation::ensure_resolved(runtime)?;
    Ok(())
}

struct CompletionLease(Arc<AtomicBool>);
impl Drop for CompletionLease {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// A handle to the original wallet runtime and completion lane, never another
/// database opening. Owned scan operations can retain it across controller turns.
#[derive(Clone)]
pub(super) struct Handle {
    runtime: Arc<Mutex<WalletRuntime>>,
    completion_active: Arc<AtomicBool>,

    operation: Option<Arc<Operation>>,
    // Drop this after the runtime. Keep it on ephemeral handles, never on the
    // Operation stored inside that runtime, which would create an owner cycle.
    protocol_owner: Option<Arc<dyn Send + Sync>>,
}
impl Handle {
    pub(crate) fn for_operation(wallet: &BrowserWallet, operation: Arc<Operation>) -> Self {
        let mut handle = Self::for_wallet(wallet);
        handle.operation = Some(operation);
        handle
    }

    pub(crate) fn for_operation_with_owner<K: Send + Sync + 'static>(
        wallet: &BrowserWallet,
        operation: Arc<Operation>,
        owner: Arc<K>,
    ) -> Self {
        let mut handle = Self::for_operation(wallet, operation);
        handle.protocol_owner = Some(owner);
        handle
    }
    pub(super) fn for_wallet(wallet: &BrowserWallet) -> Self {
        Self {
            runtime: wallet.inner.clone(),
            completion_active: wallet.completion_active.clone(),

            operation: None,

            protocol_owner: None,
        }
    }
}

/// Enroll exactly the displayed address, without advancing the next-address
/// cursor. The original worker owns persistence through receipt promotion.

pub(super) fn track_first_receive_address(
    state: &mut WalletRuntime,
    token: &network_runtime::ExecutionToken,
    deadline: NativeDeadline,
) -> Result<(), BrowserError> {
    token.check()?;
    let mut candidate = state.mutation_candidate()?;
    if candidate.derivation_index(KeychainKind::External).is_none() {
        let _ = candidate.reveal_addresses_to(KeychainKind::External, 0);
    }
    let _admission = token.begin()?;
    if deadline.remaining().is_err() {
        return Err(BrowserError::Execution {
            status: BrowserExecutionStatus::Deadline,
            details: "address tracking deadline expired".into(),
        });
    }
    persist(state, candidate, electrum_sync::CommitMetadata::default())?.promote_current(
        state,
        token,
        deadline,
        || Ok(()),
    )?;
    Ok(())
}

/// One reserved mutation/completion per native wallet owner. It retains that
/// owner's original connection. Compatibility mutations remain serialized by
/// the same mutex and revision/cursor CAS; no second SQLite owner is created.
pub(super) struct Completion<T> {
    wallet: Handle,
    lane: Arc<CompletionLease>,
    worker: crate::wallet::native_task::Reserved<Result<T, BrowserError>>,
}
pub(super) struct CompletionTask<T> {
    task: crate::wallet::native_task::Task<Result<T, BrowserError>>,
    _lane: Arc<CompletionLease>,
}
impl<T: Send + 'static> CompletionTask<T> {
    pub(super) fn poll(&mut self) -> std::task::Poll<Result<T, BrowserError>> {
        self.task.poll().map(|result| {
            result
                .map_err(|_| completion_unknown())
                .and_then(|result| result)
        })
    }
}
fn completion_unknown() -> BrowserError {
    BrowserError::Execution {
        status: BrowserExecutionStatus::NeedsReconcile,
        details: "wallet worker completion is unknown; reopen and reconcile without replay".into(),
    }
}
impl<T: Send + 'static> Completion<T> {
    pub(super) fn reserve_for(wallet: &Handle) -> Result<Self, BrowserError> {
        wallet
            .completion_active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| BrowserError::Execution {
                status: BrowserExecutionStatus::Limited,
                details: "wallet already owns a pending storage completion".into(),
            })?;
        let lane = Arc::new(CompletionLease(wallet.completion_active.clone()));
        let worker = crate::wallet::native_task::Reserved::new("wallet-store-completion")?;
        Ok(Self {
            wallet: wallet.clone(),
            lane,
            worker,
        })
    }

    /// The closure handles its live admission separately from completion duty.
    /// In particular, preserving already accepted immutable data is allowed
    /// after cancellation. Dropping the task cannot stop an invoked effect.
    pub(super) fn start(
        self,
        effect: impl FnOnce(&mut WalletRuntime) -> Result<T, BrowserError> + Send + 'static,
    ) -> Result<CompletionTask<T>, BrowserError> {
        self.start_after(|| Ok(()), move |(), state| effect(state))
    }

    /// The reserved completion worker owns acquisition through commit, even
    /// if its controller handle is dropped. Wait for the read OUTSIDE the
    /// wallet mutex; unrelated wallet access must not wait on network I/O.
    pub(super) fn start_after<S: Send + 'static>(
        self,
        read: impl FnOnce() -> Result<S, BrowserError> + Send + 'static,
        effect: impl FnOnce(S, &mut WalletRuntime) -> Result<T, BrowserError> + Send + 'static,
    ) -> Result<CompletionTask<T>, BrowserError> {
        self.start_after_then((), read, effect, Ok)
    }

    /// Retain the original protocol owner until after the wallet guard and
    /// connection handle are released, including errors, cancellation and panic.
    /// `finish` runs on this same reserved worker after releasing the wallet
    /// mutex, so protocol adoption never reverses the session/wallet lock order.
    pub(super) fn start_after_then<S: Send + 'static, U: Send + 'static, K: Send + 'static>(
        self,
        retained: K,
        read: impl FnOnce() -> Result<S, BrowserError> + Send + 'static,
        effect: impl FnOnce(S, &mut WalletRuntime) -> Result<U, BrowserError> + Send + 'static,
        finish: impl FnOnce(U) -> Result<T, BrowserError> + Send + 'static,
    ) -> Result<CompletionTask<T>, BrowserError> {
        let Self {
            wallet,
            lane,
            worker,
        } = self;
        let in_flight = lane.clone();
        let task = worker.start(move || {
            // Local reverse drop order is intentional: close the runtime
            // handle before releasing the retained Member/OS lease.
            let _retained = retained;
            // Move the entire handle so even an uninvoked closure preserves
            // its runtime-before-protocol-owner drop order.
            let wallet = wallet;
            let _lane = in_flight;
            let input = read()?;
            let written = {
                let mut state = wallet
                    .runtime
                    .lock()
                    .map_err(|_| BrowserError::internal("wallet state lock is poisoned"))?;
                ensure_resolved(&state)?;

                {
                    operation::run(&mut state, wallet.operation.clone(), |state| {
                        effect(input, state)
                    })?
                }
            };
            finish(written)
        })?;
        Ok(CompletionTask { task, _lane: lane })
    }
}

pub(super) struct CommittedCandidate {
    effect: Option<operation::Effect>,
    candidate: WalletMutationCandidate,
    request: crate::changes::Commit,
}
impl CommittedCandidate {
    #[allow(unused_mut)] // The optional scoped receipt is feature-gated.
    pub(super) fn promote_current(
        mut self,
        runtime: &mut WalletRuntime,
        owner: &network_runtime::ExecutionToken,
        deadline: NativeDeadline,
        source_current: impl FnOnce() -> Result<(), BrowserError>,
    ) -> Result<bool, BrowserError> {
        // Accounting may wait. Finish it before the last SQLite revision read,
        // then apply the live gate without any intervening accounting wait.

        if let Some(effect) = &mut self.effect {
            effect.accept(Some(owner))?;
        }
        self.validate_target(runtime)?;
        source_current()?;

        let _scope_promotion = self
            .effect
            .as_ref()
            .map(|effect| effect.promotion_permit())
            .transpose()?;
        let _promotion = owner.begin()?;
        if deadline.remaining().is_err() {
            return Err(BrowserError::Execution {
                status: BrowserExecutionStatus::Deadline,
                details:
                    "wallet commit completed after its original deadline; reload committed state"
                        .into(),
            });
        }

        if let Some(effect) = &mut self.effect {
            effect.promoted();
        }
        runtime.wallet = self.candidate.wallet;
        Ok(self.request.staged().is_some())
    }

    #[allow(unused_mut)] // The optional scoped receipt is feature-gated.
    pub(super) fn promote(mut self, runtime: &mut WalletRuntime) -> Result<bool, BrowserError> {
        if let Some(effect) = &mut self.effect {
            effect.accept(None)?;
        }
        self.validate_target(runtime)?;

        let _scope_promotion = self
            .effect
            .as_ref()
            .map(|effect| effect.promotion_permit())
            .transpose()?;

        if let Some(effect) = &mut self.effect {
            effect.promoted();
        }
        runtime.wallet = self.candidate.wallet;
        Ok(self.request.staged().is_some())
    }

    fn validate_target(&self, runtime: &WalletRuntime) -> Result<(), BrowserError> {
        if !Arc::ptr_eq(&self.candidate.store_identity, &runtime.store_identity)
            || read_mutation_revision(&runtime.connection)? != self.request.resulting_revision()
        {
            return Err(BrowserError::Execution {
                status: BrowserExecutionStatus::NeedsReconcile,
                details: "wallet commit completed, but its candidate can no longer be adopted"
                    .into(),
            });
        }
        Ok(())
    }
}

/// The exclusive native store owner calls this. Async adapters run it on their
/// storage worker, outside portable progress. An error
/// grants no receipt and leaves the live wallet untouched. The existing schema
/// and transaction order are unchanged, including metadata-only graph revisions.
pub(super) fn persist(
    runtime: &mut WalletRuntime,
    candidate: WalletMutationCandidate,
    metadata: electrum_sync::CommitMetadata,
) -> Result<CommittedCandidate, BrowserError> {
    persist_inner(runtime, candidate, metadata, |_, _| Ok(()))
}

// Test-only fault/delay injection at the atomic boundary; production accepts
// only owned typed instructions, never arbitrary metadata SQL closures.

pub(super) fn resulting_revision(candidate: &WalletMutationCandidate) -> Result<i64, BrowserError> {
    if candidate.wallet.staged().is_some() || candidate.pending_clock.is_some() {
        candidate
            .expected_revision
            .checked_add(1)
            .ok_or_else(|| BrowserError::database("wallet mutation revision is exhausted"))
    } else {
        Ok(candidate.expected_revision)
    }
}

fn persist_inner(
    runtime: &mut WalletRuntime,
    mut candidate: WalletMutationCandidate,
    metadata: electrum_sync::CommitMetadata,
    extra: impl FnOnce(&crate::wallet::db::Transaction<'_>, i64) -> Result<(), BrowserError>,
) -> Result<CommittedCandidate, BrowserError> {
    ensure_resolved(runtime)?;
    if !Arc::ptr_eq(&candidate.store_identity, &runtime.store_identity) {
        return Err(BrowserError::Execution {
            status: BrowserExecutionStatus::NeedsReconcile,
            details: "wallet candidate belongs to another store owner".into(),
        });
    }
    let mut binding = metadata.binding();
    let mut staged = candidate.wallet.take_staged();
    if let Some(tick) = candidate.pending_clock {
        // A txid-only observation can advance ordering without changing BDK's
        // current graph. It still participates in the same revision and receipt.
        staged.get_or_insert_with(Default::default);
        binding.extend_from_slice(b"/Observation/v1");
        binding.extend_from_slice(&tick.to_be_bytes());
        for (id, time) in &candidate.wall_observations {
            use bitcoin::hashes::Hash;
            binding.extend_from_slice(id.as_byte_array());
            binding.extend_from_slice(&time.to_be_bytes());
        }
    }
    let request = crate::changes::Commit::new(candidate.expected_revision, staged, &binding)
        .map_err(|error| {
            BrowserError::database(match error {
                crate::changes::Error::InvalidRevision => "wallet mutation revision is invalid",
                crate::changes::Error::RevisionExhausted => "wallet mutation revision is exhausted",
            })
        })?;
    let revision = request.resulting_revision();

    let mut effect = runtime
        .store_operation
        .as_ref()
        .map(|operation| operation.offer(runtime, &request))
        .transpose()?;
    let transaction = runtime
        .connection
        .transaction()
        .map_err(BrowserError::database)?;

    if let Some(effect) = &mut effect {
        effect.invoke()?;
    }
    let written = (|| {
        if !crate::wallet::db::claim_revision(&transaction, candidate.expected_revision, revision)
            .map_err(BrowserError::database)?
        {
            return Err(conflict());
        }
        if let Some(staged) = request.staged() {
            WalletPersister::persist(&mut crate::wallet::db::InTransaction(&transaction), staged)
                .map_err(BrowserError::database)?;
        }
        metadata.apply(&transaction)?;
        if let Some(tick) = candidate.pending_clock {
            crate::wallet::db::advance_clock(&transaction, tick).map_err(BrowserError::database)?;
        }
        for (id, ts) in &candidate.wall_observations {
            crate::wallet::db::observe_wall(&transaction, *id, *ts)
                .map_err(BrowserError::database)?;
        }
        extra(&transaction, revision)?;

        Ok::<_, BrowserError>(())
    })();
    match sql::finish(transaction, written) {
        sql::Outcome::Committed => {}
        sql::Outcome::Aborted(error) => {
            if let Some(effect) = &mut effect {
                effect.aborted()?;
            }
            return Err(error);
        }
        sql::Outcome::Unknown => {
            runtime.store_uncertain = true;
            return Err(completion_unknown());
        }
    }

    if let Some(effect) = &mut effect {
        effect.committed()?;
    }
    Ok(CommittedCandidate {
        candidate,
        request,

        effect,
    })
}
fn conflict() -> BrowserError {
    BrowserError::database("wallet changed before the mutation could commit; retry the operation")
}
