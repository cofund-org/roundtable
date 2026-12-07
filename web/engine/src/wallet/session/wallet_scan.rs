//! Owned table scan observation and final adoption. Native I/O runs on bounded
//! workers; every poll retains the original ticket, generation, route and deadline.
use super::*;
use crate::wallet::{electrum_sync, native_task, network_runtime, wallet_store};
use roundtable::elapsed::Deadline as NativeDeadline;
use std::task::Poll;

pub(super) struct Projection {
    pub(super) evidence: LocalWalletView,
    pub(super) facts: WalletFacts,
    pub(super) revision: i64,
    pub(super) sync: crate::wallet::BrowserSyncResult,
}
impl Projection {
    fn capture(
        state: &mut crate::wallet::WalletRuntime,
        completion: electrum_sync::ScanCompletion,
    ) -> Result<Self, BrowserError> {
        state.refresh_committed()?;
        let revision = crate::wallet::read_mutation_revision(&state.connection)?;
        if revision != completion.revision {
            return Err(stale("wallet changed after the completed scan observation"));
        }
        let value = Self {
            evidence: LocalWalletView::from_wallet(&state.wallet)?,
            facts: WalletFacts::from_wallet(
                &state.connection,
                &state.wallet,
                state.public_descriptors()?,
            )?,
            revision,
            sync: completion.result,
        };
        if crate::wallet::read_mutation_revision(&state.connection)? != revision {
            return Err(stale("wallet changed while capturing scan projection"));
        }
        Ok(value)
    }
}

enum Phase {
    Track,
    Tracking(wallet_store::CompletionTask<()>),
    Scan(electrum_sync::Refresh),
    Capture(electrum_sync::ScanCompletion),
    Reading(wallet_store::ReadTask<Projection>),
    Done,
}

pub(super) struct Observation {
    wallet: wallet_store::Handle,
    token: network_runtime::ExecutionToken,
    deadline: NativeDeadline,
    network_epoch: u64,
    refresh: Option<electrum_sync::Refresh>,
    phase: Phase,
}
impl Observation {
    fn with_handle(
        wallet: wallet_store::Handle,
        endpoint: &str,
        stop_gap: u32,
        refresh: crate::wallet::BrowserRoundtableChainRefresh,
        token: &network_runtime::ExecutionToken,
        deadline: NativeDeadline,
    ) -> Result<Self, BrowserError> {
        crate::wallet::validate_electrum_endpoint(endpoint)?;
        let stop_gap = crate::wallet::bounded_usize(
            stop_gap,
            crate::wallet::MAX_ELECTRUM_STOP_GAP,
            "Electrum stop gap",
        )? as u32;
        Ok(Self {
            wallet: wallet.clone(),
            token: token.clone(),
            deadline,
            network_epoch: crate::wallet::electrum_transport::network_epoch(),
            refresh: Some(electrum_sync::Refresh::with_handle(
                wallet, endpoint, stop_gap, 20, refresh, token, deadline,
            )?),
            phase: Phase::Track,
        })
    }

    fn current(&self) -> Result<(), BrowserError> {
        self.token.check()?;
        if self.deadline.remaining().is_err() {
            return Err(BrowserError::Execution {
                status: crate::wallet::BrowserExecutionStatus::Deadline,
                details: "wallet scan projection deadline expired".into(),
            });
        }
        if self.network_epoch != crate::wallet::electrum_transport::network_epoch() {
            return Err(stale("wallet scan route changed"));
        }
        Ok(())
    }

    pub(super) fn poll(&mut self) -> Poll<Result<Projection, BrowserError>> {
        match self.advance() {
            Ok(result) => result,
            Err(error) => {
                self.phase = Phase::Done;
                Poll::Ready(Err(error))
            }
        }
    }

    fn advance(&mut self) -> Result<Poll<Result<Projection, BrowserError>>, BrowserError> {
        match std::mem::replace(&mut self.phase, Phase::Done) {
            Phase::Track => {
                self.current()?;
                let token = self.token.clone();
                let deadline = self.deadline;
                self.phase = Phase::Tracking(
                    wallet_store::Completion::reserve_for(&self.wallet)?.start(move |state| {
                        wallet_store::track_first_receive_address(state, &token, deadline)
                    })?,
                );
            }
            // Do not interrupt a durable completion obligation on revocation.
            Phase::Tracking(mut task) => match task.poll() {
                Poll::Pending => self.phase = Phase::Tracking(task),
                Poll::Ready(result) => {
                    result?;
                    self.current()?;
                    self.phase = Phase::Scan(
                        self.refresh
                            .take()
                            .ok_or_else(|| invalid("wallet refresh already consumed"))?,
                    );
                }
            },
            Phase::Scan(mut scan) => match scan.poll() {
                Poll::Pending => self.phase = Phase::Scan(scan),
                Poll::Ready(result) => {
                    let completion = result?;
                    self.current()?;
                    self.phase = Phase::Capture(completion);
                }
            },
            Phase::Capture(completion) => {
                self.current()?;
                let query = wallet_store::Query::snapshot(Some(completion.revision))
                    .map_err(|_| invalid("invalid wallet projection query"))?;
                self.phase = Phase::Reading(self.wallet.read(
                    &self.token,
                    self.deadline,
                    query,
                    move |state| Projection::capture(state, completion),
                )?);
            }
            Phase::Reading(mut task) => match task.poll() {
                Poll::Pending => self.phase = Phase::Reading(task),
                Poll::Ready(result) => {
                    let projection = result??;
                    self.current()?;
                    return Ok(Poll::Ready(Ok(projection)));
                }
            },
            Phase::Done => return Err(invalid("wallet scan projection already consumed")),
        }
        Ok(Poll::Pending)
    }
}

/// One scan result, consumed by its original table controller only.
pub(super) struct Completed {
    pub(super) snapshot: BrowserTableSnapshot,
    pub(super) sync: crate::wallet::BrowserSyncResult,
}

struct Adopted {
    snapshot: BrowserTableSnapshot,
    lease: Arc<preparation::CommitLease>,
}

/// What one adoption pass gives its scan.
enum Adoption {
    Adopted(Adopted),
    /// A browser could not wait for a turn or for someone else's storage
    /// before anything was adopted: the same target and projection go back to
    /// the scan's next poll, under the same ticket, owner and deadline.
    NotYet(Target, Projection),
}

enum TablePhase {
    Starting(Setup),
    Capturing {
        setup: Setup,
        ticket: u64,
    },
    Binding(native_task::Task<Result<Observation, BrowserError>>),
    Observing(Observation),
    Captured(Projection),
    Adopting {
        task: native_task::Task<Result<Adoption, BrowserError>>,
        sync: crate::wallet::BrowserSyncResult,
    },
    Publishing(Completed, Arc<preparation::CommitLease>),
    Failing(BrowserError),
    Done,
}

/// No native lock or I/O at construction. The original budget and route are
/// captured before a setup turn can wait for freshness, state or owner binding.
struct Setup {
    state: Arc<Mutex<SessionState>>,
    freshness: Arc<Mutex<BrowserTableWalletFreshness>>,
    preparation_commit: preparation::Lane,
    // Attempt-local restrictions apply to work, never to the wallet's lasting
    // execution binding. Both tokens retain the same original owner.
    adoption_owner: network_runtime::ExecutionToken,
    token: network_runtime::ExecutionToken,
    deadline: NativeDeadline,
    network_epoch: u64,
    endpoint: String,
    stop_gap: u32,
    refresh: crate::wallet::BrowserRoundtableChainRefresh,
}
impl Setup {
    /// Capture labels from the original opened Member on the binding worker.
    /// Never invent a history from a path or a fresh random ID.
    fn capture_operation(
        &self,
        wallet: &BrowserWallet,
        ticket: u64,
        acquisition: u64,
    ) -> Result<Arc<wallet_store::Operation>, BrowserError> {
        let scope = loop {
            self.current()?;
            if let Some(state) = try_guard(&self.state, "session state unavailable")? {
                if let Some(freshness) = try_guard(&self.freshness, "wallet freshness unavailable")?
                {
                    if state.acquisition_generation != acquisition
                        || freshness.revision != ticket
                        || freshness.execution_generation != Some(self.token.generation())
                        || freshness.network_epoch != self.network_epoch
                    {
                        return Err(stale(
                            "wallet operation was superseded before scope capture",
                        ));
                    }
                    let scope = state
                        .member
                        .runtime_scope()
                        .map_err(|_| invalid("invalid protected wallet operation scope"))?;
                    self.current()?;
                    break scope;
                }
            }
            crate::wallet::wait::pause(Duration::from_millis(5))?;
        };
        loop {
            self.current()?;
            if let Some(state) = try_guard(&wallet.inner, "wallet state unavailable")? {
                return wallet_store::Operation::new(
                    scope,
                    &state,
                    &self.token,
                    self.deadline,
                    self.network_epoch,
                );
            }
            crate::wallet::wait::pause(Duration::from_millis(5))?;
        }
    }

    fn current(&self) -> Result<(), BrowserError> {
        self.token.check()?;
        if self.deadline.remaining().is_err() {
            return Err(BrowserError::Execution {
                status: crate::wallet::BrowserExecutionStatus::Deadline,
                details: "wallet scan deadline expired during setup".into(),
            });
        }
        if self.network_epoch != crate::wallet::electrum_transport::network_epoch() {
            return Err(stale("wallet scan route changed during setup"));
        }
        Ok(())
    }
}

/// Failure completion changes only its own already-incomplete freshness. It
/// needs no renewed live authority and cannot overwrite a newer scan's status.
struct Finish {
    freshness: std::sync::Weak<Mutex<BrowserTableWalletFreshness>>,
    token: network_runtime::ExecutionToken,
    ticket: u64,
}
impl Finish {
    fn failure_ready(&self, error: &BrowserError) -> Result<bool, BrowserError> {
        let Some(freshness) = self.freshness.upgrade() else {
            return Ok(true);
        };
        let Some(mut facts) = try_guard(&freshness, "wallet freshness unavailable")? else {
            return Ok(false);
        };
        facts.finished(&self.token, self.ticket, Some(error));
        Ok(true)
    }
}

/// Scheduling priority for the latest captured scan, not execution authority.
/// Only new chain acquisitions yield. Relay delivery, durable completions and
/// newer scans still run, and all original adoption checks remain mandatory.
/// The session holds a weak reference so a dropped controller cannot leave a
/// sticky busy flag. An invoked adoption worker retains the turn until it exits.
pub(super) struct AcquisitionTurn {
    token: network_runtime::ExecutionToken,
    deadline: NativeDeadline,
    network_epoch: u64,
}
impl AcquisitionTurn {
    pub(super) fn is_current(&self) -> bool {
        self.deadline.remaining().is_ok()
            && self.network_epoch == crate::wallet::electrum_transport::network_epoch()
            && self.token.check().is_ok()
    }
}

/// The original native session state, not a second Member or SQLite opening.
/// Session destruction still revokes the captured token before releasing its
/// own reference. An invoked worker retains the old state only until it exits.
struct Target {
    _acquisition_turn: Arc<AcquisitionTurn>,
    state: Arc<Mutex<SessionState>>,
    freshness: Arc<Mutex<BrowserTableWalletFreshness>>,
    wallet: Arc<BrowserWallet>,
    acquisition: u64,
    ticket: u64,
    network_epoch: u64,
    token: network_runtime::ExecutionToken,
    deadline: NativeDeadline,
}

impl Target {
    fn current(&self) -> Result<(), BrowserError> {
        self.token.check()?;
        if self.deadline.remaining().is_err() {
            return Err(BrowserError::Execution {
                status: crate::wallet::BrowserExecutionStatus::Deadline,
                details: "wallet scan deadline expired before projection adoption".into(),
            });
        }
        if self.network_epoch != crate::wallet::electrum_transport::network_epoch() {
            return Err(stale(
                "wallet scan route changed before projection adoption",
            ));
        }
        Ok(())
    }

    /// Wait one bounded slice for `wait`, after releasing `held`. `false` where
    /// this platform cannot wait for it (a browser waiting on a turn or on
    /// someone else): the caller hands its untouched target back instead.
    #[cfg_attr(test, track_caller)]
    fn wait_for(&self, wait: StorageWait, held: impl Sized) -> Result<bool, BrowserError> {
        drop(held);
        self.current()?;
        // Native worker only. All state guards have been released before this
        // bounded wait; the controller only polls a task handle.

        Ok(wait
            .wait(
                (),
                self.deadline
                    .remaining()
                    .unwrap_or_default()
                    .min(Duration::from_millis(5)),
            )
            .is_ok())
    }
    #[cfg_attr(test, track_caller)]
    fn wait_turn(&self) -> Result<bool, BrowserError> {
        self.wait_for(StorageWait::Later, ())
    }

    fn adopt(self, projection: Projection) -> Result<Adoption, BrowserError> {
        loop {
            self.current()?;
            let Some(mut state) = try_guard(&self.state, "session state unavailable")? else {
                if !self.wait_turn()? {
                    return Ok(Adoption::NotYet(self, projection));
                }
                continue;
            };
            // The scan can be the only active controller. Account the original
            // journal/opening receipt instead of waiting for an unrelated relay
            // turn to collect it. Preparation ownership still blocks here, and
            // completion never replaces the scan's original admission gates.
            // Work this session's own workers hold is waited for in place, so a
            // browser runs it rather than giving up on it.
            match state.storage_wait(&self.state, Settle::Wallet)? {
                StorageWait::Settled => {}
                wait => {
                    if !self.wait_for(wait, state)? {
                        return Ok(Adoption::NotYet(self, projection));
                    }
                    continue;
                }
            }
            let Some(freshness) = try_guard(&self.freshness, "wallet freshness unavailable")?
            else {
                drop(state);
                if !self.wait_turn()? {
                    return Ok(Adoption::NotYet(self, projection));
                }
                continue;
            };
            let Some(committed) = try_guard(&self.wallet.inner, "wallet state unavailable")? else {
                drop(freshness);
                drop(state);
                if !self.wait_turn()? {
                    return Ok(Adoption::NotYet(self, projection));
                }
                continue;
            };
            if state.acquisition_generation != self.acquisition
                || freshness.revision != self.ticket
                || freshness.execution_generation != Some(self.token.generation())
                || freshness.network_epoch != self.network_epoch
                || !state
                    .wallet
                    .as_ref()
                    .is_some_and(|wallet| Arc::ptr_eq(wallet, &self.wallet))
            {
                return Err(stale(
                    "wallet scan was superseded before projection adoption",
                ));
            }
            if crate::wallet::read_mutation_revision(&committed.connection)? != projection.revision
            {
                return Err(stale("wallet changed after scan projection capture"));
            }
            // Final live gate follows the last SQLite read. The receipt never
            // renews its original owner, source, ticket or deadline.
            let _publish = self.token.begin()?;
            self.current()?;
            let mut projection = projection;
            projection
                .facts
                .publish(&committed, projection.revision, WallClock.now_unix())?;
            state.acquisition_generation = state.acquisition_generation.saturating_add(1);

            state
                .member
                .note_tally_tip_hint(committed.wallet.latest_checkpoint().hash());
            state.evidence = projection.evidence;
            state.wallet_facts = projection.facts;
            state.revision = state.revision.saturating_add(1);
            drop(committed);
            let snapshot = state.execution_snapshot()?;
            // Snapshot projection may itself touch the protocol store. Do not
            // return a late result as a completed scan to replacement UI.
            self.current()?;
            // Snapshot first, then reserve under the same state/freshness
            // guards. Background turns must not invalidate this completed
            // observation while its original controller awaits delivery.
            let lease = state.preparation_commit.reserve()?;
            drop(freshness);
            return Ok(Adoption::Adopted(Adopted { snapshot, lease }));
        }
    }
}

fn try_guard<'a, T>(
    owner: &'a Mutex<T>,
    poisoned: &str,
) -> Result<Option<std::sync::MutexGuard<'a, T>>, BrowserError> {
    match owner.try_lock() {
        Ok(guard) => Ok(Some(guard)),
        Err(std::sync::TryLockError::WouldBlock) => Ok(None),
        Err(std::sync::TryLockError::Poisoned(_)) => Err(invalid(poisoned)),
    }
}

/// Final result delivery is separate from worker adoption. Waiting for a
/// receiver never extends the original permission or scan ticket. Weak native
/// references cannot keep a closed session's Member alive merely for display.
struct Publication {
    state: std::sync::Weak<Mutex<SessionState>>,
    freshness: std::sync::Weak<Mutex<BrowserTableWalletFreshness>>,
    acquisition: u64,
    ticket: u64,
    token: network_runtime::ExecutionToken,
    network_epoch: u64,
    deadline: NativeDeadline,
}
impl Publication {
    fn current(&self) -> Result<(), BrowserError> {
        self.token.check()?;
        if self.deadline.remaining().is_err() {
            return Err(BrowserError::Execution {
                status: crate::wallet::BrowserExecutionStatus::Deadline,
                details: "wallet scan deadline expired before result delivery".into(),
            });
        }
        if self.network_epoch != crate::wallet::electrum_transport::network_epoch() {
            return Err(stale("wallet scan route changed before result delivery"));
        }
        Ok(())
    }
    fn ready(&self, snapshot: &BrowserTableSnapshot) -> Result<bool, BrowserError> {
        self.current()?;
        let state = self
            .state
            .upgrade()
            .ok_or_else(|| stale("wallet scan session closed"))?;
        let freshness = self
            .freshness
            .upgrade()
            .ok_or_else(|| stale("wallet scan session closed"))?;
        let Some(state) = try_guard(&state, "session state unavailable")? else {
            return Ok(false);
        };
        let Some(mut freshness) = try_guard(&freshness, "wallet freshness unavailable")? else {
            return Ok(false);
        };
        if state.acquisition_generation != self.acquisition.saturating_add(1)
            || state.revision != snapshot.revision
            || freshness.revision != self.ticket
            || freshness.execution_generation != Some(self.token.generation())
            || freshness.network_epoch != self.network_epoch
        {
            return Err(stale("wallet scan result was superseded before delivery"));
        }
        let _publish = self.token.begin()?;
        self.current()?;
        freshness.finished(&self.token, self.ticket, None);
        Ok(true)
    }
}

/// A move-only native controller job. The compatibility FFI caller drives the
/// same phases with `wait`; future bounded controllers retain it across turns.
pub(super) struct Job {
    target: Option<Target>,
    publication: Option<Publication>,
    finish: Option<Finish>,
    phase: TablePhase,
}
impl Job {
    pub(super) fn new(
        session: &BrowserTableSession,
        endpoint: &str,
        stop_gap: u32,
        refresh: crate::wallet::BrowserRoundtableChainRefresh,
        token: &network_runtime::ExecutionToken,
        deadline: NativeDeadline,
    ) -> Self {
        Self {
            target: None,
            publication: None,
            finish: None,
            phase: TablePhase::Starting(Setup {
                state: session.inner.clone(),
                freshness: session.freshness.clone(),
                preparation_commit: session.preparation_commit.clone(),
                adoption_owner: token.clone(),
                token: token.clone(),
                deadline,
                network_epoch: crate::wallet::electrum_transport::network_epoch(),
                endpoint: endpoint.into(),
                stop_gap,
                refresh,
            }),
        }
    }

    /// Add an attempt condition before any setup/effect can begin. This cannot
    /// remove an existing restriction or replace the original adoption owner.
    pub(super) fn restrict(
        mut self,
        check: impl Fn() -> Result<(), network_runtime::ExecutionError> + Send + Sync + 'static,
    ) -> Result<Self, BrowserError> {
        let TablePhase::Starting(setup) = &mut self.phase else {
            return Err(invalid("wallet scan restriction must precede setup"));
        };
        setup.token = setup.token.restricted(check);
        Ok(self)
    }

    pub(super) fn poll(&mut self) -> Poll<Result<Completed, BrowserError>> {
        // An error is delivered only after its own freshness transition can
        // finish. This phase never re-runs a scan or grants signing authority.
        if let TablePhase::Failing(error) = &self.phase {
            let ready = self
                .finish
                .as_ref()
                .map_or(Ok(true), |finish| finish.failure_ready(error));
            if matches!(ready, Ok(false)) {
                return Poll::Pending;
            }
            // Poisoned freshness cannot safely be repaired here; preserve the
            // original failure rather than looping or inventing completion.
            let TablePhase::Failing(error) = std::mem::replace(&mut self.phase, TablePhase::Done)
            else {
                unreachable!()
            };
            self.finish = None;
            return Poll::Ready(Err(error));
        }
        match self.advance() {
            Ok(poll) => poll,
            Err(error) => {
                self.target = None;
                self.publication = None;
                if self.finish.is_some() {
                    self.phase = TablePhase::Failing(error);
                    Poll::Pending
                } else {
                    self.phase = TablePhase::Done;
                    Poll::Ready(Err(error))
                }
            }
        }
    }

    fn advance(&mut self) -> Result<Poll<Result<Completed, BrowserError>>, BrowserError> {
        match std::mem::replace(&mut self.phase, TablePhase::Done) {
            TablePhase::Starting(setup) => {
                setup.current()?;
                let Some(mut freshness) =
                    try_guard(&setup.freshness, "wallet freshness unavailable")?
                else {
                    self.phase = TablePhase::Starting(setup);
                    return Ok(Poll::Pending);
                };
                // Preparation reserves its lease while holding this same
                // freshness lock. Checking it here prevents mid-commit
                // invalidation without delaying ticket order behind the
                // session lock (which could let an older scan overtake a newer one).
                if setup.preparation_commit.pending() {
                    drop(freshness);
                    self.phase = TablePhase::Starting(setup);
                    return Ok(Poll::Pending);
                }
                setup.current()?;
                let ticket = freshness.started(&setup.token, setup.network_epoch)?;
                self.finish = Some(Finish {
                    freshness: Arc::downgrade(&setup.freshness),
                    token: setup.token.clone(),
                    ticket,
                });
                drop(freshness);
                self.phase = TablePhase::Capturing { setup, ticket };
            }
            TablePhase::Capturing { setup, ticket } => {
                setup.current()?;
                let Some(mut state) = try_guard(&setup.state, "session state unavailable")? else {
                    self.phase = TablePhase::Capturing { setup, ticket };
                    return Ok(Poll::Pending);
                };
                let Some(freshness) = try_guard(&setup.freshness, "wallet freshness unavailable")?
                else {
                    drop(state);
                    self.phase = TablePhase::Capturing { setup, ticket };
                    return Ok(Poll::Pending);
                };
                setup.current()?;
                if freshness.revision != ticket
                    || freshness.execution_generation != Some(setup.token.generation())
                    || freshness.network_epoch != setup.network_epoch
                {
                    return Err(stale("wallet scan was superseded before owner capture"));
                }
                // This scan may be the only controller after a cold restore.
                // Collect the original storage/opening receipt and resume a
                // capacity-queued opening, retaining this scan's same ticket,
                // owner, route and deadline throughout the wait.
                let storage_ready = state.poll_storage_completion(&setup.state)?;
                state.ensure_wallet(&setup.state)?;
                if !storage_ready || state.wallet_open.pending() {
                    drop(freshness);
                    drop(state);
                    self.phase = TablePhase::Capturing { setup, ticket };
                    return Ok(Poll::Pending);
                }
                setup.current()?;
                let wallet = state.require_wallet()?;
                state.acquisition_generation = state.acquisition_generation.saturating_add(1);
                let acquisition = state.acquisition_generation;
                let acquisition_turn = Arc::new(AcquisitionTurn {
                    token: setup.token.clone(),
                    deadline: setup.deadline,
                    network_epoch: setup.network_epoch,
                });
                // Serialize this handoff with chain admission under the same
                // state guard. A newer scan replaces priority for the old one;
                // its ticket and acquisition still invalidate any old result.
                state.wallet_scan_turn = Arc::downgrade(&acquisition_turn);
                drop(freshness);
                drop(state);
                self.target = Some(Target {
                    _acquisition_turn: acquisition_turn,
                    state: setup.state.clone(),
                    freshness: setup.freshness.clone(),
                    wallet: wallet.clone(),
                    acquisition,
                    ticket,
                    network_epoch: setup.network_epoch,
                    token: setup.token.clone(),
                    deadline: setup.deadline,
                });
                self.publication = Some(Publication {
                    state: Arc::downgrade(&setup.state),
                    freshness: Arc::downgrade(&setup.freshness),
                    acquisition,
                    ticket,
                    token: setup.token.clone(),
                    network_epoch: setup.network_epoch,
                    deadline: setup.deadline,
                });
                self.phase = TablePhase::Binding(native_task::Task::spawn(
                    "table-wallet-binding",
                    move || {
                        wallet
                            .execution
                            .adopt_with_check(setup.adoption_owner.clone(), || setup.current())?;
                        setup.current()?;
                        let operation = setup.capture_operation(&wallet, ticket, acquisition)?;
                        let observation = Observation::with_handle(
                            wallet_store::Handle::for_operation_with_owner(
                                &wallet,
                                operation,
                                setup.state.clone(),
                            ),
                            &setup.endpoint,
                            setup.stop_gap,
                            setup.refresh,
                            &setup.token,
                            setup.deadline,
                        )?;
                        if observation.network_epoch != setup.network_epoch {
                            return Err(stale("wallet scan route changed before observation"));
                        }
                        Ok(observation)
                    },
                )?);
            }
            TablePhase::Binding(mut task) => match task.poll() {
                Poll::Pending => self.phase = TablePhase::Binding(task),
                Poll::Ready(result) => self.phase = TablePhase::Observing(result??),
            },
            TablePhase::Observing(mut observation) => match observation.poll() {
                Poll::Pending => self.phase = TablePhase::Observing(observation),
                Poll::Ready(projection) => self.phase = TablePhase::Captured(projection?),
            },
            TablePhase::Captured(projection) => {
                let target = self
                    .target
                    .take()
                    .ok_or_else(|| invalid("scan target already consumed"))?;
                target.current()?;
                let sync = projection.sync.clone();
                let task = native_task::Task::spawn("table-wallet-adoption", move || {
                    target.adopt(projection)
                })?;
                self.phase = TablePhase::Adopting { task, sync };
            }
            TablePhase::Adopting { mut task, sync } => match task.poll() {
                Poll::Pending => self.phase = TablePhase::Adopting { task, sync },
                Poll::Ready(result) => match result?? {
                    Adoption::Adopted(adopted) => {
                        self.phase = TablePhase::Publishing(
                            Completed {
                                snapshot: adopted.snapshot,
                                sync,
                            },
                            adopted.lease,
                        );
                    }
                    // Nothing was adopted: Captured checks the same target and
                    // dispatches it again. No new ticket or acquisition.
                    Adoption::NotYet(target, projection) => {
                        self.target = Some(target);
                        self.phase = TablePhase::Captured(projection);
                    }
                },
            },
            TablePhase::Publishing(completed, lease) => {
                if self
                    .publication
                    .as_ref()
                    .ok_or_else(|| invalid("scan publication already consumed"))?
                    .ready(&completed.snapshot)?
                {
                    self.publication = None;
                    self.finish = None;
                    return Ok(Poll::Ready(Ok(completed)));
                }
                self.phase = TablePhase::Publishing(completed, lease);
            }
            TablePhase::Failing(_) => unreachable!("failure completion is polled separately"),
            TablePhase::Done => return Err(invalid("table wallet scan already consumed")),
        }
        Ok(Poll::Pending)
    }

    /// Synchronous FFI compatibility only; no native lock is held while waiting.
    pub(super) fn wait(
        mut self,
        after_scan: impl FnOnce(),
        after_capture: impl FnOnce(),
    ) -> Result<Completed, BrowserError> {
        let mut after_scan = Some(after_scan);
        let mut after_capture = Some(after_capture);
        loop {
            if matches!(&self.phase, TablePhase::Observing(observation) if matches!(&observation.phase, Phase::Capture(_)))
            {
                if let Some(callback) = after_scan.take() {
                    callback();
                }
            }
            if matches!(&self.phase, TablePhase::Captured(_)) {
                if let Some(callback) = after_capture.take() {
                    callback();
                }
            }
            match self.poll() {
                Poll::Ready(result) => return result,
                Poll::Pending => crate::wallet::wait::again(Duration::from_millis(1)),
            }
        }
    }
}

fn stale(details: &str) -> BrowserError {
    BrowserError::Execution {
        status: crate::wallet::BrowserExecutionStatus::Deferred,
        details: details.into(),
    }
}
