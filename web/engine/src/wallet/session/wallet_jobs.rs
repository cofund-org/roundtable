//! Retained application scans and chain refresh. The scan uses its existing
//! pollable engine; native chain I/O retains one worker and original completion
//! obligations. Neither cancellation nor a phase boundary renews authority.
use super::*;
use crate::wallet::{
    native_task,
    network_runtime::{ExecutionError, ExecutionToken},
};
use roundtable::elapsed::Deadline as NativeDeadline;
use roundtable::runtime::{stages, time, SharedClock};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    task::Poll,
};

pub use roundtable::app::network::WalletOperation as BrowserTableWalletOperation;

trait NativeWalletOperation {
    fn scan(self) -> Option<(crate::wallet::BrowserRoundtableChainRefresh, u32)>;
    fn name(self) -> Option<&'static str>;
}
impl NativeWalletOperation for BrowserTableWalletOperation {
    fn scan(self) -> Option<(crate::wallet::BrowserRoundtableChainRefresh, u32)> {
        use crate::wallet::BrowserRoundtableChainRefresh::{Covered, ExplicitRecovery, FullScan};
        use roundtable::app::network::ScanMode;
        let request = self.scan_request()?;
        let refresh = match request.mode {
            ScanMode::Covered => Covered,
            ScanMode::ExplicitRecovery if self == Self::Sync => FullScan,
            ScanMode::ExplicitRecovery => ExplicitRecovery,
        };
        Some((refresh, request.stop_gap))
    }
    fn name(self) -> Option<&'static str> {
        match self {
            Self::Refresh | Self::Poll => Some("wallet.refresh"),
            Self::Sync => Some("wallet.sync"),
            Self::Recovery { .. } => Some("wallet.recovery_scan"),
            Self::Chain { .. } | Self::ReviewChain { .. } => None,
        }
    }
}
struct Gate {
    canceled: AtomicBool,
    clock: SharedClock,
    bound: time::Deadline,
    epoch: u64,
}
impl Gate {
    fn check(&self) -> Result<(), ExecutionError> {
        if self.canceled.load(Ordering::Acquire)
            || self.epoch != crate::wallet::electrum_transport::network_epoch()
        {
            return Err(ExecutionError::Canceled);
        }
        let now = self
            .clock
            .sample()
            .map_err(|_| ExecutionError::Canceled)?
            .monotonic;
        self.bound.check(now).map_err(|_| ExecutionError::Deadline)
    }
    fn cancel(&self) {
        self.canceled.store(true, Ordering::Release);
    }
}
struct Source {
    context: relay_delivery::Context,
    token: ExecutionToken,
    gate: Arc<Gate>,
    endpoint: String,
    operation: BrowserTableWalletOperation,
    end: NativeDeadline,
    started: Instant,
    now: u64,
    log: developer_log::DeveloperLogContext,
    scan_log: developer_log::DeveloperLogContext,
}
/// Receipt for scheduling a passive wallet refresh. A signer never consumes it.
pub(super) struct Watch {
    owner: u64,
    serial: u64,
    connection: crate::wallet::electrum_transport::EvidenceEpoch,
    at: Instant,
}

impl Source {
    fn watch(&self) -> Result<Option<Watch>, BrowserError> {
        self.current()?;
        let (wallet, network) = {
            let state = self
                .context
                .chain_state(Some(self.end), Some(&self.token))?;
            (
                state.wallet.clone(),
                mobile_network(state.context.identity.network)?,
            )
        };
        let Some(wallet) = wallet else {
            return Ok(None);
        };
        let scripts = {
            let Ok(mut state) = wallet.inner.try_lock() else {
                return Ok(None);
            };
            state.refresh_committed()?;
            let mut scripts = BTreeSet::new();
            for branch in [KeychainKind::External, KeychainKind::Internal] {
                let end = state
                    .wallet
                    .derivation_index(branch)
                    .map_or(20, |i| i.saturating_add(21));
                if end as usize + scripts.len() > crate::electrum::MAX_SUBSCRIPTIONS {
                    return Ok(None);
                }
                let iter = state.wallet.all_unbounded_spk_iters().remove(&branch);
                let Some(iter) = iter else { return Ok(None) };
                scripts.extend(iter.take(end as usize).map(|(_, script)| script));
            }
            for output in state.wallet.list_output() {
                scripts.insert(output.txout.script_pubkey);
                if scripts.len() > crate::electrum::MAX_SUBSCRIPTIONS {
                    return Ok(None);
                }
            }
            scripts.into_iter().collect::<Vec<_>>()
        };
        let lease = crate::wallet::electrum_transport::ElectrumLease::acquire(
            &self.endpoint,
            network,
            crate::wallet::electrum_transport::Role::Bulk,
            &self.token,
            self.end,
            false,
        )?;
        let at = Instant::now();
        let serial = lease.watch_scripts(&scripts)?;
        self.current()?;
        Ok(Some(Watch {
            owner: self.token.generation(),
            serial,
            connection: lease.evidence_epoch(),
            at,
        }))
    }
    fn current(&self) -> Result<stages::Current, BrowserError> {
        self.token.check()?;
        Ok(stages::Current {
            owner: self.token.portable_owner()?,
            now: self
                .gate
                .clock
                .sample()
                .map_err(|_| ExecutionError::Canceled)?
                .monotonic,
        })
    }
    /// A Post-quantum table's wallet refresh (`super::p2mr_wallet`): its own chain read in
    /// place of the BDK scan, the watch and the proposal chain refresh.
    fn p2mr(&self) -> Result<BrowserTableSnapshot, BrowserError> {
        self.current()?;
        self.context
            .p2mr_refresh(&self.endpoint, &self.token, self.end)
    }
    fn chain(&self) -> Result<BrowserTableSnapshot, BrowserError> {
        self.current()?;
        self.context.refresh_chain_logged(
            self.endpoint.clone(),
            self.now.saturating_add(self.started.elapsed().as_secs()),
            Some(&self.token),
            &self.log,
            Some(self.end),
            matches!(
                self.operation,
                BrowserTableWalletOperation::ReviewChain { .. }
            ),
        )
    }
}
enum Work {
    CheckWatch,
    Scan,
    Chain,
}
enum Task {
    CheckWatch(native_task::Task<Result<Option<Watch>, BrowserError>>),
    Scan(wallet_scan::Job),
    Chain(native_task::Task<Result<BrowserTableSnapshot, BrowserError>>),
    /// A Post-quantum table's own wallet refresh, for every operation.
    P2mr(native_task::Task<Result<BrowserTableSnapshot, BrowserError>>),
}
struct Host {
    source: Arc<Source>,
    scan: Option<wallet_scan::Job>,
    scan_started: Option<Instant>,
    watch_before_scan: Option<Watch>,
    started: bool,
    /// Whether the table is a Post-quantum one, once read from its session.
    p2mr: Option<bool>,
}
impl Host {
    fn started(&mut self) {
        if self.started {
            return;
        }
        self.started = true;
        if let Some(name) = self.source.operation.name() {
            bitcoin_event(
                &self.source.log,
                name,
                "started",
                None,
                "Refreshing wallet state",
                || serde_json::json!({}),
            );
        }
    }
    fn finished(&self, result: &Result<BrowserTableSnapshot, BrowserError>) {
        let Some(name) = self.source.operation.name() else {
            return;
        };
        if !self.started {
            return;
        }
        match result {
            Ok(snapshot) => {
                self.source.log.observe_state(snapshot);
                bitcoin_event(
                    &self.source.log,
                    name,
                    "completed",
                    None,
                    "Wallet refresh operation completed",
                    || {
                        serde_json::json!({
                            "elapsed_ms": elapsed_millis(self.source.started), "revision": snapshot.revision,
                        })
                    },
                );
            }
            Err(error) => {
                record_bitcoin_failure(&self.source.log, name, None, self.source.started, error)
            }
        }
    }
}
impl stages::Host for Host {
    type Work = Work;
    type Task = Task;
    type Output = BrowserTableSnapshot;
    type Value = BrowserTableSnapshot;
    type Error = BrowserError;
    fn current(&mut self) -> Result<stages::Current, BrowserError> {
        self.source.current()
    }
    fn refusal(reason: stages::Refusal) -> BrowserError {
        match reason {
            stages::Refusal::Time(_) => ExecutionError::Deadline.into(),
            stages::Refusal::Owner => ExecutionError::Canceled.into(),
            stages::Refusal::Consumed => invalid("wallet operation already consumed"),
        }
    }
    fn terminal(error: BrowserError) -> BrowserError {
        error
    }
    fn stop(&mut self) {
        self.source.gate.cancel();
    }
    fn dispatch(&mut self, work: Work) -> Result<stages::Dispatch<Work, Task>, BrowserError> {
        let p2mr = match self.p2mr {
            Some(p2mr) => p2mr,
            None => match self.source.context.inner.try_lock() {
                Ok(state) => {
                    let p2mr = state.context.wallet_kind == BrowserTableWalletKind::PostQuantum;
                    self.p2mr = Some(p2mr);
                    p2mr
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    return Ok(stages::Dispatch::Pending(work))
                }
                Err(_) => return Err(invalid("session state unavailable")),
            },
        };
        if p2mr {
            // One chain read covers the scan, the watch and the chain refresh.
            let Ok(worker) = native_task::Reserved::new("table-p2mr-wallet") else {
                return Ok(stages::Dispatch::Pending(work));
            };
            self.started();
            self.scan.take();
            self.scan_started = Some(Instant::now());
            bitcoin_event(
                &self.source.scan_log,
                "wallet.scan",
                "started",
                None,
                "Refreshing the Post-quantum wallet",
                || serde_json::json!({"endpoint": self.source.endpoint, "stop_gap": 20}),
            );
            let source = self.source.clone();
            return Ok(stages::Dispatch::Started(Task::P2mr(
                worker.start(move || source.p2mr())?,
            )));
        }
        match work {
            Work::CheckWatch => {
                let Ok(worker) = native_task::Reserved::new("table-wallet-watch") else {
                    return Ok(stages::Dispatch::Pending(work));
                };
                // A Refresh that renews its watch first is still logged from its first
                // step, as when it began with the scan; a quiet Poll stays silent.
                if self.source.operation == BrowserTableWalletOperation::Refresh {
                    self.started();
                }
                let source = self.source.clone();
                Ok(stages::Dispatch::Started(Task::CheckWatch(
                    worker.start(move || source.watch())?,
                )))
            }
            Work::Scan => {
                let scan = self
                    .scan
                    .take()
                    .ok_or_else(|| invalid("wallet scan already started"))?;
                self.started();
                self.scan_started = Some(Instant::now());
                let (refresh, stop_gap) = self.source.operation.scan().expect("scan operation");
                bitcoin_event(
                    &self.source.scan_log,
                    "wallet.scan",
                    "started",
                    None,
                    "Refreshing the BDK wallet",
                    || {
                        serde_json::json!({
                            "endpoint": self.source.endpoint, "stop_gap": stop_gap,
                            "explicit_recovery": refresh == crate::wallet::BrowserRoundtableChainRefresh::ExplicitRecovery,
                        })
                    },
                );
                Ok(stages::Dispatch::Started(Task::Scan(scan)))
            }
            Work::Chain => {
                let worker = match native_task::Reserved::new("table-chain-refresh") {
                    Ok(worker) => worker,
                    Err(BrowserError::Execution {
                        status: crate::wallet::BrowserExecutionStatus::Limited,
                        ..
                    }) => return Ok(stages::Dispatch::Pending(work)),
                    Err(error) => return Err(error),
                };
                self.started();
                let source = self.source.clone();
                Ok(stages::Dispatch::Started(Task::Chain(
                    worker.start(move || source.chain())?,
                )))
            }
        }
    }
    fn poll_task(
        &mut self,
        task: &mut Task,
        _: bool,
    ) -> stages::TaskPoll<Work, BrowserTableSnapshot, BrowserError> {
        match task {
            Task::CheckWatch(task) => task.poll().map(|result| {
                self.source.current()?;
                let watch = result?.ok().flatten();
                let quiet = {
                    let mut backend = self
                        .source
                        .context
                        .backend
                        .lock()
                        .map_err(|_| invalid("backend worker is unavailable"))?;
                    // A Refresh always scans; it only renews the baseline (below).
                    let quiet = self.source.operation == BrowserTableWalletOperation::Poll
                        && watch
                            .as_ref()
                            .zip(backend.wallet_watch.as_ref())
                            .is_some_and(|(new, old)| {
                                new.owner == old.owner
                                    && new.serial == old.serial
                                    && new.connection.same_connection(&old.connection)
                                    && old.at.elapsed() < Duration::from_secs(60)
                            });
                    if !quiet {
                        backend.wallet_watch = None;
                    }
                    quiet
                };
                if quiet {
                    let snapshot = self
                        .source
                        .context
                        .chain_state(Some(self.source.end), Some(&self.source.token))?
                        .execution_snapshot()?;
                    Ok(stages::Next::Output(snapshot))
                } else {
                    self.watch_before_scan = watch;
                    Ok(stages::Next::Work(Work::Scan))
                }
            }),
            Task::Scan(scan) => {
                let result = scan.poll();

                result.map(|result| {
                let started = self.scan_started.unwrap_or(self.source.started);
                match &result {
                    Ok(completed) => {
                        if let Some(watch) = self.watch_before_scan.take() {
                            if let Ok(mut backend) = self.source.context.backend.lock() {
                                backend.wallet_watch = Some(watch);
                            }
                        }
                        bitcoin_event(&self.source.scan_log, "wallet.scan", "completed", None, "Wallet update persisted", || serde_json::json!({
                            "elapsed_ms": elapsed_millis(started), "stop_gap": self.source.operation.scan().expect("scan operation").1,
                            "mode": match completed.sync.kind { crate::wallet::BrowserSyncKind::FullScan => "full_scan", crate::wallet::BrowserSyncKind::Sync => "incremental" },
                            "recent_activity_rows": completed.snapshot.transactions.len(), "sync": sync_measurements(&completed.sync),
                        }));
                        self.source.scan_log.observe_state(&completed.snapshot);
                    }
                    Err(error) => record_bitcoin_failure(&self.source.scan_log, "wallet.scan", None, started, error),
                }
                result.map(|completed| if matches!(self.source.operation, BrowserTableWalletOperation::Refresh | BrowserTableWalletOperation::Poll) {
                    stages::Next::Output(completed.snapshot)
                } else { stages::Next::Work(Work::Chain) })
                })
            }
            // The original chain worker records any invoked broadcast's result
            // before returning, even after cancellation. Never drop its duty.
            Task::Chain(task) => task
                .poll()
                .map(|result| result.and_then(|r| r).map(stages::Next::Output)),
            Task::P2mr(task) => task.poll().map(|result| {
                let result = result.and_then(|r| r);
                let started = self.scan_started.unwrap_or(self.source.started);
                match &result {
                    Ok(snapshot) => {
                        bitcoin_event(
                            &self.source.scan_log,
                            "wallet.scan",
                            "completed",
                            None,
                            "Post-quantum wallet update persisted",
                            || {
                                serde_json::json!({
                                    "elapsed_ms": elapsed_millis(started),
                                    "recent_activity_rows": snapshot.transactions.len(),
                                })
                            },
                        );
                        self.source.scan_log.observe_state(snapshot);
                    }
                    Err(error) => record_bitcoin_failure(
                        &self.source.scan_log,
                        "wallet.scan",
                        None,
                        started,
                        error,
                    ),
                }
                result.map(stages::Next::Output)
            }),
        }
    }
    fn can_deliver(&mut self, _: &BrowserTableSnapshot) -> Poll<Result<(), BrowserError>> {
        Poll::Ready(self.source.current().map(|_| ()))
    }
    fn finish(output: BrowserTableSnapshot) -> BrowserTableSnapshot {
        output
    }
}
struct Job {
    flow: stages::Sequence<Work, Task, BrowserTableSnapshot, BrowserError>,
    host: Host,
}

pub struct BrowserTableWalletJob {
    inner: Mutex<Option<Job>>,
    gate: Arc<Gate>,
    finished: AtomicBool,
}

impl BrowserTableWalletJob {
    /// Capture original session/route/owner and a single 120-second ceiling.
    /// No wallet state, scan, connection or durable effect is touched until poll.

    pub fn new(
        session: Arc<BrowserTableSession>,
        endpoint: String,
        operation: BrowserTableWalletOperation,
        context: Option<BrowserTableOperationContext>,
    ) -> Result<Arc<Self>, BrowserError> {
        if !operation.valid_scan_depth() {
            return Err(invalid(
                "choose a recovery scan depth of 20, 1000, or 10000",
            ));
        }
        crate::wallet::validate_electrum_endpoint(&endpoint)?;
        let owner = session.execution.capture()?;
        let started = Instant::now();
        let end = NativeDeadline::after(Duration::from_secs(120))
            .map_err(|_| ExecutionError::Deadline)?;
        let end = owner.deadline().map_or(end, |d| d.intersect(end));
        let clock = SharedClock::new().map_err(|_| ExecutionError::Canceled)?;
        let bound = time::Deadline::after(
            clock
                .sample()
                .map_err(|_| ExecutionError::Canceled)?
                .monotonic,
            end.remaining().ok().ok_or(ExecutionError::Deadline)?,
        )
        .map_err(|_| ExecutionError::Deadline)?;
        let gate = Arc::new(Gate {
            canceled: AtomicBool::new(false),
            clock,
            bound,
            epoch: crate::wallet::electrum_transport::network_epoch(),
        });
        let condition = gate.clone();
        let token = owner.restricted(move || condition.check());
        let scan = operation
            .scan()
            .map(|(refresh, stop_gap)| {
                let condition = gate.clone();
                wallet_scan::Job::new(&session, &endpoint, stop_gap, refresh, &owner, end)
                    .restrict(move || condition.check())
            })
            .transpose()?;
        let parent = session.developer_log();
        let parent = context
            .as_ref()
            .map_or(parent.clone(), |c| parent.with_operation(c));
        let log = operation
            .name()
            .map_or(parent.clone(), |name| parent.operation(name));
        let scan_log = log.operation("wallet.scan").with_endpoint(&endpoint);
        let source = Arc::new(Source {
            context: relay_delivery::Context::capture(&session),
            token,
            gate: gate.clone(),
            endpoint,
            operation,
            end,
            started,
            now: match operation {
                BrowserTableWalletOperation::Chain {
                    current_time_seconds,
                }
                | BrowserTableWalletOperation::ReviewChain {
                    current_time_seconds,
                } => current_time_seconds,
                _ => WallClock.now_unix(),
            },
            log,
            scan_log,
        });
        // A Refresh renews an existing baseline: the watch is read before its scan and
        // stored after it, as a Poll's is, so the next routine Poll does not scan again
        // for the change the Refresh already took in. With no baseline yet (a cold open)
        // nothing changes.
        let renews_watch = operation == BrowserTableWalletOperation::Refresh
            && source
                .context
                .backend
                .lock()
                .is_ok_and(|backend| backend.wallet_watch.is_some());
        let flow = stages::Sequence::new(
            owner.portable_owner()?,
            bound,
            if operation == BrowserTableWalletOperation::Poll || renews_watch {
                Work::CheckWatch
            } else if scan.is_some() {
                Work::Scan
            } else {
                Work::Chain
            },
        );
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(Job {
                flow,
                host: Host {
                    source,
                    scan,
                    scan_started: None,
                    watch_before_scan: None,
                    started: false,
                    p2mr: None,
                },
            })),
            gate,
            finished: AtomicBool::new(false),
        }))
    }
    pub fn poll(&self) -> Result<Option<BrowserTableSnapshot>, BrowserError> {
        let mut inner = match self.inner.try_lock() {
            Ok(inner) => inner,
            Err(std::sync::TryLockError::WouldBlock) => return Ok(None),
            Err(std::sync::TryLockError::Poisoned(_)) => {
                self.cancel();
                return Err(invalid("wallet operation requires reopening"));
            }
        };
        let job = inner
            .as_mut()
            .ok_or_else(|| invalid("wallet operation already consumed"))?;
        match job.flow.poll(&mut job.host) {
            Poll::Pending => Ok(None),
            Poll::Ready(result) => {
                job.host.finished(&result);
                if result.is_err() {
                    self.gate.cancel();
                }
                inner.take();
                self.finished.store(true, Ordering::Release);
                result.map(Some)
            }
        }
    }
    pub fn cancel(&self) {
        // Successful completion may hand pending public storage to the
        // original session. Handle disposal is not revocation of that work;
        // its original owner, route, clock and deadline remain enforceable.
        if !self.is_finished() {
            self.gate.cancel();
        }
    }
    pub fn is_finished(&self) -> bool {
        self.finished.load(Ordering::Acquire)
    }
}
impl Drop for BrowserTableWalletJob {
    fn drop(&mut self) {
        self.cancel();
    }
}
