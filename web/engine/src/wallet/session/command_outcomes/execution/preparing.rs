//! One preparation attempt composes retained scan and exact-candidate jobs.
//! Stopping this attempt never revokes the shared foreground owner or creates a
//! new one. Child admission checks retain the original parent clock/deadline.
use super::*;
use crate::wallet::network_runtime::ExecutionToken;
use crate::wallet::session::{preparation, wallet_scan};
use std::sync::atomic::{AtomicBool, Ordering};

struct StopOnDrop(Arc<AtomicBool>);
impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}
enum Work {
    Scan,
    Build,
}
struct Scan {
    job: wallet_scan::Job,
}
impl Scan {
    fn poll(
        &mut self,
        _session: &BrowserTableSession,
    ) -> Poll<Result<wallet_scan::Completed, BrowserError>> {
        self.job.poll()
    }
}
enum Task {
    Scan(Scan),
    Build(preparation::Job),
}
type Flow = shared::Sequence<Work, Task, Arc<BrowserTableReview>, BrowserError>;
/// A Post-quantum table's preparation: the payment is built and proposed at once, with no
/// BDK review (`crate::wallet::session::p2mr_wallet`). Nothing is signed; the proposal is
/// among the table's motions.
enum P2mr {
    /// Whether the table is a Post-quantum one is not read yet.
    Unknown,
    /// Another kind: the BDK flow runs.
    No,
    Running(native_task::Task<Result<String, BrowserError>>),
}
pub(super) struct Job {
    p2mr: P2mr,
    // Revoke queued child admission before dropping any task handle.
    stop: StopOnDrop,
    flow: Flow,
    pub(super) active: Box<Active>,
    token: ExecutionToken,
    now: u64,
    started: Instant,
    scan_started: Option<Instant>,
    log: developer_log::DeveloperLogContext,
    scan_log: developer_log::DeveloperLogContext,
    name: &'static str,
}
impl Job {
    pub(super) fn new(active: Box<Active>, now: u64) -> Self {
        let stop = StopOnDrop(Arc::new(AtomicBool::new(false)));
        let token = active.ready.restricted_token(stop.0.clone());
        let name = match active.ready.command {
            AppCommand::PrepareReplacement { .. } => "payment.prepare_replacement",
            _ => "payment.prepare",
        };
        let log = active.log.operation(name);
        let endpoint = match &active.ready.command {
            AppCommand::PreparePayment { endpoint, .. }
            | AppCommand::PrepareReplacement { endpoint, .. } => endpoint.as_str(),
            _ => unreachable!("preparation ticket selects a preparation"),
        };
        let scan_log = log.operation("wallet.scan").with_endpoint(endpoint);
        // The original owner was sampled at attempt entry. Retain its identity;
        // a failure here must not construct a new owner or deadline.
        let flow = Flow::new(
            active.ready.saved_owner(),
            active.ready.work_bound(),
            Work::Scan,
        );
        Self {
            p2mr: P2mr::Unknown,
            flow,
            active,
            stop,
            token,
            now,
            started: Instant::now(),
            scan_started: None,
            log,
            scan_log,
            name,
        }
    }
    /// A Post-quantum table's preparation: `None` for any other kind.
    fn poll_p2mr(&mut self, session: &BrowserTableSession) -> Option<Poll<AttemptResult>> {
        if matches!(self.p2mr, P2mr::Unknown) {
            match session.inner.try_lock() {
                Ok(state) => {
                    self.p2mr = if state.context.wallet_kind == BrowserTableWalletKind::PostQuantum
                    {
                        match self.start_p2mr(session) {
                            Ok(task) => P2mr::Running(task),
                            Err(error) => return Some(Poll::Ready(Err(error))),
                        }
                    } else {
                        P2mr::No
                    };
                }
                Err(std::sync::TryLockError::WouldBlock) => return Some(Poll::Pending),
                Err(_) => return Some(Poll::Ready(Err(stopped()))),
            }
        }
        let P2mr::Running(task) = &mut self.p2mr else {
            return None;
        };
        let Poll::Ready(result) = task.poll() else {
            return Some(Poll::Pending);
        };
        let result = result.and_then(|r| r);
        match &result {
            Ok(txid) => bitcoin_event(
                &self.log,
                self.name,
                "completed",
                Some(txid),
                "Post-quantum payment proposed",
                || serde_json::json!({"elapsed_ms": elapsed_millis(self.started), "persisted": true}),
            ),
            Err(error) => record_bitcoin_failure(&self.log, self.name, None, self.started, error),
        }
        Some(Poll::Ready(result.map(|txid| (txid, true))))
    }
    fn start_p2mr(
        &self,
        session: &BrowserTableSession,
    ) -> Result<native_task::Task<Result<String, BrowserError>>, BrowserError> {
        let AppCommand::PreparePayment {
            recipient,
            amount_sat,
            fee_rate_sat_per_vb,
            endpoint,
        } = &self.active.ready.command
        else {
            return Err(invalid(
                "a Post-quantum payment is not replaced through this flow",
            ));
        };
        bitcoin_event(
            &self.log,
            self.name,
            "started",
            None,
            "Proposing a Post-quantum payment",
            || serde_json::json!({"fee_rate_sat_per_vb": fee_rate_sat_per_vb}),
        );
        let context = crate::wallet::session::relay_delivery::Context::capture(session);
        let payee = crate::wallet::BrowserTableP2mrPayee {
            address: recipient.clone(),
            amount_sat: *amount_sat,
        };
        let (fee, endpoint) = (*fee_rate_sat_per_vb, endpoint.clone());
        let (token, deadline, now) = (
            self.token.clone(),
            self.active.ready.work_deadline,
            self.now,
        );
        native_task::Task::spawn("p2mr-payment-prepare", move || {
            context
                .p2mr_propose(
                    &endpoint,
                    vec![payee],
                    fee,
                    String::new(),
                    &token,
                    deadline,
                    now,
                )
                .map(|proposal| proposal.txid)
        })
    }
    pub(super) fn poll(&mut self, session: &BrowserTableSession) -> Poll<AttemptResult> {
        if let Some(result) = self.poll_p2mr(session) {
            return result;
        }
        let result = self.flow.poll(&mut Adapter {
            session,
            active: &self.active,
            stop: &self.stop.0,
            token: &self.token,
            now: self.now,
            started: self.started,
            scan_started: &mut self.scan_started,
            log: &self.log,
            scan_log: &self.scan_log,
            name: self.name,
        });
        match result {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                match &result {
                    Ok(review) => bitcoin_event(
                        &self.log,
                        self.name,
                        "completed",
                        Some(&review.facts.txid),
                        "Payment prepared for review",
                        || serde_json::json!({"elapsed_ms": elapsed_millis(self.started), "persisted": true}),
                    ),
                    Err(error) => {
                        record_bitcoin_failure(&self.log, self.name, None, self.started, error)
                    }
                }
                Poll::Ready(result.map(|review| (review.review.txid().to_string(), true)))
            }
        }
    }
}
struct Adapter<'a> {
    session: &'a BrowserTableSession,
    active: &'a Active,
    stop: &'a Arc<AtomicBool>,
    token: &'a ExecutionToken,
    now: u64,
    started: Instant,
    scan_started: &'a mut Option<Instant>,
    log: &'a developer_log::DeveloperLogContext,
    scan_log: &'a developer_log::DeveloperLogContext,
    name: &'static str,
}
impl shared::Host for Adapter<'_> {
    type Work = Work;
    type Task = Task;
    type Output = Arc<BrowserTableReview>;
    type Value = Arc<BrowserTableReview>;
    type Error = BrowserError;
    fn current(&mut self) -> Result<shared::Current, BrowserError> {
        self.active.ready.current(self.session)
    }
    fn refusal(reason: shared::Refusal) -> BrowserError {
        refusal(reason)
    }
    // This flow is consumed on error. Only the outer original preflight policy
    // may authorize another attempt, after authenticating NotStarted evidence.
    fn terminal(error: BrowserError) -> BrowserError {
        error
    }
    fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
    }
    fn dispatch(&mut self, work: Work) -> Result<shared::Dispatch<Work, Task>, BrowserError> {
        let (recipient, amount, fee, endpoint, parent) = match &self.active.ready.command {
            AppCommand::PreparePayment {
                recipient,
                amount_sat,
                fee_rate_sat_per_vb,
                endpoint,
            } => (recipient, *amount_sat, *fee_rate_sat_per_vb, endpoint, None),
            AppCommand::PrepareReplacement {
                parent_txid,
                recipient,
                amount_sat,
                fee_rate_sat_per_vb,
                endpoint,
            } => (
                recipient,
                *amount_sat,
                *fee_rate_sat_per_vb,
                endpoint,
                Some(parent_txid),
            ),
            _ => return Err(stopped()),
        };
        Ok(shared::Dispatch::Started(match work {
            Work::Scan => {
                bitcoin_event(
                    self.log,
                    self.name,
                    "started",
                    None,
                    "Preparing a BDK payment",
                    || serde_json::json!({"fee_rate_sat_per_vb": fee}),
                );
                *self.scan_started = Some(Instant::now());
                bitcoin_event(
                    self.scan_log,
                    "wallet.scan",
                    "started",
                    None,
                    "Refreshing the BDK wallet",
                    || serde_json::json!({"endpoint": endpoint, "stop_gap": 20, "explicit_recovery": true}),
                );
                let guarded = self.token.clone();
                Task::Scan(Scan {
                    job: wallet_scan::Job::new(
                        self.session,
                        endpoint,
                        20,
                        crate::wallet::BrowserRoundtableChainRefresh::ExplicitRecovery,
                        &self.active.ready.token,
                        self.active.ready.work_deadline,
                    )
                    .restrict(move || guarded.check())?,
                })
            }
            Work::Build => Task::Build(preparation::Job::start(
                self.session,
                preparation::Request {
                    recipient: recipient.clone(),
                    amount_sat: amount,
                    fee_rate_sat_per_vb: fee,
                    parent: parent.map(|parent| parse_txid(parent)).transpose()?,
                },
                self.now,
                self.token,
                Some(self.active.ready.reservation.recorded()),
                self.active.ready.work_deadline,
            )?),
        }))
    }
    fn poll_task(
        &mut self,
        task: &mut Task,
        _stopping: bool,
    ) -> shared::TaskPoll<Work, Arc<BrowserTableReview>, BrowserError> {
        // The restricted token observes the parent's stop flag inside every
        // child admission gate. Existing invoked workers still own cleanup.
        match task {
            Task::Scan(scan) => scan.poll(self.session).map(|result| {
                match &result {
                    Ok(completed) => {
                        bitcoin_event(self.scan_log, "wallet.scan", "completed", None, "Wallet update persisted", || serde_json::json!({
                            "elapsed_ms": elapsed_millis(self.scan_started.unwrap_or(self.started)), "stop_gap": 20,
                            "mode": match completed.sync.kind { crate::wallet::BrowserSyncKind::FullScan => "full_scan", crate::wallet::BrowserSyncKind::Sync => "incremental" },
                            "recent_activity_rows": completed.snapshot.transactions.len(), "sync": sync_measurements(&completed.sync),
                        }));
                        self.scan_log.observe_state(&completed.snapshot);
                    }
                    Err(error) => record_bitcoin_failure(self.scan_log, "wallet.scan", None, self.scan_started.unwrap_or(self.started), error),
                }
                result.map(|_| shared::Next::Work(Work::Build)).map_err(|error| prepare_mobile_error(PrepareStage::SyncWallet, error))
            }),
            Task::Build(job) => job.poll().map(|result| result.map(shared::Next::Output)),
        }
    }
    fn can_deliver(&mut self, _: &Arc<BrowserTableReview>) -> Poll<Result<(), BrowserError>> {
        Poll::Ready(Ok(()))
    }
    fn finish(output: Arc<BrowserTableReview>) -> Arc<BrowserTableReview> {
        output
    }
}
