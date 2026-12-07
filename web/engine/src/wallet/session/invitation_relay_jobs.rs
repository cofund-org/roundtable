//! One retained invitation relay turn. The reserved native worker owns both
//! transport and journal completion; cancellation never queues a discardable
//! continuation with an outstanding duty. Unwinding drains the same duty inline.
use super::*;
use crate::wallet::{
    native_task,
    network_runtime::{ExecutionError, ExecutionToken, InterruptRegistration},
    BrowserExecutionHandle,
};
use roundtable::elapsed::Deadline as NativeDeadline;
use roundtable::{
    runtime::{
        stages::{self, Dispatch, Next},
        time, SharedClock,
    },
    socket::hub::Authority,
};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    task::Poll,
};

type Output = BrowserTableNotificationSnapshot;
type Retained = roundtable::app::invitation::NotificationSnapshot;
pub(super) struct Turn {
    id: String,
    owner: Participant,
    wallet_id: [u8; 32],
    now: u64,
    epoch: u64,
}
pub(super) enum Prepared {
    Idle(Output),
    Turn(Turn),
}
impl Turn {
    fn drive(&mut self, authority: Authority, end: NativeDeadline) -> Result<(), BrowserError> {
        self.owner.set_transport_authority(authority);
        self.owner
            .poll_until(self.now, end)
            .map(|_| ())
            .map_err(core_error)
    }
}
fn prepare(state: &mut DecisionState, now: u64) -> Result<Prepared, BrowserError> {
    if state.drive_in_flight {
        return Ok(Prepared::Idle(state.notifications(now)));
    }
    state.retire_ineligible_notification_cache(now);
    let Some(id) = state.next_notification_owner(now) else {
        return Ok(Prepared::Idle(state.notifications(now)));
    };
    state.prepare_negotiated_owner(&id, now)?;
    let owner = state.negotiated_owners.remove(&id).ok_or_else(refused)?;
    Ok(Prepared::Turn(Turn {
        wallet_id: state.records[&id].context.wallet_id,
        id,
        owner,
        now,
        epoch: state.sender_epoch,
    }))
}

/// Declare before acquiring the preparation guard. The existing worker owns
/// this obligation until completion, including panic and abandoned FFI handles.
/// Drop performs only negative cleanup, under the original journal lock, before
/// the worker can exit. It never spawns another worker or borrows new authority.
pub(super) struct Flight<'a> {
    decisions: &'a BrowserTableInvitationDecisions,
    pub(super) turn: Option<Turn>,
    now: u64,
    claimed: bool,
}
impl<'a> Flight<'a> {
    pub(super) fn new(decisions: &'a BrowserTableInvitationDecisions, now: u64) -> Self {
        Self {
            decisions,
            turn: None,
            now,
            claimed: false,
        }
    }
    pub(super) fn admit(&mut self, state: &mut DecisionState, turn: Turn) {
        self.turn = Some(turn);
        self.claimed = true;
        state.drive_in_flight = true;
    }
    fn clear(&mut self, state: &mut DecisionState) {
        if self.claimed {
            state.drive_in_flight = false;
            self.claimed = false;
        }
    }
    pub(super) fn finish(
        mut self,
        progress: Result<(), BrowserError>,
    ) -> Result<Output, BrowserError> {
        let mut state = match self.decisions.inner.lock() {
            Ok(state) => state,
            Err(poison) => {
                // Retain poison. Only release the ephemeral in-flight marker;
                // this journal cannot produce another successful projection.
                self.clear(&mut poison.into_inner());
                return Err(refused());
            }
        };
        // Uncertain durable state must not strand this ephemeral owner marker.
        self.clear(&mut state);
        state.require_store()?;
        let turn = self.turn.take().ok_or_else(refused)?;
        if state.sender_epoch != turn.epoch {
            return Ok(state.notifications(self.now));
        }
        progress?;
        state.negotiated_owners.insert(turn.id.clone(), turn.owner);
        state.prepare_negotiated_owner(&turn.id, turn.now)?;
        state.last_served = turn.id;
        Ok(state.notifications(turn.now))
    }
}
impl Drop for Flight<'_> {
    fn drop(&mut self) {
        if self.claimed {
            let mut state = self
                .decisions
                .inner
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            self.clear(&mut state);
        }
    }
}
fn refused() -> BrowserError {
    BrowserError::Execution {
        status: crate::wallet::BrowserExecutionStatus::NeedsReconcile,
        details: "invitation relay delivery requires reconciliation".into(),
    }
}
pub(super) fn drive_sync(
    decisions: &BrowserTableInvitationDecisions,
    now: u64,
) -> Result<Output, BrowserError> {
    let token = decisions.execution.capture()?;
    let authority = decisions.relay_execution.capture(&token)?;
    let mut flight = Flight::new(decisions, now);
    let mut state = decisions.lock()?;
    let _invocation = token.begin()?;
    match prepare(&mut state, now)? {
        Prepared::Idle(value) => return Ok(value),
        Prepared::Turn(turn) => flight.admit(&mut state, turn),
    }
    drop(state);
    let turn = flight.turn.as_mut().ok_or_else(refused)?;
    let log = decisions
        .developer_log()
        .with_table(Some(hex(&turn.wallet_id)));
    let _scope = log.nostr_scope();
    let progress = token.check().map_err(BrowserError::from).and_then(|_| {
        let end = token.deadline().unwrap_or_else(|| {
            NativeDeadline::after(Duration::from_secs(10))
                .unwrap_or_else(|_| NativeDeadline::expired())
        });
        turn.drive(authority, end)
    });
    flight.finish(progress)
}

struct Source {
    decisions: Arc<BrowserTableInvitationDecisions>,
    token: ExecutionToken,
    // Stable journal authority survives successful turns so socket connections,
    // subscriptions and pending ACKs can make progress across host polls. A
    // canceled turn revokes this captured relay capability (including other
    // queued turns that captured it), never the journal execution token. Only a
    // fresh host request may capture a replacement after the old work drains.
    authority: Authority,
    _interrupt: InterruptRegistration,
    active: Arc<AtomicBool>,
    stopped: Arc<AtomicBool>,
    clock: SharedClock,
    bound: time::Deadline,
    end: NativeDeadline,
    now: u64,
}
impl Source {
    fn cancel(&self) {
        self.stopped.store(true, Ordering::Release);
        self.authority.revoke();
    }
    fn current(&self) -> Result<stages::Current, BrowserError> {
        let now = self.clock.sample().map_err(|_| refused())?.monotonic;
        self.bound.check(now).map_err(|_| refused())?;
        self.token.check()?;
        if !self.authority.is_current() {
            return Err(ExecutionError::Canceled.into());
        }
        Ok(stages::Current {
            owner: self.token.portable_owner()?,
            now,
        })
    }
    fn run(&self) -> Result<Next<(), Retained>, BrowserError> {
        self.current()?;
        let mut flight = Flight::new(&self.decisions, self.now);
        let mut state = match self.decisions.inner.try_lock() {
            Ok(state) => state,
            Err(std::sync::TryLockError::WouldBlock) => return Ok(Next::Work(())),
            Err(std::sync::TryLockError::Poisoned(_)) => return Err(refused()),
        };
        state.require_store()?;

        self.current()?;
        let _invocation = self.token.begin()?;
        match prepare(&mut state, self.now)? {
            Prepared::Idle(value) => return Ok(Next::Output(value.into())),
            Prepared::Turn(turn) => flight.admit(&mut state, turn),
        }
        drop(state);

        let turn = flight.turn.as_mut().ok_or_else(refused)?;
        let log = self
            .decisions
            .developer_log()
            .with_table(Some(hex(&turn.wallet_id)));
        let _scope = log.nostr_scope();
        let progress = self
            .current()
            .and_then(|_| turn.drive(self.authority.clone(), self.end));

        // Completion is deliberately not gated by current(). It accounts the
        // original invoked turn even after cancellation, expiry or replacement.
        let result = flight.finish(progress);

        result.map(|value| Next::Output(value.into()))
    }
}
struct Host {
    source: Arc<Source>,
}
impl stages::Host for Host {
    type Work = ();
    type Task = native_task::Task<Result<Next<(), Retained>, BrowserError>>;
    type Output = Retained;
    type Value = Output;
    type Error = BrowserError;
    fn current(&mut self) -> Result<stages::Current, BrowserError> {
        self.source.current()
    }
    fn refusal(reason: stages::Refusal) -> BrowserError {
        match reason {
            stages::Refusal::Owner => ExecutionError::Canceled.into(),
            stages::Refusal::Time(_) => ExecutionError::Deadline.into(),
            stages::Refusal::Consumed => refused(),
        }
    }
    fn terminal(error: BrowserError) -> BrowserError {
        error
    }
    fn stop(&mut self) {
        self.source.cancel();
    }
    fn dispatch(&mut self, work: ()) -> Result<Dispatch<(), Self::Task>, BrowserError> {
        let worker = match native_task::Reserved::new("invitation-relay-turn") {
            Ok(worker) => worker,
            Err(BrowserError::Execution {
                status: crate::wallet::BrowserExecutionStatus::Limited,
                ..
            }) => return Ok(Dispatch::Pending(work)),
            Err(error) => return Err(error),
        };
        let source = self.source.clone();
        Ok(Dispatch::Started(worker.start(move || source.run())?))
    }
    fn poll_task(
        &mut self,
        task: &mut Self::Task,
        _: bool,
    ) -> stages::TaskPoll<(), Retained, BrowserError> {
        task.poll().map(|result| result.and_then(|result| result))
    }
    fn can_deliver(&mut self, _: &Retained) -> Poll<Result<(), BrowserError>> {
        Poll::Ready(self.source.current().map(|_| ()))
    }
    fn finish(output: Retained) -> Output {
        output.into()
    }
}
struct Job {
    sequence: stages::Sequence<(), <Host as stages::Host>::Task, Retained, BrowserError>,
    host: Host,
    terminal: bool,
}
impl Drop for Job {
    fn drop(&mut self) {
        if !self.terminal {
            self.host.source.cancel();
        }
    }
}

pub struct BrowserTableInvitationRelayJob {
    inner: Mutex<Option<Job>>,
    source: Arc<Source>,
    finished: AtomicBool,
}

impl BrowserTableInvitationRelayJob {
    pub fn new(
        decisions: Arc<BrowserTableInvitationDecisions>,
        now: u64,
        execution: Arc<BrowserExecutionHandle>,
    ) -> Result<Arc<Self>, BrowserError> {
        let request = execution.token();
        request.check()?;
        let owner = decisions.execution.capture()?;
        let authority = decisions.relay_execution.capture(&owner)?;
        let end = [
            Some(
                NativeDeadline::after(Duration::from_secs(10))
                    .map_err(|_| crate::wallet::network_runtime::ExecutionError::Deadline)?,
            ),
            owner.deadline(),
            request.deadline(),
        ]
        .into_iter()
        .flatten()
        .reduce(NativeDeadline::intersect)
        .ok_or_else(refused)?;
        let clock = SharedClock::new().map_err(|_| refused())?;
        let sampled = clock.sample().map_err(|_| refused())?.monotonic;
        let remaining = end.remaining().ok().ok_or_else(refused)?;
        let bound = time::Deadline::after(sampled, remaining).map_err(|_| refused())?;
        let stopped = Arc::new(AtomicBool::new(false));
        let condition = stopped.clone();
        let clock_condition = clock.clone();
        let cancel_authority = authority.clone();
        let active = Arc::new(AtomicBool::new(true));
        let interrupt_active = active.clone();
        let interrupt = request.add_interrupt(Arc::new(move || {
            if interrupt_active.load(Ordering::Acquire) {
                cancel_authority.revoke();
            }
        }));
        let token = owner.restricted(move || {
            if condition.load(Ordering::Acquire) {
                return Err(ExecutionError::Canceled);
            }
            request.check()?;
            let now = clock_condition
                .sample()
                .map_err(|_| ExecutionError::Canceled)?
                .monotonic;
            bound.check(now).map_err(|_| ExecutionError::Deadline)
        });
        let sequence = stages::Sequence::new(token.portable_owner()?, bound, ());
        let source = Arc::new(Source {
            decisions,
            token,
            authority,
            _interrupt: interrupt,
            active,
            stopped,
            clock,
            bound,
            end,
            now,
        });
        let job = Job {
            sequence,
            host: Host {
                source: source.clone(),
            },
            terminal: false,
        };
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(job)),
            source,
            finished: AtomicBool::new(false),
        }))
    }
    pub fn poll(&self) -> Result<Option<Output>, BrowserError> {
        let mut inner = match self.inner.try_lock() {
            Ok(inner) => inner,
            Err(std::sync::TryLockError::WouldBlock) => return Ok(None),
            Err(std::sync::TryLockError::Poisoned(_)) => {
                self.cancel();
                return Err(refused());
            }
        };
        let job = inner.as_mut().ok_or_else(refused)?;
        match job.sequence.poll(&mut job.host) {
            Poll::Pending => Ok(None),
            Poll::Ready(result) => {
                job.terminal = true;
                if result.is_err() {
                    self.source.cancel();
                }
                self.source.active.store(false, Ordering::Release);
                inner.take();
                self.finished.store(true, Ordering::Release);
                result.map(Some)
            }
        }
    }
    pub fn cancel(&self) {
        if !self.is_finished() {
            self.source.cancel();
        }
    }
    pub fn is_finished(&self) -> bool {
        self.finished.load(Ordering::Acquire)
    }
}
impl Drop for BrowserTableInvitationRelayJob {
    fn drop(&mut self) {
        self.cancel();
    }
}
