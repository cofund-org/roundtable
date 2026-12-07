//! Optional relay work after a proven mutation. Waiting never renews its deadline
//! or reservation. A stopped worker drains its admitted turn; the receipt remains
//! a fact even when delivery never starts or cannot finish.
use super::*;
use crate::wallet::{network_runtime::ExecutionToken, session::relay_delivery};
use roundtable::elapsed::Deadline as NativeDeadline;
use std::sync::atomic::{AtomicBool, Ordering};

struct StopOnDrop(Arc<AtomicBool>);
impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}
struct Source {
    context: relay_delivery::Context,
    owner: ExecutionToken,
    operation: ExecutionToken,
    deadline: NativeDeadline,
    endpoint: Option<String>,
    now: u64,
    started: Instant,
}
impl Source {
    fn run(&self) -> Result<(), BrowserError> {
        self.operation.check()?;
        let snapshot = self.context.deliver_until(
            self.deadline,
            self.endpoint.as_deref(),
            self.now.saturating_add(self.started.elapsed().as_secs()),
            &self.owner,
            &self.operation,
        )?;
        if !snapshot.storage_pending {
            return Ok(());
        }
        // Delivery can yield after transferring public storage to the Member.
        // This command phase owns its admission; dropping the phase would
        // revoke the queued work. Drain only its completion on this worker,
        // keeping controller polls nonblocking and the original bound intact.
        // No further relay turn, chain acquisition or approval is started here.
        // Work this session's workers hold drains in place; anything else (a
        // held lane, a busy session) ends a browser's drain at once instead of
        // spinning, and the delivery's receipt is kept.
        loop {
            self.operation.check()?;
            let wait =
                match relay_delivery::try_state(&self.context.inner, "delivery storage is busy") {
                    Ok(mut state) => {
                        self.operation.check()?;
                        state.storage_wait(&self.context.inner, Settle::Wallet)?
                    }
                    Err(BrowserError::Execution {
                        status: crate::wallet::BrowserExecutionStatus::Deferred,
                        ..
                    }) => StorageWait::Later,
                    Err(error) => return Err(error),
                };
            if wait == StorageWait::Settled {
                return Ok(());
            }
            wait.wait(
                (),
                Duration::from_millis(5).min(self.deadline.remaining().unwrap_or_default()),
            )?;
        }
    }
}
type Flow = shared::Sequence<(), native_task::Task<Result<(), BrowserError>>, (), BrowserError>;
pub(super) struct Job {
    stop: StopOnDrop,
    flow: Flow,
    source: Arc<Source>,
    pub(super) active: Box<Active>,
    receipt: protocol::Receipt,
    done: bool,
}
impl Job {
    pub(super) fn new(session: &BrowserTableSession, ticket: Delivery) -> Self {
        let ready = &ticket.active.ready;
        let deadline = ticket.deadline.intersect(ready.work_deadline);
        let endpoint = match &ready.command {
            AppCommand::Approve { endpoint, .. } | AppCommand::Resume { endpoint, .. } => {
                Some(endpoint.clone())
            }
            _ => None,
        };
        let stop = StopOnDrop(Arc::new(AtomicBool::new(false)));
        let operation = ready.restricted_token(stop.0.clone()).restricted(move || {
            if deadline.remaining().is_err() {
                Err(crate::wallet::network_runtime::ExecutionError::Deadline)
            } else {
                Ok(())
            }
        });
        let flow = Flow::new(ready.saved_owner(), ready.work_bound(), ());
        Self {
            stop,
            flow,
            source: Arc::new(Source {
                context: relay_delivery::Context::capture(session),
                owner: ready.token.clone(),
                operation,
                deadline,
                endpoint,
                now: ticket.now,
                started: ticket.started,
            }),
            active: ticket.active,
            receipt: ticket.receipt,
            done: false,
        }
    }
    pub(super) fn poll(&mut self, session: &BrowserTableSession) -> Poll<AttemptResult> {
        if self.done {
            return Poll::Ready(Err(stopped()));
        }
        let result = self.flow.poll(&mut Adapter {
            source: &self.source,
            active: &self.active,
            session,
            stop: &self.stop.0,
        });
        if result.is_pending() {
            return Poll::Pending;
        }
        self.done = true;
        self.active.ready.matches(session)?;

        // Delivery failure never erases the exact already-produced public result
        // or authorizes another protocol invocation.
        Poll::Ready(self.receipt.result())
    }
}
struct Adapter<'a> {
    source: &'a Arc<Source>,
    active: &'a Active,
    session: &'a BrowserTableSession,
    stop: &'a Arc<AtomicBool>,
}
impl shared::Host for Adapter<'_> {
    type Work = ();
    type Task = native_task::Task<Result<(), BrowserError>>;
    type Output = ();
    type Value = ();
    type Error = BrowserError;
    fn current(&mut self) -> Result<shared::Current, BrowserError> {
        let current = self.active.ready.current(self.session)?;
        self.source.operation.check()?;
        Ok(current)
    }
    fn refusal(reason: shared::Refusal) -> BrowserError {
        super::refusal(reason)
    }
    fn terminal(error: BrowserError) -> BrowserError {
        error
    }
    fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
    }
    fn dispatch(&mut self, (): ()) -> Result<shared::Dispatch<(), Self::Task>, BrowserError> {
        let source = self.source.clone();
        Ok(
            match native_task::Task::spawn("command-relay-delivery", move || source.run()) {
                Ok(task) => shared::Dispatch::Started(task),
                Err(BrowserError::Execution {
                    status: crate::wallet::BrowserExecutionStatus::Limited,
                    ..
                }) => shared::Dispatch::Pending(()),
                Err(error) => return Err(error),
            },
        )
    }
    fn poll_task(
        &mut self,
        task: &mut Self::Task,
        _: bool,
    ) -> shared::TaskPoll<(), (), BrowserError> {
        match task.poll() {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                Poll::Ready(result.and_then(|result| result).map(shared::Next::Output))
            }
        }
    }
    fn can_deliver(&mut self, _: &()) -> Poll<Result<(), BrowserError>> {
        Poll::Ready(Ok(()))
    }
    fn finish((): ()) {}
}
