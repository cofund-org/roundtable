//! Retain one invitation-journal opening, including its existing initialization
//! and copy-first cancellation migration. Opening never adopts decision authority.
use super::super::decision_store::{OpenStep, Opening};
use super::*;
use crate::wallet::{
    native_task,
    network_runtime::{ExecutionError, ExecutionToken},
    BrowserExecutionHandle,
};
use roundtable::runtime::{
    stages::{self, Dispatch, Next},
    NativeClock,
};
use std::{
    collections::VecDeque,
    sync::atomic::{AtomicBool, Ordering},
    task::Poll,
};

type Output = Arc<BrowserTableInvitationDecisions>;
struct Input {
    home: String,
    key: Zeroizing<[u8; 32]>,
}
struct Loaded {
    store: DecisionStore,
    names: VecDeque<String>,
    records: BTreeMap<String, Record>,
}
enum Work {
    Acquire(Input),
    Inspect(Opening),
    Read(Loaded),
    Finish(DecisionState),
}
struct Source {
    token: ExecutionToken,
    stopped: Arc<AtomicBool>,
    network: BrowserNetwork,
}
fn refused() -> BrowserError {
    BrowserError::Execution {
        status: crate::wallet::BrowserExecutionStatus::NeedsReconcile,
        details: "invitation journal opening requires reconciliation".into(),
    }
}
impl Source {
    fn cancel(&self) {
        self.stopped.store(true, Ordering::Release);
    }
    fn run(&self, work: Work) -> Result<Next<Work, Output>, BrowserError> {
        let _invocation = self.token.begin()?;

        match work {
            Work::Acquire(input) => Ok(Next::Work(Work::Inspect(
                DecisionStore::begin_invitation_key(&input.home, input.key)?,
            ))),
            Work::Inspect(opening) => Ok(Next::Work(match opening.step()? {
                OpenStep::Pending(opening) => Work::Inspect(opening),
                OpenStep::Ready(store) => {
                    let names = store.names()?.into();
                    Work::Read(Loaded {
                        store,
                        names,
                        records: BTreeMap::new(),
                    })
                }
            })),
            Work::Read(mut loaded) => {
                if let Some(name) = loaded.names.pop_front() {
                    let record = Record::decode(&loaded.store.read(&name)?, self.network)?;
                    if record_name_for(
                        &loaded.store,
                        &record.context,
                        record.slot,
                        name.starts_with("o-"),
                    ) != name
                    {
                        return Err(invalid("invitation record has the wrong identity"));
                    }
                    loaded.records.insert(name, record);
                    Ok(Next::Work(Work::Read(loaded)))
                } else {
                    if loaded
                        .records
                        .keys()
                        .filter(|name| name.starts_with("d-"))
                        .count()
                        > MAX_DECISIONS
                        || loaded
                            .records
                            .keys()
                            .filter(|name| name.starts_with("o-"))
                            .count()
                            > MAX_OWNERS
                        || loaded
                            .records
                            .values()
                            .filter(|record| {
                                record.decision == BrowserTableInvitationDecision::AcceptedPending
                                    && record.negotiated_refusal.is_none()
                            })
                            .count()
                            > 1
                    {
                        return Err(invalid("invitation decision storage limits exceeded"));
                    }
                    // A v6 store may still contain the retired sender's authenticated file.
                    if loaded.store.exists("scheduler")? {
                        loaded.store.read("scheduler")?;
                    }
                    let owner = DecisionState {
                        store: loaded.store,
                        network: self.network,
                        records: loaded.records,
                        negotiated_owners: BTreeMap::new(),
                        clocks: BTreeMap::new(),
                        sender_epoch: 0,
                        drive_in_flight: false,
                        pending_review: None,
                        last_served: String::new(),
                    };
                    if owner
                        .records
                        .iter()
                        .filter(|(id, r)| {
                            id.starts_with("o-") && !owner.has_decision_context(&r.context)
                        })
                        .count()
                        > MAX_OBSERVATIONS
                    {
                        return Err(invalid("invitation observation capacity is full"));
                    }
                    Ok(Next::Work(Work::Finish(owner)))
                }
            }
            Work::Finish(owner) => {
                owner.store.require_certain()?;
                Ok(Next::Output(Arc::new(BrowserTableInvitationDecisions {
                    inner: Mutex::new(owner),
                    acceptance_probe: Mutex::new(None),
                    developer_log: Mutex::new(DeveloperLogContext::default()),
                    execution: Default::default(),
                    relay_execution: Default::default(),
                })))
            }
        }
    }
}
struct Host {
    source: Arc<Source>,
    clock: NativeClock,
    origin: roundtable::runtime::time::Moment,
}
impl stages::Host for Host {
    type Work = Work;
    type Task = native_task::Task<Result<Next<Work, Output>, BrowserError>>;
    type Output = Output;
    type Value = Output;
    type Error = BrowserError;
    fn current(&mut self) -> Result<stages::Current, BrowserError> {
        self.source.token.check()?;
        let now = self.clock.sample().map_err(|_| refused())?.monotonic;
        now.elapsed_since(self.origin).map_err(|_| refused())?;
        Ok(stages::Current {
            owner: self.source.token.portable_owner()?,
            now,
        })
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
    fn dispatch(&mut self, work: Work) -> Result<Dispatch<Work, Self::Task>, BrowserError> {
        let worker = match native_task::Reserved::new("invitation-journal-open-step") {
            Ok(worker) => worker,
            Err(BrowserError::Execution {
                status: crate::wallet::BrowserExecutionStatus::Limited,
                ..
            }) => return Ok(Dispatch::Pending(work)),
            Err(error) => return Err(error),
        };
        let source = self.source.clone();
        Ok(Dispatch::Started(worker.start(move || source.run(work))?))
    }
    fn poll_task(
        &mut self,
        task: &mut Self::Task,
        _: bool,
    ) -> stages::TaskPoll<Work, Output, BrowserError> {
        task.poll().map(|result| result.and_then(|result| result))
    }
    fn can_deliver(&mut self, _: &Output) -> Poll<Result<(), BrowserError>> {
        Poll::Ready(self.source.token.check().map_err(Into::into))
    }
    fn finish(output: Output) -> Output {
        output
    }
}
struct Job {
    sequence: stages::Sequence<Work, <Host as stages::Host>::Task, Output, BrowserError>,
    host: Host,
}
impl Drop for Job {
    fn drop(&mut self) {
        self.host.source.cancel();
    }
}

pub struct BrowserTableInvitationDecisionsOpenJob {
    inner: Mutex<Option<Job>>,
    source: Arc<Source>,
    finished: AtomicBool,
}

impl BrowserTableInvitationDecisionsOpenJob {
    /// Consume bounded custody before returning. No journal lease, initialization
    /// or migration is invoked until polled. The retained scoped key is native;
    /// cancellation drains any invoked step before releasing its original lease.

    pub fn new(
        directory: String,
        decision_custody_fd: i32,
        network: BrowserNetwork,
        execution: Arc<BrowserExecutionHandle>,
    ) -> Result<Arc<Self>, BrowserError> {
        let token = execution.token();
        token.check()?;
        let home = private_home(&directory)?
            .to_str()
            .ok_or_else(refused)?
            .to_owned();
        // The invitation-decision journal has its own random installation secret.
        // Opening it does not parse a BIP39 wallet or grant a Bitcoin signer.
        let secret = crate::wallet::host_handles::take_custody(decision_custody_fd)
            .map_err(|()| invalid("invitation decision secret is unavailable"))?;
        let raw: &[u8; CUSTODY_BYTES] = secret
            .as_slice()
            .try_into()
            .map_err(|_| invalid("invalid invitation decision secret length"))?;
        let key = DecisionStore::invitation_key(raw, network);
        let owner = token.portable_owner()?;
        let mut clock = NativeClock::new().map_err(|_| refused())?;
        let origin = clock.sample().map_err(|_| refused())?.monotonic;
        let stopped = Arc::new(AtomicBool::new(false));
        let condition = stopped.clone();
        let token = token.restricted(move || {
            if condition.load(Ordering::Acquire) {
                Err(ExecutionError::Canceled)
            } else {
                Ok(())
            }
        });
        let work = Work::Acquire(Input { home, key });
        let sequence = match token.deadline() {
            Some(deadline) => stages::Sequence::new(
                owner,
                clock.deadline_at(deadline).map_err(|_| refused())?,
                work,
            ),
            None => stages::Sequence::without_deadline(owner, work),
        };
        let source = Arc::new(Source {
            token,
            stopped,
            network,
        });
        let job = Job {
            sequence,
            host: Host {
                source: source.clone(),
                clock,
                origin,
            },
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
                inner.take();
                self.finished.store(true, Ordering::Release);
                result.map(Some)
            }
        }
    }
    pub fn cancel(&self) {
        self.source.cancel();
    }
    pub fn is_finished(&self) -> bool {
        self.finished.load(Ordering::Acquire)
    }
}
impl BrowserTableInvitationDecisionsOpenJob {
    pub(super) fn wait(&self) -> Result<Output, BrowserError> {
        loop {
            match self.poll()? {
                Some(owner) => return Ok(owner),
                None => crate::wallet::wait::again(Duration::from_millis(1)),
            }
        }
    }
}
impl Drop for BrowserTableInvitationDecisionsOpenJob {
    fn drop(&mut self) {
        self.cancel();
    }
}
