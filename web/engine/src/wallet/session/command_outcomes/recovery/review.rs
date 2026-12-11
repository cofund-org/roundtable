//! Restore an existing exact preparation. The owned worker also retains Member
//! through native proposal bookkeeping; this operation is not a pure read.
use super::*;

type Review = Option<Arc<BrowserTableReview>>;
struct Ready {
    // Keep bookkeeping and delivery together even after the worker exits.
    _lease: Arc<preparation::CommitLease>,
    review: Arc<BrowserTableReview>,
    revision: u64,
}
struct Restoration {
    saved: SavedCommand,
    freshness: Arc<Mutex<BrowserTableWalletFreshness>>,
}

enum Work {
    Read,
    Restore(Restoration),
}
/// What one restore pass gives the query.
enum Restored {
    Done(Option<Ready>),
    /// A browser could not wait for storage or a turn before the lane was
    /// reserved: the same restoration goes back to the query's next poll.
    NotYet(Restoration),
}
enum Task {
    Read(command_store::jobs::Job<Option<storage::Snapshot>>),
    Restore(native_task::Task<Result<Restored, BrowserError>>),
}
type Flow = shared::Recovery<Work, Task, Option<Ready>, BrowserError>;
pub(super) struct Job {
    phase: Flow,
    pub(super) source: Arc<Source>,
    id: String,
}
impl Job {
    fn new(session: &BrowserTableSession, id: String) -> Result<Self, BrowserError> {
        valid_id(&id)?;
        let source = Source::new(session)?;
        let phase = Flow::new(
            source.token.portable_owner()?,
            source.portable_deadline,
            Work::Read,
        );
        Ok(Self { phase, source, id })
    }
    pub(super) fn poll(
        &mut self,
        session: &BrowserTableSession,
    ) -> Poll<Result<Review, BrowserError>> {
        self.phase.poll(&mut Adapter {
            session,
            source: &self.source,
            id: &self.id,
        })
    }
}
struct Adapter<'a> {
    session: &'a BrowserTableSession,
    source: &'a Arc<Source>,
    id: &'a str,
}
impl shared::Host for Adapter<'_> {
    type Work = Work;
    type Task = Task;
    type Output = Option<Ready>;
    type Value = Review;
    type Error = BrowserError;
    fn current(&mut self) -> Result<shared::Current, BrowserError> {
        self.source.matches(self.session)?;
        self.source.sample()
    }
    fn refusal(reason: shared::Refusal) -> BrowserError {
        refusal(reason)
    }
    fn terminal(error: BrowserError) -> BrowserError {
        terminal(error)
    }
    fn stop(&mut self) {
        self.source.stop();
    }
    fn dispatch(&mut self, work: Work) -> Result<shared::Dispatch<Work, Task>, BrowserError> {
        Ok(shared::Dispatch::Started(match work {
            Work::Read => Task::Read(storage::read_until_checked(
                self.session,
                self.id.into(),
                self.source.deadline,
                {
                    let source = self.source.clone();
                    move || source.current()
                },
            )?),
            Work::Restore(work) => {
                let worker = match native_task::Reserved::new("preparation-review") {
                    Ok(worker) => worker,
                    Err(BrowserError::Execution {
                        status: crate::wallet::BrowserExecutionStatus::Limited,
                        ..
                    }) => {
                        return Ok(shared::Dispatch::Pending(Work::Restore(work)));
                    }
                    Err(error) => return Err(error),
                };
                let source = self.source.clone();
                let id = self.id.to_owned();
                Task::Restore(worker.start(move || restore(source, id, work))?)
            }
        }))
    }
    fn poll_task(
        &mut self,
        task: &mut Task,
        stopping: bool,
    ) -> Poll<Result<shared::Next<Work, Option<Ready>>, BrowserError>> {
        match task {
            Task::Read(job) => {
                if stopping {
                    job.stop();
                }
                job.poll().map(|result| {
                    Ok(match result? {
                        Some(snapshot) if snapshot.saved.preparation => {
                            shared::Next::Work(Work::Restore(Restoration {
                                saved: snapshot.saved,
                                freshness: self.session.freshness.clone(),
                            }))
                        }
                        _ => shared::Next::Output(None),
                    })
                })
            }
            Task::Restore(task) => task.poll().map(|result| {
                Ok(match result?? {
                    Restored::Done(output) => shared::Next::Output(output),
                    Restored::NotYet(work) => shared::Next::Work(Work::Restore(work)),
                })
            }),
        }
    }
    fn can_deliver(&mut self, output: &Option<Ready>) -> Poll<Result<(), BrowserError>> {
        let Some(ready) = output else {
            return Poll::Ready(Ok(()));
        };
        let state = match self.source.state.try_lock() {
            Ok(state) => state,
            Err(std::sync::TryLockError::WouldBlock) => return Poll::Pending,
            Err(_) => return Poll::Ready(Err(stopped())),
        };
        // This result owns the preparation lane itself. Other journal work
        // still invalidates delivery; its own completion lease must not do so.
        let changed = if state.revision != ready.revision {
            Some("session_revision")
        } else if state.protocol_journal_pending() {
            Some("journal_pending")
        } else {
            None
        };
        if let Some(reason) = changed {
            let log = self
                .session
                .developer_log()
                .with_operation(&BrowserTableOperationContext {
                    operation_id: self.id.into(),
                    parent_operation_id: None,
                    root_operation_id: Some(self.id.into()),
                    trigger: "user.preparation_review".into(),
                });
            bitcoin_event(
                &log,
                "payment.preparation_review_boundary",
                "failed",
                None,
                "The original restored review changed before delivery",
                || {
                    serde_json::json!({
                        "boundary": "review_delivery", "reason": reason,
                    })
                },
            );
            return Poll::Ready(Err(stopped()));
        }
        Poll::Ready(self.source.current())
    }
    fn finish(output: Option<Ready>) -> Review {
        output.map(|ready| ready.review)
    }
}
fn restore(source: Arc<Source>, id: String, work: Restoration) -> Result<Restored, BrowserError> {
    let (mut state, lease) = loop {
        source.current()?;
        // Account for storage work already handed to this session's workers,
        // rather than waiting for another poller to.
        let wait = match source.state.try_lock() {
            Ok(mut state) => match state.settle_unowned(&source.state, Settle::Protocol)? {
                // Match preparation admission's state -> freshness ordering.
                // New scans check this lane under the same freshness lock;
                // no fresh scan ticket can slip into this handoff interval.
                StorageWait::Settled => match work.freshness.try_lock() {
                    Ok(freshness) => {
                        source.current()?;
                        let lease = state.preparation_commit.reserve()?;
                        drop(freshness);
                        break (state, lease);
                    }
                    Err(std::sync::TryLockError::WouldBlock) => StorageWait::Later,
                    Err(_) => return Err(stopped()),
                },
                wait => wait,
            },
            Err(std::sync::TryLockError::WouldBlock) => StorageWait::Later,
            Err(_) => return Err(stopped()),
        };
        // Every guard is released here, and nothing is reserved yet. Where this
        // platform cannot wait, the untouched restoration goes back.
        if wait.wait((), Duration::from_millis(5)).is_err() {
            return Ok(Restored::NotYet(work));
        }
    };

    // This worker owns the original Member, never the FFI session or a second
    // store owner. No journal lock is held during any protocol work.
    source.current()?;
    let intent = sha256::Hash::hash(id.as_bytes()).to_byte_array();
    let Some(association) = state
        .member
        .preparation_association(&intent)
        .map_err(core_error)?
    else {
        return Ok(Restored::Done(None));
    };
    if association.request_digest != work.saved.request {
        return Err(invalid("preparation request identity differs"));
    }
    let txid = Txid::from_byte_array(association.txid);
    let Some(lifecycle) = state.member.proposal_lifecycle(&txid).map_err(core_error)? else {
        return Err(invalid("associated preparation lifecycle is missing"));
    };
    if lifecycle.incarnation != association.incarnation || lifecycle.discarded {
        return Ok(Restored::Done(None));
    }
    let review = state
        .member
        .review_motion(&state.evidence, &txid)
        .map_err(core_error)?;
    if review.incarnation() != association.incarnation {
        return Err(invalid("preparation incarnation changed"));
    }
    let facts = payment_projection(
        txid,
        review.payment(),
        state.context.identity.network.bitcoin(),
    )?;

    source.current()?;
    let _invoked = source.token.begin()?;
    // Even a later refusal may follow a completed maintenance/index write.
    // Invalidate older native projections before entering that sequence.
    state.revision = state.revision.checked_add(1).ok_or_else(stopped)?;
    let now = state.execution_now;
    let detail = state.proposal_detail_with_effect_gate(&txid, now, |_effect| source.current())?;

    source.current()?;
    if detail.incarnation != association.incarnation
        || detail.authority_fingerprint != hex(&state.member.review_authority_id(&review))
    {
        return Err(stopped());
    }
    Ok(Restored::Done(Some(Ready {
        _lease: lease,
        review: Arc::new(BrowserTableReview {
            review: Reviewed::Payment(review),
            facts,
            detail,
        }),
        revision: state.revision,
    })))
}

/// One bounded restoration slot per FFI session. Results are reconstructed only
/// from the protected original association; a lookup never rebuilds a payment.
#[derive(Default)]
pub(in crate::wallet::session) struct Controller {
    active: Option<Job>,
    retained: std::sync::Weak<()>,
}
impl Controller {
    pub(super) fn take_owned(
        &mut self,
        session: &BrowserTableSession,
        id: String,
    ) -> Result<Job, BrowserError> {
        valid_id(&id)?;
        if self.retained.upgrade().is_some() || self.active.as_ref().is_some_and(|job| job.id != id)
        {
            return Err(busy());
        }
        // If compatibility polling already started this exact query, move that
        // original job, retaining its owner, clock, deadline and in-flight work.
        let job = match self.active.take() {
            Some(job) => job,
            None => Job::new(session, id)?,
        };
        let slot = Arc::new(());
        job.source
            .query_slot
            .set(slot.clone())
            .map_err(|_| stopped())?;
        self.retained = Arc::downgrade(&slot);
        Ok(job)
    }

    pub(in crate::wallet::session) fn review(
        &mut self,
        session: &BrowserTableSession,
        id: String,
    ) -> Result<Review, BrowserError> {
        if self.retained.upgrade().is_some() {
            return Err(busy());
        }
        if let Some(job) = &mut self.active {
            let same = job.id == id;
            match job.poll(session) {
                Poll::Pending => return Err(busy()),
                Poll::Ready(result) => {
                    self.active = None;
                    if same {
                        return result;
                    }
                    // A different ID cannot receive this exact review. Dropping
                    // it releases the handle; the protected draft is unchanged.
                }
            }
        }
        self.active = Some(Job::new(session, id)?);
        match self
            .active
            .as_mut()
            .expect("inserted restoration")
            .poll(session)
        {
            Poll::Pending => Err(busy()),
            Poll::Ready(result) => {
                self.active = None;
                result
            }
        }
    }
}
