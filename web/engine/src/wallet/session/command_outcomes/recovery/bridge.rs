//! Owned queries reuse the existing exact recovery jobs. Their results never
//! authorize command replay; restored reviews remain opaque native capabilities.
use super::*;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Clone, Copy, Debug)]
pub enum BrowserTableQuery {
    CommandOutcome,
    CommandFailure,
    PreparationReview,
}

pub enum BrowserTableQueryResult {
    CommandOutcome {
        operation_id: String,
        outcome: BrowserTableCommandOutcome,
    },
    CommandFailure {
        operation_id: String,
        failure: Option<BrowserTableCommandFailure>,
    },
    PreparationReview {
        operation_id: String,
        review: Option<Arc<BrowserTableReview>>,
    },
}
enum Query {
    Outcome(Recovery),
    Failure(failure::Lookup),
    Review(review::Job),
}
impl Query {
    fn source(&self) -> Arc<Source> {
        match self {
            Self::Outcome(job) => job.source.clone(),
            Self::Failure(job) => job.source.clone(),
            Self::Review(job) => job.source.clone(),
        }
    }
    fn poll(
        &mut self,
        session: &BrowserTableSession,
        id: &str,
    ) -> Poll<Result<BrowserTableQueryResult, BrowserError>> {
        match self {
            Self::Outcome(job) => job.poll(session).map(|result| {
                result.map(|outcome| BrowserTableQueryResult::CommandOutcome {
                    operation_id: id.into(),
                    outcome: outcome.into(),
                })
            }),
            Self::Failure(job) => job.poll(session).map(|result| {
                result.map(|failure| BrowserTableQueryResult::CommandFailure {
                    operation_id: id.into(),
                    failure: failure.map(Into::into),
                })
            }),
            Self::Review(job) => job.poll(session).map(|result| {
                result.map(|review| BrowserTableQueryResult::PreparationReview {
                    operation_id: id.into(),
                    review,
                })
            }),
        }
    }
}

pub struct BrowserTableQueryJob {
    // Drop the original query before its source/slot and extra session lend.
    inner: Mutex<Option<Query>>,
    source: Arc<Source>,
    session: Arc<BrowserTableSession>,
    id: String,
    finished: AtomicBool,
}

impl BrowserTableQueryJob {
    pub fn new(
        session: Arc<BrowserTableSession>,
        operation_id: String,
        query: BrowserTableQuery,
    ) -> Result<Arc<Self>, BrowserError> {
        valid_id(&operation_id)?;
        let inner = match query {
            BrowserTableQuery::CommandOutcome => Query::Outcome(
                session
                    .command_recovery
                    .try_lock()
                    .map_err(command_store::lock_error)?
                    .take_owned(&session, operation_id.clone())?,
            ),
            BrowserTableQuery::CommandFailure => Query::Failure(
                session
                    .failure_recovery
                    .try_lock()
                    .map_err(command_store::lock_error)?
                    .take_owned(&session, operation_id.clone())?,
            ),
            BrowserTableQuery::PreparationReview => Query::Review(
                session
                    .preparation_recovery
                    .try_lock()
                    .map_err(command_store::lock_error)?
                    .take_owned(&session, operation_id.clone())?,
            ),
        };
        let source = inner.source();
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(inner)),
            source,
            session,
            id: operation_id,
            finished: AtomicBool::new(false),
        }))
    }
    /// Pending is distinct from a terminal reply whose optional value is absent.
    pub fn poll(&self) -> Result<Option<BrowserTableQueryResult>, BrowserError> {
        let mut inner = match self.inner.try_lock() {
            Ok(inner) => inner,
            Err(std::sync::TryLockError::WouldBlock) => return Ok(None),
            Err(std::sync::TryLockError::Poisoned(_)) => {
                self.cancel();
                return Err(stopped());
            }
        };
        let job = inner
            .as_mut()
            .ok_or_else(|| invalid("query result already consumed"))?;
        match job.poll(&self.session, &self.id) {
            Poll::Pending => Ok(None),
            Poll::Ready(result) => {
                inner.take();
                self.finished.store(true, Ordering::Release);
                result.map(Some)
            }
        }
    }
    /// Local to this query; never revokes the wallet's recovery owner.
    pub fn cancel(&self) {
        self.source.stop();
    }
    pub fn is_finished(&self) -> bool {
        self.finished.load(Ordering::Acquire)
    }
}
impl Drop for BrowserTableQueryJob {
    fn drop(&mut self) {
        self.cancel();
    }
}
