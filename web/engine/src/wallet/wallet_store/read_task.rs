//! Owned read dispatch and consumption. Neither worker completion nor a matching
//! graph revision alone grants permission to consume a different read result.
use super::*;
use roundtable::elapsed::Deadline as NativeDeadline;
use std::task::Poll;

#[derive(Eq, PartialEq)]
pub(crate) struct Stamp {
    pub(crate) revision: u64,
    changes: u64,
    data_version: u64,
}
impl Stamp {
    pub(crate) fn read(connection: &rusqlite::Connection) -> Result<Self, BrowserError> {
        // Sample the external-change counter first. Repeating the whole stamp
        // after the read also catches metadata-only writes at the same graph
        // revision. This opening-local observation is never durable authority.
        let data_version = connection
            .query_row("PRAGMA main.data_version", [], |r| r.get(0))
            .map_err(read_error)?;
        let changes = connection
            .query_row("SELECT total_changes()", [], |r| r.get(0))
            .map_err(read_error)?;
        let revision =
            u64::try_from(read_revision_with(connection, read_error)?).map_err(|_| stale())?;
        Ok(Self {
            revision,
            changes,
            data_version,
        })
    }
}
fn stale() -> BrowserError {
    BrowserError::Execution {
        status: BrowserExecutionStatus::Deferred,
        details: "wallet changed during the requested read".into(),
    }
}

struct Completed<T> {
    value: Option<T>,

    effect: Option<operation::ReadEffect>,
}
pub(crate) struct ReadTask<T> {
    task: crate::wallet::native_task::Task<Result<Completed<T>, BrowserError>>,
    ready: Option<Completed<T>>,
    owner: network_runtime::ExecutionToken,
    deadline: NativeDeadline,
    done: bool,
}
impl<T: Send + 'static> ReadTask<T> {
    pub(crate) fn poll(&mut self) -> Poll<Result<Result<T, BrowserError>, BrowserError>> {
        if self.done {
            return Poll::Ready(Err(BrowserError::internal("wallet read already consumed")));
        }
        // Pure reads have no durable completion duty. The caller may stop
        // immediately; the detached worker still owns the original runtime
        // through read-only cleanup, and its late output cannot be adopted.
        if let Err(error) = self
            .owner
            .check()
            .map_err(BrowserError::from)
            .and_then(|()| check_deadline(self.deadline))
        {
            self.done = true;
            self.ready = None;
            return Poll::Ready(Ok(Err(error)));
        }
        if self.ready.is_none() {
            match self.task.poll() {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(Ok(value))) => self.ready = Some(value),
                Poll::Ready(Ok(Err(error))) => {
                    self.done = true;
                    return Poll::Ready(Ok(Err(error)));
                }
                Poll::Ready(Err(error)) => {
                    self.done = true;
                    return Poll::Ready(Err(error));
                }
            }
        }
        let current = self
            .owner
            .check()
            .map_err(BrowserError::from)
            .and_then(|()| check_deadline(self.deadline));
        let result = match current {
            Err(error) => Err(error),
            Ok(()) => {
                if let Some(effect) = &mut self.ready.as_mut().expect("ready read").effect {
                    match effect.poll_accept() {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(error)) => {
                            self.done = true;
                            self.ready = None;
                            return Poll::Ready(Ok(Err(error)));
                        }
                        Poll::Ready(Ok(())) => {}
                    }
                }
                // Admission is checked after bookkeeping, with no further
                // storage or accounting wait before returning the owned value.
                self.owner
                    .check()
                    .map_err(BrowserError::from)
                    .and_then(|()| check_deadline(self.deadline))
            }
        };
        self.done = true;
        let mut ready = self.ready.take().expect("ready read");
        Poll::Ready(Ok(
            result.map(|()| ready.value.take().expect("unconsumed read"))
        ))
    }
}
fn check_deadline(deadline: NativeDeadline) -> Result<(), BrowserError> {
    if deadline.remaining().is_err() {
        return Err(BrowserError::Execution {
            status: BrowserExecutionStatus::Deadline,
            details: "wallet read original deadline expired".into(),
        });
    }
    Ok(())
}

impl Handle {
    pub(crate) fn read<T: Send + 'static>(
        &self,
        token: &network_runtime::ExecutionToken,
        deadline: NativeDeadline,
        query: Query,
        effect: impl FnOnce(&mut WalletRuntime) -> Result<T, BrowserError> + Send + 'static,
    ) -> Result<ReadTask<T>, BrowserError> {
        self.read_retained((), token, deadline, query, effect)
    }

    /// Keep the original protocol owner through wallet read cleanup when the
    /// controller abandons its handle. Release the runtime before that owner.
    pub(crate) fn read_retained<T: Send + 'static, K: Send + 'static>(
        &self,
        retained: K,
        token: &network_runtime::ExecutionToken,
        deadline: NativeDeadline,
        query: Query,
        effect: impl FnOnce(&mut WalletRuntime) -> Result<T, BrowserError> + Send + 'static,
    ) -> Result<ReadTask<T>, BrowserError> {
        token.check()?;
        check_deadline(deadline)?;

        let mut read_effect = self
            .operation
            .as_ref()
            .map(|op| op.offer_read(query, token))
            .transpose()?;
        let owner = token.clone();
        let wallet = self.clone();
        let task = crate::wallet::native_task::Task::spawn("wallet-store-read", move || {
            // Reverse local drop order also covers read failure and panic.
            let _retained = retained;
            let wallet = wallet;
            let mut state = loop {
                owner.check()?;
                check_deadline(deadline)?;
                match wallet.runtime.try_lock() {
                    Ok(state) => break state,
                    Err(std::sync::TryLockError::Poisoned(_)) => {
                        return Err(BrowserError::internal("wallet state lock is poisoned"))
                    }
                    Err(std::sync::TryLockError::WouldBlock) => {
                        crate::wallet::wait::pause(
                            deadline
                                .remaining()
                                .unwrap_or_default()
                                .min(Duration::from_millis(5)),
                        )?;
                    }
                }
            };
            let _admission = owner.begin()?;
            check_deadline(deadline)?;
            let result = read_only(&mut state, move |state| {
                let before = Stamp::read(&state.connection)?;
                if query
                    .expected_revision()
                    .is_some_and(|revision| revision != before.revision)
                {
                    return Err(stale());
                }

                if let Some(read) = &mut read_effect {
                    read.invoke(state)?;
                }
                let value = effect(state)?;
                let after = Stamp::read(&state.connection)?;
                if before != after {
                    return Err(stale());
                }

                if let Some(read) = &mut read_effect {
                    read.observed(after.revision)?;
                }
                Ok(Completed {
                    value: Some(value),

                    effect: read_effect,
                })
            });
            owner.check()?;
            check_deadline(deadline)?;
            result
        })?;
        Ok(ReadTask {
            task,
            ready: None,
            owner: token.clone(),
            deadline,
            done: false,
        })
    }
}
