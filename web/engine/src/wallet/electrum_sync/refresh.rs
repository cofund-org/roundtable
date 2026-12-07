//! One refresh includes coverage reads, incremental acquisition and any required
//! discovery fallback. Every phase retains its original owner and deadline.
use super::*;
use roundtable::elapsed::Deadline as NativeDeadline;
use std::task::Poll;

type ReadTask = wallet_store::ReadTask<bool>;
enum Phase {
    Coverage,
    Read(ReadTask),
    Start(job::Mode),
    Scan(Job),
    Recheck(ScanCompletion),
    ReadAfter {
        task: ReadTask,
        completion: ScanCompletion,
    },
    Done,
}

pub(crate) struct Refresh {
    wallet: wallet_store::Handle,
    endpoint: String,
    stop_gap: u32,
    batch_size: usize,
    token: network_runtime::ExecutionToken,
    deadline: NativeDeadline,
    network_epoch: u64,
    phase: Phase,
    refresh: BrowserRoundtableChainRefresh,
}

impl Refresh {
    pub(crate) fn with_handle(
        wallet: wallet_store::Handle,
        endpoint: &str,
        stop_gap: u32,
        batch_size: usize,
        refresh: BrowserRoundtableChainRefresh,
        token: &network_runtime::ExecutionToken,
        deadline: NativeDeadline,
    ) -> Result<Self, BrowserError> {
        let value = Self {
            wallet,
            endpoint: endpoint.into(),
            stop_gap,
            batch_size,
            token: token.clone(),
            deadline,
            network_epoch: electrum_transport::network_epoch(),
            refresh,
            phase: if refresh == BrowserRoundtableChainRefresh::Covered {
                Phase::Coverage
            } else {
                Phase::Start(job::Mode::Full { stop_gap })
            },
        };
        value.current()?;
        Ok(value)
    }

    fn current(&self) -> Result<(), BrowserError> {
        self.token.check()?;
        check_network_epoch(self.network_epoch)?;
        if self.deadline.remaining().is_err() {
            return Err(deadline_error());
        }
        Ok(())
    }

    pub(crate) fn poll(&mut self) -> Poll<Result<ScanCompletion, BrowserError>> {
        match self.advance() {
            Ok(value) => value,
            Err(error) => {
                self.phase = Phase::Done;
                Poll::Ready(Err(error))
            }
        }
    }

    fn advance(&mut self) -> Result<Poll<Result<ScanCompletion, BrowserError>>, BrowserError> {
        match std::mem::replace(&mut self.phase, Phase::Done) {
            Phase::Coverage => {
                self.current()?;
                self.phase = Phase::Read(self.coverage(None)?);
            }
            Phase::Read(mut task) => match task.poll() {
                Poll::Pending => self.phase = Phase::Read(task),
                Poll::Ready(result) => {
                    let covered = result??;
                    self.current()?;
                    self.phase = Phase::Start(if covered {
                        job::Mode::Incremental
                    } else {
                        job::Mode::Full {
                            stop_gap: self.stop_gap,
                        }
                    });
                }
            },
            Phase::Start(mode) => {
                self.current()?;
                let deadline = match mode {
                    job::Mode::Incremental => self.deadline.intersect(
                        NativeDeadline::after(Duration::from_secs(60)).map_err(|_| {
                            crate::wallet::network_runtime::ExecutionError::Deadline
                        })?,
                    ),
                    job::Mode::Full { .. } => self.deadline,
                };
                let mut scan = Job::new(
                    self.wallet.clone(),
                    &self.endpoint,
                    mode,
                    self.batch_size,
                    &self.token,
                    deadline,
                    self.network_epoch,
                )?;
                if self.refresh != BrowserRoundtableChainRefresh::ExplicitRecovery {
                    scan.quiet_checkpoint = Some((self.stop_gap, self.deadline));
                }
                self.phase = Phase::Scan(scan);
            }
            // A scan may own an invoked range's durable completion. Always poll
            // it to completion; revocation forbids admission, not retention.
            Phase::Scan(mut scan) => match scan.poll() {
                Poll::Pending => self.phase = Phase::Scan(scan),
                Poll::Ready(result) => {
                    let completion = result?;
                    self.current()?;
                    if completion.result.kind == BrowserSyncKind::FullScan {
                        return Ok(Poll::Ready(Ok(completion)));
                    }
                    self.phase = Phase::Recheck(completion);
                }
            },
            Phase::Recheck(completion) => {
                self.current()?;
                self.phase = Phase::ReadAfter {
                    task: self.coverage(Some(completion.revision))?,
                    completion,
                };
            }
            Phase::ReadAfter {
                mut task,
                completion,
            } => match task.poll() {
                Poll::Pending => self.phase = Phase::ReadAfter { task, completion },
                Poll::Ready(result) => {
                    let covered = result??;
                    self.current()?;
                    if covered {
                        return Ok(Poll::Ready(Ok(completion)));
                    }
                    self.phase = Phase::Start(job::Mode::Full {
                        stop_gap: self.stop_gap,
                    });
                }
            },
            Phase::Done => {
                return Err(BrowserError::internal(
                    "refresh completion already consumed",
                ))
            }
        }
        Ok(Poll::Pending)
    }

    fn coverage(&self, expected: Option<i64>) -> Result<ReadTask, BrowserError> {
        let stop_gap = self.stop_gap;
        let query = wallet_store::Query::coverage(stop_gap, expected)
            .map_err(|_| BrowserError::internal("invalid coverage query"))?;
        self.wallet
            .read(&self.token, self.deadline, query, move |state| {
                let before = read_mutation_revision(&state.connection)?;
                let current = state.roundtable_scan_coverage_is_current(stop_gap)?;
                let after = read_mutation_revision(&state.connection)?;
                if before != after || expected.is_some_and(|revision| revision != after) {
                    return Err(BrowserError::Execution {
                        status: BrowserExecutionStatus::Deferred,
                        details: "wallet changed while checking scan coverage".into(),
                    });
                }
                Ok(current)
            })
    }
}
