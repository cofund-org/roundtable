//! Native scan owner. Each poll makes one control transition and never waits
//! for storage, BDK preparation, network acquisition or durable completion.
use super::*;
use roundtable::elapsed::Deadline as NativeDeadline;
use std::{
    sync::atomic::{AtomicBool, Ordering},
    task::Poll,
};

#[derive(Clone, Copy)]
pub(super) enum Mode {
    Full { stop_gap: u32 },
    Incremental,
}
#[derive(Clone)]
pub(super) struct Context {
    pub(super) mode: Mode,
    pub(super) token: network_runtime::ExecutionToken,
    pub(super) deadline: NativeDeadline,
    network_epoch: u64,
    pub(super) started_at: u64,
}
impl Context {
    fn current(&self) -> Result<(), BrowserError> {
        self.token.check()?;
        check_network_epoch(self.network_epoch)?;
        if self.deadline.remaining().is_err() {
            return Err(deadline_error());
        }
        Ok(())
    }
}

pub(super) struct GroupCompletion {
    pub(super) totals: Option<ElectrumUpdateSummary>,
    pub(super) changed: bool,
    pub(super) next: Next,
}
pub(super) enum Next {
    Load,
    Continue(Box<Position>, Mode),
    Finished(ScanCompletion),
}
/// Detached state spans quiet ranges only. The store owns the previous
/// completed checkpoint until the final range has verified both branches.
pub(super) struct Position {
    pub(super) candidate: WalletMutationCandidate,
    pub(super) cursor: Cursor,
    pub(super) expected_cursor: Option<String>,
    pub(super) network: BrowserNetwork,

    pub(super) checkpoint: Option<Checkpoint>,
}

pub(super) struct Checkpoint {
    pub(super) coverage: RoundtableScanCoverage,
    pub(super) stop_gap: u32,
    pub(super) discovery_deadline: NativeDeadline,
    pub(super) epoch: Option<electrum_transport::EvidenceEpoch>,
}
type ReadTask<T> = wallet_store::ReadTask<T>;
type Scripts = Vec<crate::electrum::scan::IndexedScript<KeychainKind>>;

pub(super) struct Prepared {
    pub(super) position: Position,
    pub(super) keychain: KeychainKind,
    pub(super) count: usize,
    pub(super) memory: crate::wallet::electrum_memory::MemoryGuard,
    scripts: Scripts,
    cached: Vec<Arc<Transaction>>,
    group_stop_gap: u32,
    unused: u32,
}

enum Phase {
    Reconcile(wallet_store::CompletionTask<()>),
    Load,
    Read(ReadTask<Prepared>),
    Acquire {
        task: wallet_store::CompletionTask<GroupCompletion>,
        committing: Arc<AtomicBool>,
    },
    Commit(wallet_store::CompletionTask<GroupCompletion>),
    Done,
}

/// One original deadline/token and one original wallet runtime across every
/// yield. An invoked range's completion worker owns acquisition through commit;
/// dropping this UI/controller handle cannot drop that completion obligation.
pub(crate) struct Job {
    wallet: wallet_store::Handle,
    endpoint: String,
    batch_size: usize,
    context: Context,
    phase: Phase,
    totals: Option<ElectrumUpdateSummary>,
    changed: bool,
    position: Option<Box<Position>>,

    pub(super) quiet_checkpoint: Option<(u32, NativeDeadline)>,
}

impl Job {
    pub(crate) fn full(
        wallet: &BrowserWallet,
        endpoint: &str,
        stop_gap: u32,
        batch_size: usize,
        token: &network_runtime::ExecutionToken,
        deadline: NativeDeadline,
    ) -> Result<Self, BrowserError> {
        Self::new(
            wallet_store::Handle::for_wallet(wallet),
            endpoint,
            Mode::Full { stop_gap },
            batch_size,
            token,
            deadline,
            electrum_transport::network_epoch(),
        )
    }
    pub(crate) fn incremental(
        wallet: &BrowserWallet,
        endpoint: &str,
        batch_size: usize,
        token: &network_runtime::ExecutionToken,
        deadline: NativeDeadline,
    ) -> Result<Self, BrowserError> {
        Self::new(
            wallet_store::Handle::for_wallet(wallet),
            endpoint,
            Mode::Incremental,
            batch_size,
            token,
            deadline,
            electrum_transport::network_epoch(),
        )
    }
    pub(super) fn new(
        wallet: wallet_store::Handle,
        endpoint: &str,
        mode: Mode,
        batch_size: usize,
        token: &network_runtime::ExecutionToken,
        deadline: NativeDeadline,
        network_epoch: u64,
    ) -> Result<Self, BrowserError> {
        if batch_size == 0 || matches!(mode, Mode::Full { stop_gap: 0 }) {
            return Err(BrowserError::internal("scan bounds must be positive"));
        }
        let context = Context {
            mode,
            token: token.clone(),
            deadline,
            network_epoch,
            started_at: 0,
        };
        context.current()?;
        let phase = Phase::Reconcile(held::start_merge_pending(&wallet, token, deadline)?);
        Ok(Self {
            wallet,
            endpoint: endpoint.into(),
            batch_size,
            context,
            phase,
            totals: None,
            changed: false,
            position: None,

            quiet_checkpoint: None,
        })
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
        // Never gate a pending completion on renewed live admission. Its worker
        // must finish/retain immutable evidence even after revocation/deadline.
        match std::mem::replace(&mut self.phase, Phase::Done) {
            Phase::Reconcile(mut task) => match task.poll() {
                Poll::Pending => self.phase = Phase::Reconcile(task),
                Poll::Ready(result) => {
                    result?;
                    self.context.current()?;
                    self.context.started_at = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map_err(|error| BrowserError::internal(error.to_string()))?
                        .as_secs();
                    self.phase = Phase::Load;
                }
            },
            Phase::Load => {
                self.context.current()?;
                let mode = self.context.mode;
                let batch_size = self.batch_size;
                let position = self.position.take();

                let checkpoint = self.quiet_checkpoint.take();
                self.phase = Phase::Read(
                    self.wallet.read(
                        &self.context.token,
                        self.context.deadline,
                        wallet_store::Query::scan(
                            match mode {
                                Mode::Full { stop_gap } => Some(stop_gap),
                                Mode::Incremental => None,
                            },
                            batch_size,
                        )
                        .map_err(|_| BrowserError::internal("invalid wallet scan query"))?,
                        move |state| {
                            let position = match position {
                                Some(position) => *position,
                                None => Position::load(state, mode, checkpoint)?,
                            };
                            position.prepare(mode, batch_size)
                        },
                    )?,
                );
            }
            Phase::Read(mut task) => match task.poll() {
                Poll::Pending => self.phase = Phase::Read(task),
                Poll::Ready(result) => self.start_range(result??)?,
            },
            Phase::Acquire {
                mut task,
                committing,
            } => match task.poll() {
                Poll::Ready(result) => return self.accept_group(result?),
                Poll::Pending => {
                    self.phase = if committing.load(Ordering::Acquire) {
                        Phase::Commit(task)
                    } else {
                        Phase::Acquire { task, committing }
                    }
                }
            },
            Phase::Commit(mut task) => match task.poll() {
                Poll::Pending => self.phase = Phase::Commit(task),
                Poll::Ready(result) => return self.accept_group(result?),
            },
            Phase::Done => return Err(BrowserError::internal("scan completion already consumed")),
        }
        Ok(Poll::Pending)
    }

    fn start_range(&mut self, mut range: Prepared) -> Result<(), BrowserError> {
        self.context.current()?;
        let completion = wallet_store::Completion::reserve_for(&self.wallet)?;
        let group_deadline = self.context.deadline.intersect(
            NativeDeadline::after(Duration::from_secs(30))
                .map_err(|_| crate::wallet::network_runtime::ExecutionError::Deadline)?,
        );
        let acquired = acquisition::start(
            self.endpoint.clone(),
            range.position.network,
            range.position.candidate.latest_checkpoint(),
            std::mem::take(&mut range.scripts),
            self.context.started_at,
            range.group_stop_gap,
            range.unused,
            std::mem::take(&mut range.cached),
            self.context.token.clone(),
            group_deadline,
            self.context.network_epoch,
            matches!(self.context.mode, Mode::Incremental),
            range.memory.clone(),
        )?;
        let committing = Arc::new(AtomicBool::new(false));
        let signal = committing.clone();
        let context = self.context.clone();
        let totals = self.totals.take();
        let changed = self.changed;
        let task = completion.start_after(
            move || {
                let result = acquired.wait()??;
                signal.store(true, Ordering::Release);
                Ok(result)
            },
            move |acquired, state| commit::range(range, context, acquired, totals, changed, state),
        )?;
        self.phase = Phase::Acquire { task, committing };
        Ok(())
    }

    fn accept_group(
        &mut self,
        result: GroupCompletion,
    ) -> Result<Poll<Result<ScanCompletion, BrowserError>>, BrowserError> {
        self.totals = result.totals;
        self.changed = result.changed;
        self.context.current()?;
        match result.next {
            Next::Finished(completed) => return Ok(Poll::Ready(Ok(completed))),
            Next::Continue(position, mode) => {
                if matches!(self.context.mode, Mode::Incremental)
                    && matches!(mode, Mode::Full { .. })
                {
                    let checkpoint = position.checkpoint.as_ref().expect("continued discovery");
                    self.context.deadline = checkpoint.discovery_deadline;
                    self.totals = None;
                }
                self.context.mode = mode;
                self.position = Some(position);
            }
            Next::Load => {}
        }
        self.phase = Phase::Load;
        Ok(Poll::Pending)
    }

    /// Existing synchronous FFI worker boundary. It drives the same operation;
    /// controllers use poll and never call this wait loop.
    pub(crate) fn wait(mut self) -> Result<ScanCompletion, BrowserError> {
        loop {
            match self.poll() {
                Poll::Ready(result) => return result,
                Poll::Pending => crate::wallet::wait::again(Duration::from_millis(1)),
            }
        }
    }
}

impl Position {
    fn load(
        state: &mut WalletRuntime,
        mode: Mode,
        checkpoint: Option<(u32, NativeDeadline)>,
    ) -> Result<Self, BrowserError> {
        let memory = crate::wallet::electrum_memory::MemoryGuard::new();
        memory.reserve_candidate(&state.wallet)?;
        let mut candidate = state.mutation_candidate()?;
        candidate._memory = Some(memory);
        let network = state.network()?;
        let stop_gap = match mode {
            Mode::Full { stop_gap } => stop_gap,
            Mode::Incremental => 1,
        };
        let mut wanted = Cursor::new(&candidate, network, stop_gap);
        if matches!(mode, Mode::Incremental) {
            wanted.kind = "incremental".into();
        }
        let saved = read_cursor(&state.connection)?;
        let expected_cursor = saved
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(BrowserError::database)?;
        let mut cursor = saved
            .filter(|saved| saved.matches(&wanted))
            .unwrap_or(wanted);
        if matches!(mode, Mode::Incremental) {
            cursor.advance_revealed(0);
        }

        let checkpoint = match checkpoint {
            Some((stop_gap, discovery_deadline)) if expected_cursor.is_none() => {
                match read_scan_coverage(&state.connection)? {
                    RoundtableScanCoverageRead::Valid(coverage)
                        if coverage.wallet_id == state.committed_wallet_id()?
                            && coverage.wallet_mutation_revision <= candidate.expected_revision
                            && coverage.stop_gap >= stop_gap
                            && candidate
                                .local_chain()
                                .get(coverage.tip_height)
                                .is_some_and(|c| c.hash() == coverage.tip_hash) =>
                    {
                        Some(Checkpoint {
                            coverage,
                            stop_gap,
                            discovery_deadline,
                            epoch: None,
                        })
                    }
                    _ => None,
                }
            }
            _ => None,
        };
        Ok(Self {
            candidate,
            cursor,
            expected_cursor,
            network,

            checkpoint,
        })
    }

    fn prepare(self, mode: Mode, batch_size: usize) -> Result<Prepared, BrowserError> {
        let candidate = &self.candidate;
        let cursor = &self.cursor;
        let keychain = if cursor.branch == 0 {
            KeychainKind::External
        } else {
            KeychainKind::Internal
        };
        let (count, group_stop_gap, unused) = match mode {
            Mode::Full { stop_gap } => {
                let known = cursor.revealed[cursor.branch]
                    .filter(|last| cursor.next <= *last)
                    .map(|last| last - cursor.next + 1);
                (
                    batch_size
                        .min(20)
                        .min(known.unwrap_or_else(|| stop_gap - cursor.unused) as usize),
                    if known.is_some() { u32::MAX } else { stop_gap },
                    cursor.unused,
                )
            }
            Mode::Incremental => (
                if cursor.branch == 2 {
                    0
                } else {
                    batch_size.min(20).min(
                        (cursor.revealed[cursor.branch].expect("revealed branch") - cursor.next + 1)
                            as usize,
                    )
                },
                u32::MAX,
                0,
            ),
        };
        let mut ranges = vec![(keychain, cursor.next, count)];
        // An incremental sync already knows precisely which addresses were
        // revealed. Fill the same bounded request from the change branch
        // when the external branch ends, avoiding a write/delete cursor pair.
        if matches!(mode, Mode::Incremental) && cursor.branch == 0 && count < batch_size.min(20) {
            if let Some(last) = cursor.revealed[1] {
                ranges.push((
                    KeychainKind::Internal,
                    0,
                    (last as usize + 1).min(batch_size.min(20) - count),
                ));
            }
        }
        let mut scripts = Vec::new();
        for (branch, start, length) in ranges.into_iter().filter(|r| r.2 > 0) {
            let last = start
                .checked_add(length as u32 - 1)
                .filter(|i| *i < (1 << 31))
                .ok_or_else(|| BrowserError::Execution {
                    status: BrowserExecutionStatus::Limited,
                    details: "descriptor index exhausted".into(),
                })?;
            let expected = candidate
                .tx_graph()
                .list_expected_spk_txids(
                    candidate.local_chain(),
                    candidate.latest_checkpoint().block_id(),
                    candidate.spk_index(),
                    (branch, start)..=(branch, last),
                )
                .fold(
                    std::collections::HashMap::<_, std::collections::HashSet<_>>::new(),
                    |mut scripts, (script, txid)| {
                        scripts.entry(script).or_default().insert(txid);
                        scripts
                    },
                );
            for index in start..=last {
                let spk = candidate
                    .peek_address(branch, index)
                    .address
                    .script_pubkey();
                let expected_txids = expected.get(&spk).cloned().unwrap_or_default();
                scripts.push((
                    (branch, index),
                    bdk_core::spk_client::SpkWithExpectedTxids {
                        spk,
                        expected_txids,
                    },
                ));
            }
        }
        let count = scripts.len();
        let cached = candidate
            .tx_graph()
            .full_txs()
            .map(|node| node.tx)
            .collect();
        Ok(Prepared {
            position: self,
            keychain,
            count,
            memory: crate::wallet::electrum_memory::MemoryGuard::new(),
            scripts,
            cached,
            group_stop_gap,
            unused,
        })
    }
}
