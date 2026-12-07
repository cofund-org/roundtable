//! Read-only preparation precedes the durable invocation marker. Each phase
//! retains its original request/owner/deadline and never rebuilds a result.
use super::*;
use crate::wallet::native_task;
use roundtable::elapsed::Deadline as NativeDeadline;

pub(in crate::wallet::session) struct Request {
    pub(in crate::wallet::session) recipient: String,
    pub(in crate::wallet::session) amount_sat: u64,
    pub(in crate::wallet::session) fee_rate_sat_per_vb: u64,
    pub(in crate::wallet::session) parent: Option<Txid>,
}
struct Validated {
    script: bitcoin::ScriptBuf,
    amount: Amount,
    fee: bitcoin::FeeRate,
    query: wallet_store::Query,
}
struct Setup {
    // Journal handles close before the original Member, also on setup failure.
    commands: Arc<Mutex<command_store::Opening>>,
    log: developer_log::DeveloperLogContext,
    state: Arc<Mutex<SessionState>>,
    freshness: Arc<Mutex<BrowserTableWalletFreshness>>,
    token: ExecutionToken,
    deadline: NativeDeadline,
    route: u64,
    clock: Arc<Mutex<NativeClock>>,
    clock_deadline: roundtable::runtime::time::Deadline,
    now: u64,
    command: Option<command_outcomes::RecordedCommand>,
}
struct Bound {
    handle: wallet_store::Handle,
    source: Arc<Source>,
    kind: Kind,
    request: Validated,
}
struct Target {
    // Runtime handle closes before the retained protocol owner.
    handle: wallet_store::Handle,
    source: Arc<Source>,
    kind: Kind,
}
struct Built {
    candidate: crate::wallet::WalletMutationCandidate,
    psbt: bitcoin::psbt::Psbt,
}
/// What one binding pass gives the preparation.
enum Bind {
    Bound(Bound),
    /// A browser could not wait for storage or a turn before the lane was
    /// reserved: the untouched request goes back to the next poll.
    NotYet(Request),
}
enum Phase {
    Starting(Request),
    Binding(native_task::Task<Result<Bind, BrowserError>>),
    Reading(Target, wallet_store::ReadTask<Built>),
    Ready(Target, Built),
    Committing(CommitJob),
    Done,
}
pub(in crate::wallet::session) struct Job {
    phase: Phase,
    setup: Arc<Setup>,
}

impl Setup {
    fn check(&self) -> Result<(), BrowserError> {
        self.token.check()?;
        if self.deadline.remaining().is_err() {
            return Err(BrowserError::Execution {
                status: crate::wallet::BrowserExecutionStatus::Deadline,
                details: "preparation original deadline expired".into(),
            });
        }
        if self.route != crate::wallet::electrum_transport::network_epoch() {
            return Err(stale());
        }
        Ok(())
    }
    fn current(&self) -> Result<(), BrowserError> {
        self.check()?;
        let now = self
            .clock
            .try_lock()
            .map_err(command_store::lock_error)?
            .sample()
            .map_err(|_| stale())?
            .monotonic;
        self.clock_deadline.check(now).map_err(|_| stale())
    }
    fn bind(&self, request: Request) -> Result<Bind, BrowserError> {
        let (source, kind, request) = loop {
            self.current()?;
            if let Some(mut state) = try_guard(&self.state)? {
                // Account for storage work already handed to this session's
                // workers, rather than waiting for another poller to. Nothing is
                // reserved yet, so a browser that cannot wait hands back.
                let wait = state.settle_unowned(&self.state, Settle::Protocol)?;
                if wait != StorageWait::Settled {
                    if wait.wait(state, Duration::from_millis(5)).is_err() {
                        return Ok(Bind::NotYet(request));
                    }
                    continue;
                }
                if let Some(freshness) = try_guard(&self.freshness)? {
                    let wallet = state
                        .require_wallet()
                        .map_err(|e| prepare_mobile_error(PrepareStage::WalletOpen, e))?;
                    let scope = state.member.runtime_scope().map_err(|_| stale())?;
                    let source = Arc::new(Source {
                        wallet,
                        log: self.log.clone(),

                        commands: self.commands.clone(),
                        state: self.state.clone(),
                        freshness: self.freshness.clone(),
                        token: self.token.clone(),
                        deadline: self.deadline,
                        route: self.route,
                        scope,
                        revision: state.revision,
                        acquisition: state.acquisition_generation,
                        ticket: freshness.revision,
                        evidence: state.evidence.clone(),
                        chain: state.chain.clone(),
                        binding_lease: Some(state.preparation_commit.reserve()?),
                        clock: self.clock.clone(),
                        clock_deadline: self.clock_deadline,
                    });
                    source.matches(&state, &freshness, state.revision, "binding")?;
                    let network = mobile_network(state.context.identity.network)?;
                    let address = crate::wallet::payment_recipient(
                        &request.recipient,
                        request.amount_sat,
                        network,
                    )
                    .map_err(|error| {
                        invalid(&prepare_code(
                            PrepareStage::BuildCandidate,
                            match error {
                                crate::wallet::RecipientError::Encoding => "recipient_encoding",
                                crate::wallet::RecipientError::Network
                                    if network.bitcoin() == bitcoin::Network::Signet =>
                                {
                                    "signet_recipient_network"
                                }
                                crate::wallet::RecipientError::Network => "recipient_network",
                                crate::wallet::RecipientError::Amount => "payment_amount",
                                crate::wallet::RecipientError::Dust => "dust_amount",
                            },
                        ))
                    })?;
                    if !state
                        .member
                        .accepts_recipient_script(&address.script_pubkey())
                    {
                        return Err(invalid(&prepare_code(
                            PrepareStage::BuildCandidate,
                            "recipient_type",
                        )));
                    }
                    let fee = crate::wallet::validate_fee_rate(request.fee_rate_sat_per_vb)
                        .map_err(|_| {
                            invalid(&prepare_code(PrepareStage::BuildCandidate, "fee_rate"))
                        })?;
                    let kind = match request.parent {
                        None => Kind::Payment {
                            reserved: state
                                .member
                                .reserved_outpoints()
                                .map_err(|e| {
                                    prepare_spend_error(PrepareStage::ReservedInputs, e)
                                })?,
                        },
                        Some(parent) => {
                            let original = state
                                .member
                                .review_musig2_replacement_parent(
                                    &source.evidence,
                                    &source.chain,
                                    &parent,
                                )
                                .map_err(|error| {
                                    prepare_spend_error(PrepareStage::ReviewPayment, error)
                                })?;
                            let inputs = original.inputs().to_vec();
                            Kind::Replacement {
                                parent,
                                inputs,
                                authority: state.member.review_authority_id(&original),
                            }
                        }
                    };
                    let mut request_hash = sha256::Hash::engine();
                    request_hash.input(b"Roundtable/PrepareRead/v1");
                    request_hash.input(&(request.recipient.len() as u64).to_be_bytes());
                    request_hash.input(request.recipient.as_bytes());
                    request_hash.input(&request.amount_sat.to_be_bytes());
                    request_hash.input(&request.fee_rate_sat_per_vb.to_be_bytes());
                    let mut selection = sha256::Hash::engine();
                    selection.input(b"Roundtable/PrepareSelection/v1");
                    let inputs = match &kind {
                        Kind::Payment { reserved } => {
                            selection.input(&[0]);
                            reserved
                        }
                        Kind::Replacement {
                            parent,
                            inputs,
                            authority,
                        } => {
                            selection.input(&[1]);
                            selection.input(parent.as_byte_array());
                            selection.input(authority);
                            inputs
                        }
                    };
                    selection.input(&(inputs.len() as u64).to_be_bytes());
                    for input in inputs {
                        selection.input(input.txid.as_byte_array());
                        selection.input(&input.vout.to_be_bytes());
                    }
                    let query = wallet_store::Query::preparation(
                        sha256::Hash::from_engine(request_hash).to_byte_array(),
                        sha256::Hash::from_engine(selection).to_byte_array(),
                    );
                    source.current()?;
                    break (
                        source,
                        kind,
                        Validated {
                            script: address.script_pubkey(),
                            amount: Amount::from_sat(request.amount_sat),
                            fee,
                            query,
                        },
                    );
                }
            }
            if crate::wallet::wait::pause(Duration::from_millis(5)).is_err() {
                return Ok(Bind::NotYet(request));
            }
        };
        let operation = loop {
            source.current()?;
            if let Some(runtime) = try_guard(&source.wallet.inner)? {
                break wallet_store::Operation::new(
                    source.scope,
                    &runtime,
                    &source.token,
                    source.deadline,
                    source.route,
                )?;
            }
            crate::wallet::wait::pause(Duration::from_millis(5))?;
        };
        source.initial("after_binding")?;
        let handle = wallet_store::Handle::for_operation(&source.wallet, operation);
        Ok(Bind::Bound(Bound {
            handle,
            source,
            kind,
            request,
        }))
    }
}
impl Validated {
    fn build(
        self,
        runtime: &mut crate::wallet::WalletRuntime,
        kind: &Kind,
    ) -> Result<Built, BrowserError> {
        let mut candidate = runtime
            .mutation_candidate()
            .map_err(|e| prepare_mobile_error(PrepareStage::BuildCandidate, e))?;
        let change = candidate.reveal_next_address(KeychainKind::Internal);
        let psbt = {
            let mut builder = candidate.build_tx();
            builder.add_recipient(self.script.clone(), self.amount);
            builder.fee_rate(self.fee);
            builder.drain_to(change.address.script_pubkey());
            match kind {
                Kind::Payment { reserved } => {
                    builder.unspendable(reserved.clone());
                }
                Kind::Replacement { inputs, .. } => {
                    builder.add_utxos(inputs).map_err(core_error)?;
                    builder.manually_selected_only();
                }
            }
            match builder.finish() {
                Ok(psbt) => psbt,
                Err(bdk_wallet::error::CreateTxError::CoinSelection(_)) if matches!(kind, Kind::Payment { reserved } if !reserved.is_empty()) =>
                {
                    // Preserve the existing overlap-review behavior within this
                    // one build. Never retry coin selection across a yield.
                    let mut builder = candidate.build_tx();
                    builder.add_recipient(self.script, self.amount);
                    builder.fee_rate(self.fee);
                    builder.drain_to(change.address.script_pubkey());
                    builder.finish().map_err(prepare_build_error)?
                }
                Err(e) => return Err(prepare_build_error(e)),
            }
        };
        Ok(Built { candidate, psbt })
    }
}
impl Job {
    pub(in crate::wallet::session) fn start(
        session: &BrowserTableSession,
        request: Request,
        now: u64,
        token: &ExecutionToken,
        command: Option<command_outcomes::RecordedCommand>,
        deadline: NativeDeadline,
    ) -> Result<Self, BrowserError> {
        if request.recipient.len() > 4096 {
            return Err(invalid(&prepare_code(
                PrepareStage::BuildCandidate,
                "recipient_encoding",
            )));
        }
        let deadline = command
            .and_then(|c| c.deadline())
            .map_or(deadline, |d| d.intersect(deadline));
        let deadline = token.deadline().map_or(deadline, |d| d.intersect(deadline));
        token.check()?;
        if deadline.remaining().is_err() {
            return Err(BrowserError::Execution {
                status: crate::wallet::BrowserExecutionStatus::Deadline,
                details: "preparation original deadline expired".into(),
            });
        }
        let mut clock = NativeClock::new().map_err(|_| stale())?;
        let clock_deadline = clock.deadline_at(deadline).map_err(|_| stale())?;
        let setup = Arc::new(Setup {
            commands: session.command_outcomes.clone(),
            log: preparation_log(session, command),
            state: session.inner.clone(),
            freshness: session.freshness.clone(),
            token: token.clone(),
            deadline,
            route: crate::wallet::electrum_transport::network_epoch(),
            clock: Arc::new(Mutex::new(clock)),
            clock_deadline,
            now,
            command,
        });
        Ok(Self {
            phase: Phase::Starting(request),
            setup,
        })
    }
    pub(in crate::wallet::session) fn poll(
        &mut self,
    ) -> Poll<Result<Arc<BrowserTableReview>, BrowserError>> {
        let result = (|| {
            match std::mem::replace(&mut self.phase, Phase::Done) {
                Phase::Starting(request) => {
                    self.setup.current()?;
                    let setup = self.setup.clone();
                    self.phase = Phase::Binding(native_task::Task::spawn(
                        "preparation-binding",
                        move || setup.bind(request),
                    )?);
                }
                Phase::Binding(mut task) => {
                    self.setup.check()?;
                    match task.poll() {
                        Poll::Pending => self.phase = Phase::Binding(task),
                        Poll::Ready(result) => {
                            let Bound {
                                handle,
                                source,
                                kind,
                                request,
                            } = match result?? {
                                Bind::Bound(bound) => bound,
                                // Starting checks the same setup and binds again.
                                Bind::NotYet(request) => {
                                    self.phase = Phase::Starting(request);
                                    return Ok(Poll::Pending);
                                }
                            };
                            source.current()?;
                            let read_source = source.clone();
                            let selection = kind.clone();
                            let read = handle.read_retained(
                                source.clone(),
                                &source.token,
                                source.deadline,
                                request.query,
                                move |runtime| {
                                    read_source.current()?;
                                    let built = request.build(runtime, &selection)?;

                                    read_source.current()?;
                                    Ok(built)
                                },
                            )?;
                            self.phase = Phase::Reading(
                                Target {
                                    handle,
                                    source,
                                    kind,
                                },
                                read,
                            );
                        }
                    }
                }
                Phase::Reading(target, mut task) => {
                    self.setup.check()?;
                    match task.poll() {
                        Poll::Pending => self.phase = Phase::Reading(target, task),
                        Poll::Ready(result) => self.phase = Phase::Ready(target, result??),
                    }
                }
                Phase::Ready(target, built) => {
                    target.source.current()?;
                    let Some(state) = try_guard(&target.source.state)? else {
                        self.phase = Phase::Ready(target, built);
                        return Ok(Poll::Pending);
                    };
                    // This candidate already owns the local lane; unrelated
                    // journal work still has to finish before its marker.
                    if state.protocol_journal_pending() {
                        drop(state);
                        self.phase = Phase::Ready(target, built);
                        return Ok(Poll::Pending);
                    }
                    let Some(freshness) = try_guard(&target.source.freshness)? else {
                        drop(state);
                        self.phase = Phase::Ready(target, built);
                        return Ok(Poll::Pending);
                    };
                    target.source.matches(
                        &state,
                        &freshness,
                        target.source.revision,
                        "commit_admission",
                    )?;
                    // Keep the same lease acquired at binding. No competing
                    // background turn may invalidate the exact built candidate
                    // while completion capacity is unavailable.
                    match wallet_store::Completion::reserve_for(&target.handle) {
                        Err(BrowserError::Execution {
                            status: crate::wallet::BrowserExecutionStatus::Limited,
                            ..
                        }) => {
                            drop(freshness);
                            drop(state);
                            self.phase = Phase::Ready(target, built);
                        }
                        Err(e) => return Err(e),
                        Ok(worker) => {
                            let lease = target.source.binding_lease.clone().ok_or_else(stale)?;
                            drop(freshness);
                            drop(state);
                            self.phase = Phase::Committing(CommitJob::dispatch(
                                target.source,
                                worker,
                                lease,
                                built.candidate,
                                built.psbt,
                                target.kind,
                                self.setup.now,
                                self.setup.command,
                            )?);
                        }
                    }
                }
                Phase::Committing(mut job) => match job.poll() {
                    Poll::Pending => self.phase = Phase::Committing(job),
                    Poll::Ready(result) => return Ok(Poll::Ready(result)),
                },
                Phase::Done => return Err(invalid("preparation already consumed")),
            }
            Ok(Poll::Pending)
        })();
        match result {
            Ok(poll) => poll,
            Err(e) => Poll::Ready(Err(e)),
        }
    }
    pub(in crate::wallet::session) fn wait(
        mut self,
    ) -> Result<Arc<BrowserTableReview>, BrowserError> {
        loop {
            match self.poll() {
                Poll::Ready(result) => return result,
                Poll::Pending => crate::wallet::wait::again(Duration::from_millis(1)),
            }
        }
    }
}
