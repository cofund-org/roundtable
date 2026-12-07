//! One asynchronous opening of the encrypted command journal. This is local
//! recovery availability, never foreground execution or signing permission.
use super::*;
use crate::wallet::{native_task, network_runtime::ExecutionToken};
use roundtable::elapsed::Deadline as NativeDeadline;
use roundtable::runtime::{
    identity::{OpenKey, OperationId, OperationKey, Phase as EffectPhase, Scope, StoreKind},
    opening::{OpenReceipt, PendingOpen},
    NativeClock,
};
use std::task::Poll;

mod records;

pub(super) use records::Change;
pub(super) mod jobs;

const OPEN_BUDGET: Duration = Duration::from_secs(10);

pub(super) struct Opening {
    pub(super) incarnation: [u8; 32],
    owner: ExecutionToken,
    identity: Arc<()>,
    operation: OperationId,
    scope: Scope,
    session_id: [u8; 32],
    home: PathBuf,
    clock: Option<NativeClock>,
    phase: Phase,
    store: Option<decision_store::DecisionStore>,
    record: Option<roundtable::runtime::records::PendingRecord>,
}
enum Phase {
    Idle,
    Queued(Box<Binding>),
    Running(native_task::Task<Result<Opened, BrowserError>>),
    Done,
    Failed,
}
/// What one opening pass gives its owner.
enum Opened {
    Done,
    /// A browser could not wait for storage or a turn before anything was
    /// invoked: the same attempt waits in its queue for the next poll, as it
    /// does for capacity, with its original owner, clock and deadline.
    NotYet(Box<Binding>),
}
struct Binding {
    owner: ExecutionToken,
    identity: Arc<()>,
    home: PathBuf,
    session_id: [u8; 32],
    key: OpenKey,
    pending: PendingOpen,
    clock: NativeClock,
    deadline: NativeDeadline,
}
fn stopped() -> BrowserError {
    BrowserError::Execution {
        status: crate::wallet::BrowserExecutionStatus::NeedsReconcile,
        details: "command store opening stopped; reopen the original session to reconcile".into(),
    }
}
fn expired() -> BrowserError {
    BrowserError::Execution {
        status: crate::wallet::BrowserExecutionStatus::Deadline,
        details: "command store opening original deadline expired".into(),
    }
}
fn busy() -> BrowserError {
    BrowserError::Execution {
        status: crate::wallet::BrowserExecutionStatus::Deferred,
        details: "command outcome storage is opening".into(),
    }
}
pub(super) fn lock_error<T>(error: std::sync::TryLockError<T>) -> BrowserError {
    match error {
        std::sync::TryLockError::WouldBlock => BrowserError::Execution {
            status: crate::wallet::BrowserExecutionStatus::Deferred,
            details: "command outcome storage is in use".into(),
        },
        std::sync::TryLockError::Poisoned(_) => {
            BrowserError::internal("command outcome storage is unavailable")
        }
    }
}
impl Opening {
    pub(super) fn new(
        owner: ExecutionToken,
        scope: Scope,
        session_id: [u8; 32],
        home: PathBuf,
    ) -> Result<Self, BrowserError> {
        let mut id = [0; 32];
        roundtable::entropy::fill(&mut id).map_err(|_| stopped())?;
        let operation = OperationId::from_id(id).map_err(|_| stopped())?;
        let mut clock = NativeClock::new().map_err(|_| stopped())?;
        clock.sample().map_err(|_| stopped())?;
        Ok(Self {
            incarnation: id,
            owner,
            scope,
            session_id,
            home,
            operation,
            identity: Arc::new(()),
            clock: Some(clock),
            phase: Phase::Idle,
            store: None,
            record: None,
        })
    }
    /// Pure polling/dispatch. Once queued, capacity and subsequent polls cannot
    /// replace the attempt or renew its original ten-second budget.
    pub(super) fn advance(
        &mut self,
        original: &Arc<Mutex<SessionState>>,
    ) -> Result<(), BrowserError> {
        if matches!(self.phase, Phase::Idle) {
            self.phase = Phase::Failed;
            let mut clock = self.clock.take().ok_or_else(stopped)?;
            let deadline = NativeDeadline::after(OPEN_BUDGET).map_err(|_| stopped())?;
            let key = OpenKey::new(
                OperationKey::new(self.scope, self.owner.portable_owner()?, self.operation),
                StoreKind::Command,
                EffectPhase::FIRST,
                &self.session_id,
            );
            let pending =
                PendingOpen::offered(key, clock.deadline_at(deadline).map_err(|_| stopped())?);
            self.phase = Phase::Queued(Box::new(Binding {
                owner: self.owner.clone(),
                identity: self.identity.clone(),
                home: self.home.clone(),
                session_id: self.session_id,
                key,
                pending,
                clock,
                deadline,
            }));
        }
        match std::mem::replace(&mut self.phase, Phase::Failed) {
            Phase::Queued(mut binding) => {
                binding.current()?;
                let worker = match native_task::Reserved::new("command-store-open") {
                    Ok(worker) => worker,
                    Err(BrowserError::Execution {
                        status: crate::wallet::BrowserExecutionStatus::Limited,
                        ..
                    }) => {
                        self.phase = Phase::Queued(binding);
                        return Err(busy());
                    }
                    Err(error) => return Err(error),
                };
                let original = original.clone();
                self.phase = Phase::Running(worker.start(move || open(*binding, original))?);
                Err(busy())
            }
            Phase::Running(mut worker) => match worker.poll() {
                Poll::Pending => {
                    self.phase = Phase::Running(worker);
                    Err(busy())
                }
                Poll::Ready(result) => match result?? {
                    Opened::Done => {
                        if self.store.is_none() {
                            return Err(stopped());
                        }
                        self.phase = Phase::Done;
                        Ok(())
                    }
                    Opened::NotYet(binding) => {
                        self.phase = Phase::Queued(binding);
                        Err(busy())
                    }
                },
            },
            Phase::Done => {
                self.phase = Phase::Done;
                Ok(())
            }
            Phase::Failed => Err(stopped()),
            Phase::Idle => unreachable!("queued above"),
        }
    }
    pub(super) fn ready(&mut self) -> Result<&mut decision_store::DecisionStore, BrowserError> {
        if self.record.is_some() {
            return Err(records::uncertain());
        }
        match self.phase {
            Phase::Done => self.store.as_mut().ok_or_else(stopped),
            Phase::Failed => Err(stopped()),
            _ => Err(busy()),
        }
    }
}
impl Binding {
    fn current(&mut self) -> Result<(), BrowserError> {
        self.owner.check()?;
        if self.deadline.remaining().is_err() {
            return Err(expired());
        }
        self.clock.sample().map_err(|_| stopped())?;
        Ok(())
    }
    fn matches(&self, state: &SessionState) -> Result<(), BrowserError> {
        if self.home != state.home
            || self.session_id != state.context.identity.session_id
            || self.key.operation().scope()
                != state.member.runtime_scope().map_err(|_| stopped())?
        {
            return Err(stopped());
        }
        Ok(())
    }
}
fn open(mut binding: Binding, original: Arc<Mutex<SessionState>>) -> Result<Opened, BrowserError> {
    // Own only the original state/Member, never the FFI session whose Drop
    // revokes lifetime authority. The state owns this store before its Member.
    let key = loop {
        binding.current()?;
        let wait = match original.try_lock() {
            Ok(mut state) => {
                binding.matches(&state)?;
                // Account for storage work already handed to this session's
                // workers, rather than waiting for another poller to.
                match state.settle_unowned(&original, Settle::Protocol)? {
                    StorageWait::Settled => {
                        let mut scope = binding.session_id.to_vec();
                        scope.extend_from_slice(
                            &state
                                .member
                                .command_history_identity()
                                .map_err(core_error)?,
                        );
                        break decision_store::DecisionStore::commands_key(&state.custody, &scope);
                    }
                    // The guard is released at the end of this arm.
                    wait => wait,
                }
            }
            Err(std::sync::TryLockError::WouldBlock) => StorageWait::Later,
            Err(_) => return Err(stopped()),
        };
        // Nothing is invoked yet. Where this platform cannot wait, the attempt
        // goes back to its queue untouched.
        if wait.wait((), Duration::from_millis(5)).is_err() {
            return Ok(Opened::NotYet(Box::new(binding)));
        }
    };

    binding.current()?;
    let _completion = binding.owner.begin()?;
    let owner = binding.key.operation().owner();
    binding
        .pending
        .invoke(
            owner,
            binding.clock.sample().map_err(|_| stopped())?.monotonic,
        )
        .map_err(|_| stopped())?;

    use crate::wallet::os::unix::DirBuilderExt;
    let home = binding.home.join(table_home::COMMAND_OUTCOMES);
    match crate::wallet::os::fs::DirBuilder::new()
        .mode(0o700)
        .create(&home)
    {
        Ok(()) => File::open(&binding.home)
            .and_then(|file| file.sync_all())
            .map_err(core_error)?,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(core_error(error)),
    }
    let store = decision_store::DecisionStore::open_commands_key(
        home.to_str()
            .ok_or_else(|| invalid("command outcome path is invalid"))?,
        key,
    )?;
    // No durable command revision exists. Zero is solely an opening observation,
    // not a command receipt, a rollback claim, or permission to replay anything.
    binding
        .pending
        .completed(OpenReceipt {
            key: binding.key,
            revision: 0,
        })
        .map_err(|_| stopped())?;

    loop {
        binding.current()?;
        match original.try_lock() {
            Ok(state) => {
                binding.matches(&state)?;
                match state.command_store.try_lock() {
                    Ok(mut holder) => {
                        if !Arc::ptr_eq(&binding.identity, &holder.identity)
                            || holder.store.is_some()
                        {
                            return Err(stopped());
                        }
                        let _adoption = binding.owner.begin()?;
                        binding
                            .pending
                            .accept(
                                owner,
                                binding.clock.sample().map_err(|_| stopped())?.monotonic,
                            )
                            .map_err(|_| stopped())?;
                        binding.owner.check()?;
                        if binding.deadline.remaining().is_err() {
                            return Err(expired());
                        }
                        holder.store = Some(store);
                        return Ok(Opened::Done);
                    }
                    Err(std::sync::TryLockError::WouldBlock) => (),
                    Err(_) => return Err(stopped()),
                };
            }
            Err(std::sync::TryLockError::WouldBlock) => (),
            Err(_) => return Err(stopped()),
        }
        crate::wallet::wait::pause(Duration::from_millis(5)).map_err(|_| expired())?;
    }
}
