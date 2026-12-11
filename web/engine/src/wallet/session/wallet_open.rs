//! One local opening attempt, independent of foreground signing authority.
//! Its worker keeps the original SessionState/Member lease through cleanup.
use super::*;
use crate::changes::opening::{Kind, Request};
use crate::wallet::{native_task, network_runtime::ExecutionToken, wallet_store};
use roundtable::elapsed::Deadline as NativeDeadline;
use roundtable::runtime::{
    identity::{OpenKey, OperationId, OperationKey, Phase as EffectPhase, Scope, StoreKind},
    opening::{OpenReceipt, PendingOpen},
    NativeClock,
};
use std::task::Poll;

const OPEN_BUDGET: Duration = Duration::from_secs(10);

pub(super) struct Opening {
    owner: ExecutionToken,
    identity: Arc<()>,
    operation: OperationId,
    clock: Option<NativeClock>,
    phase: Phase,
    projection_pending: bool,
}
enum Phase {
    Idle,
    Queued(Box<Binding>),
    Running(native_task::Task<Result<(), BrowserError>>),
    Done,
    Failed,
}
struct Binding {
    owner: ExecutionToken,
    identity: Arc<()>,
    home: PathBuf,
    request: Request,
    key: OpenKey,
    pending: PendingOpen,
    clock: NativeClock,
    deadline: NativeDeadline,
}

fn stopped() -> BrowserError {
    BrowserError::Execution {
        status: crate::wallet::BrowserExecutionStatus::NeedsReconcile,
        details: "wallet opening stopped; reopen the original wallet to reconcile".into(),
    }
}
fn deadline() -> BrowserError {
    BrowserError::Execution {
        status: crate::wallet::BrowserExecutionStatus::Deadline,
        details: "wallet opening original deadline expired".into(),
    }
}
fn busy() -> BrowserError {
    BrowserError::Execution {
        status: crate::wallet::BrowserExecutionStatus::Deferred,
        details: "wallet opening is pending".into(),
    }
}

impl Opening {
    /// Called once by the native session constructor, before it is published.
    /// Allocate entropy here, never as a replacement for a queued attempt.
    pub(super) fn new() -> Result<Self, BrowserError> {
        let owner = ExecutionToken::new(None);
        owner.portable_owner()?;
        let mut id = [0; 32];
        roundtable::entropy::fill(&mut id).map_err(|_| stopped())?;
        let operation = OperationId::from_id(id).map_err(|_| stopped())?;
        let mut clock = NativeClock::new().map_err(|_| stopped())?;
        clock.sample().map_err(|_| stopped())?;
        Ok(Self {
            owner,
            identity: Arc::new(()),
            operation,
            clock: Some(clock),
            phase: Phase::Idle,
            projection_pending: false,
        })
    }
    pub(super) fn owner(&self) -> ExecutionToken {
        self.owner.clone()
    }
    pub(super) fn pending(&self) -> bool {
        matches!(self.phase, Phase::Queued(_) | Phase::Running(_))
    }
    /// The opening has been handed to its worker: once that runs, the next poll
    /// takes its result. A queued opening waits for capacity or a later start.
    pub(super) fn running(&self) -> bool {
        matches!(self.phase, Phase::Running(_))
    }
    pub(super) fn require(&self) -> Result<(), BrowserError> {
        match self.phase {
            Phase::Queued(_) | Phase::Running(_) => Err(busy()),
            Phase::Failed => Err(stopped()),
            _ => Ok(()),
        }
    }
    fn queue(&mut self, scope: Scope, home: PathBuf, request: Request) -> Result<(), BrowserError> {
        let mut clock = self.clock.take().ok_or_else(stopped)?;
        let deadline = NativeDeadline::after(OPEN_BUDGET).map_err(|_| stopped())?;
        let key = OpenKey::new(
            OperationKey::new(scope, self.owner.portable_owner()?, self.operation),
            StoreKind::Wallet,
            EffectPhase::FIRST,
            &request.digest(),
        );
        let pending =
            PendingOpen::offered(key, clock.deadline_at(deadline).map_err(|_| stopped())?);
        self.phase = Phase::Queued(Box::new(Binding {
            owner: self.owner.clone(),
            identity: self.identity.clone(),
            home,
            request,
            key,
            pending,
            clock,
            deadline,
        }));
        Ok(())
    }
    fn start(&mut self, original: &Arc<Mutex<SessionState>>) -> Result<(), BrowserError> {
        let Phase::Queued(mut binding) = std::mem::replace(&mut self.phase, Phase::Failed) else {
            unreachable!("only a queued opening can dispatch")
        };
        binding.current()?;
        let worker = match native_task::Reserved::new("wallet-store-open") {
            Ok(worker) => worker,
            Err(BrowserError::Execution {
                status: crate::wallet::BrowserExecutionStatus::Limited,
                ..
            }) => {
                self.phase = Phase::Queued(binding);
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        let original = original.clone();
        self.phase = Phase::Running(worker.start(move || open(*binding, original))?);
        Ok(())
    }
    fn poll(&mut self) -> Result<(), BrowserError> {
        match std::mem::replace(&mut self.phase, Phase::Failed) {
            Phase::Running(mut worker) => match worker.poll() {
                Poll::Pending => {
                    self.phase = Phase::Running(worker);
                    Ok(())
                }
                Poll::Ready(result) => {
                    result??;
                    self.phase = Phase::Done;
                    self.projection_pending = true;
                    Ok(())
                }
            },
            Phase::Failed => Err(stopped()),
            other => {
                self.phase = other;
                Ok(())
            }
        }
    }
}
impl Binding {
    fn current(&mut self) -> Result<(), BrowserError> {
        self.owner.check()?;
        if self.deadline.remaining().is_err() {
            return Err(deadline());
        }
        self.clock.sample().map_err(|_| stopped())?;
        Ok(())
    }
    fn matches(&self, state: &SessionState) -> Result<(), BrowserError> {
        if !Arc::ptr_eq(&self.identity, &state.wallet_open.identity)
            || self.home != state.home
            || self.key.operation().scope()
                != state.member.runtime_scope().map_err(|_| stopped())?
            || request(state)?.as_ref() != Some(&self.request)
        {
            return Err(stopped());
        }
        Ok(())
    }
}

fn request(state: &SessionState) -> Result<Option<Request>, BrowserError> {
    let parameters = if let Some(policy) = state.member.policy() {
        Some((
            Kind::Script,
            policy.descriptor(Keychain::External),
            policy.descriptor(Keychain::Internal),
        ))
    } else if let Some(policy) = state.member.musig2_policy() {
        Some((
            Kind::Musig2,
            policy.descriptor(Keychain::External),
            policy.descriptor(Keychain::Internal),
        ))
    } else {
        state.member.frost_policy().map(|policy| {
            (
                Kind::Frost,
                policy.descriptor(Keychain::External),
                policy.descriptor(Keychain::Internal),
            )
        })
    };
    parameters
        .map(|(kind, external, internal)| {
            Request::new(kind, external, internal)
                .map_err(|_| invalid("invalid wallet opening parameters"))
        })
        .transpose()
}

enum Material {
    Script(WalletMaterial),
    Watch {
        network: BrowserNetwork,
        wallet: [u8; 32],
    },
}
fn open(mut binding: Binding, original: Arc<Mutex<SessionState>>) -> Result<(), BrowserError> {
    // This Arc is completion ownership, not a second Member. It remains alive
    // until opening and read-only capture have finished or cleaned up.
    let material = loop {
        binding.current()?;
        match original.try_lock() {
            Ok(state) => {
                binding.matches(&state)?;
                break if binding.request.kind() == Kind::Script {
                    Material::Script(wallet_material(
                        &state.custody,
                        &state.context.identity,
                        state.member.policy().ok_or_else(stopped)?,
                    )?)
                } else {
                    Material::Watch {
                        network: mobile_network(state.context.identity.network)?,
                        wallet: state.context.identity.wallet_id,
                    }
                };
            }
            Err(std::sync::TryLockError::WouldBlock) => {
                crate::wallet::wait::pause(Duration::from_millis(5)).map_err(|_| deadline())?;
            }
            Err(_) => return Err(stopped()),
        }
    };

    binding.current()?;
    let owner = binding.key.operation().owner();
    binding
        .pending
        .invoke(
            owner,
            binding.clock.sample().map_err(|_| stopped())?.monotonic,
        )
        .map_err(|_| stopped())?;

    let path = binding.home.join(match binding.request.kind() {
        Kind::Script => table_home::SCRIPT_WALLET_STORE,
        Kind::Musig2 => table_home::MUSIG2_WALLET_STORE,
        Kind::Frost => table_home::FROST_WALLET_STORE,
    });
    let path = path
        .to_str()
        .ok_or_else(|| invalid("wallet path is invalid"))?;
    let wallet = match material {
        Material::Script(material) => {
            crate::wallet::open_or_create_wallet_from_material(path, &material)?
        }
        Material::Watch { network, wallet } => crate::wallet::open_or_create_watch_descriptors(
            path,
            network,
            wallet,
            binding.request.external(),
            binding.request.internal(),
        )?,
    };
    let (facts, evidence, revision) = {
        let mut runtime = wallet.lock()?;
        wallet_store::read_only(&mut runtime, |runtime| {
            let before = wallet_store::Stamp::read(&runtime.connection)?;
            runtime.refresh_committed()?;
            let descriptors = runtime.public_descriptors()?;
            if descriptors.external_descriptor != binding.request.external()
                || descriptors.internal_descriptor != binding.request.internal()
                || runtime.committed_wallet_id()? != binding.key.operation().scope().wallet()
                || runtime.network()? != mobile_network(binding.key.operation().scope().network())?
            {
                return Err(stopped());
            }
            let facts = WalletFacts::published(&runtime, descriptors)?;
            let evidence = LocalWalletView::from_wallet(&runtime.wallet)?;
            let after = wallet_store::Stamp::read(&runtime.connection)?;
            if before != after {
                return Err(stopped());
            }
            Ok((facts, evidence, after.revision))
        })?
    };
    binding
        .pending
        .completed(OpenReceipt {
            key: binding.key,
            revision,
        })
        .map_err(|_| stopped())?;

    // Expiry/revocation never interrupts an invoked schema transaction. It
    // refuses the completed handle while original ownership still covers Drop.
    loop {
        binding.current()?;
        match original.try_lock() {
            Ok(mut state) => {
                binding.matches(&state)?;
                if state.wallet.is_some() {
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
                    return Err(deadline());
                }
                // Original owner adoption is one native worker turn. No store
                // I/O or waiting intervenes between the final gates and install.
                state.wallet = Some(wallet);
                if let Some(completed) = facts.completed_at {
                    let mut freshness = state.wallet_freshness.lock().map_err(|_| stopped())?;
                    if freshness.completed_at_seconds.is_none() {
                        freshness.completed_at_seconds = Some(completed);
                        freshness.state = BrowserTableWalletSyncState::Incomplete;
                    }
                }
                state.wallet_facts = facts;
                state.evidence = evidence;
                state.revision = state.revision.saturating_add(1);
                return Ok(());
            }
            Err(std::sync::TryLockError::WouldBlock) => {
                crate::wallet::wait::pause(Duration::from_millis(5)).map_err(|_| deadline())?;
            }
            Err(_) => return Err(stopped()),
        }
    }
}

impl SessionState {
    pub(super) fn ensure_wallet(
        &mut self,
        original: &Arc<Mutex<SessionState>>,
    ) -> Result<(), BrowserError> {
        if self.protocol_storage_pending() {
            return Ok(());
        }
        // A Post-quantum table has no descriptor and no BDK wallet: its own wallet opens
        // with the table (`super::p2mr_wallet`).
        if self.context.wallet_kind == BrowserTableWalletKind::PostQuantum {
            return self.p2mr_ensure_open();
        }
        self.poll_wallet_open()?;
        if self.wallet.is_some() {
            return Ok(());
        }
        if matches!(self.wallet_open.phase, Phase::Idle) {
            if let Some(request) = request(self)? {
                let scope = self.member.runtime_scope().map_err(|_| stopped())?;
                if let Err(error) = self.wallet_open.queue(scope, self.home.clone(), request) {
                    self.wallet_open.phase = Phase::Failed;
                    return Err(error);
                }
            }
        }
        if matches!(self.wallet_open.phase, Phase::Queued(_)) {
            self.wallet_open.start(original)?;
        }
        Ok(())
    }
    pub(super) fn poll_wallet_open(&mut self) -> Result<(), BrowserError> {
        self.wallet_open.poll()?;
        if self.wallet_open.projection_pending {
            // Preserve the constructor's original bounded public proposal backfill.
            // This is the existing protocol projection path, not a second wallet
            // open or permission to sign. Its store effects remain C10 work.
            let evidence = self.evidence.clone();
            self.project_motions(&evidence, &ColdChain)?;
            self.wallet_open.projection_pending = false;
        }
        Ok(())
    }
}
