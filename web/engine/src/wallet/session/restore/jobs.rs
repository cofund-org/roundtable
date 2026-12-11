//! Retained installation stages over the shared controller and outcome contract.
//! One original target/custody/archive/permit moves between bounded workers.
use super::*;
use crate::wallet::{
    native_task,
    network_runtime::{ExecutionError, ExecutionToken},
};
use roundtable::runtime::{
    identity::OperationId,
    installation::{Progress, Step},
    stages::{self, Dispatch, Next},
    NativeClock,
};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    task::Poll,
};

type Output = Arc<BrowserTableSession>;
type ResultStep = Result<Next<Work, Output>, BrowserError>;
type Task = native_task::Task<ResultStep>;

struct Input {
    home: PathBuf,
    custody: Custody,
    wrapped: Zeroizing<Vec<u8>>,
    now: u64,
    resuming: bool,

    ownership: Option<session_retirement::Permit>,
}
struct Installation {
    input: Input,
    context: SessionContext,

    ownership: session_retirement::Permit,
}
struct Prepared {
    installation: Installation,
    participant: RestoreParticipant,
}
struct WithParticipant {
    // The participant's store lease closes before the installation claim.
    participant: Participant,
    installation: Installation,
}
struct WithMember {
    member: Member,
    installation: Installation,
}
enum Work {
    Validate(Box<Input>),
    Recipe(Box<Prepared>),
    Participant(Box<Prepared>),
    Context(Box<WithParticipant>),
    Member(Box<WithParticipant>),
    Session(Box<WithMember>),
}
impl Work {
    fn step(&self) -> Step {
        match self {
            Self::Validate(_) => Step::Validate,
            Self::Recipe(_) => Step::SaveRecipe,
            Self::Participant(_) => Step::RestoreParticipant,
            Self::Context(_) => Step::PublishContext,
            Self::Member(_) => Step::OpenMember,
            Self::Session(_) => Step::OpenSession,
        }
    }
    fn run(self) -> ResultStep {
        match self {
            Self::Validate(input) => validate_stage(input),
            Self::Recipe(prepared) => recipe_stage(prepared),
            Self::Participant(prepared) => participant_stage(prepared),
            Self::Context(ready) => context_stage(ready),
            Self::Member(ready) => member_stage(ready),
            Self::Session(ready) => session_stage(ready),
        }
    }
}

// Keep the large native store values in separate bounded worker stack frames.
#[inline(never)]
fn validate_stage(input: Box<Input>) -> ResultStep {
    Ok(Next::Work({
        let mut input = input;
        // Claim before reading freshness, retain through validation and
        // every durable step, then move this same claim into the session.

        let ownership = match input.ownership.take() {
            Some(ownership) => ownership,
            None => session_retirement::claim(&input.home)?,
        };
        if !input.resuming {
            if context_exists(&input.home)? {
                return Err(invalid("session home already has a table"));
            }
            require_fresh_history(&input.home)?;
        }
        let ValidatedArchive {
            context,
            participant,
        } = validate(&input.custody, &input.wrapped, input.resuming)?;
        Work::Recipe(Box::new(Prepared {
            installation: Installation {
                input: *input,
                context,

                ownership,
            },
            participant,
        }))
    }))
}
#[inline(never)]
fn recipe_stage(prepared: Box<Prepared>) -> ResultStep {
    Ok(Next::Work({
        let Installation { input, context, .. } = &prepared.installation;
        prepare(
            &input.home,
            &input.custody,
            &input.wrapped,
            context,
            input.resuming,
        )?;
        Work::Participant(prepared)
    }))
}
#[inline(never)]
fn participant_stage(prepared: Box<Prepared>) -> ResultStep {
    Ok(Next::Work({
        let Prepared {
            installation,
            participant,
        } = *prepared;
        let input = &installation.input;
        let participant = participant(
            &StoreLayout::beside(&input.home, table_home::FORMATION_STORE),
            input.now,
        )?;

        Work::Context(Box::new(WithParticipant {
            installation,
            participant,
        }))
    }))
}
#[inline(never)]
fn context_stage(ready: Box<WithParticipant>) -> ResultStep {
    Ok(Next::Work({
        let Installation { input, context, .. } = &ready.installation;
        publish_context(&input.home, &input.custody, context)?;

        Work::Member(ready)
    }))
}
#[inline(never)]
fn member_stage(ready: Box<WithParticipant>) -> ResultStep {
    Ok(Next::Work({
        let WithParticipant {
            installation,
            participant,
        } = *ready;
        let input = &installation.input;
        let registry_home = read_wallet_registry(&input.home)?;
        let mut member = Member::negotiate(
            &StoreLayout::beside(&input.home, table_home::MEMBER_STORE),
            participant,
            StoreLayout::beside(&registry_home, "wallet-policies"),
            installation.context.identity.network,
            input.now,
        )
        .map_err(core_error)?;
        member.retain_local_name(None).map_err(core_error)?;

        if matches!(
            installation.context.wallet_kind,
            BrowserTableWalletKind::Frost
        ) {
            if !member.is_formed() || member.frost_policy().is_none() {
                return Err(invalid(
                    "FROST archive did not activate the verified wallet",
                ));
            }
        } else if !member.is_formed() {
            return Err(invalid("wallet formation is incomplete"));
        }
        if installation.context.wallet_kind == BrowserTableWalletKind::PostQuantum {
            // The seat's device ids may have signed on another installation: their keys
            // never sign statefully here again (they sign statelessly, rebuilt from the words
            // and the public keys), and a new device id is drawn and announced in a device
            // record once the wallet has read the chain (`docs/p2mr-multisig-spec.md` §1.2,
            // §3). The file's device records then rebuild every member's keys. Fails closed.
            let file = crate::wallet::p2mr_tracking::decode_recovery_file(&input.wrapped, None)
                .map_err(|_| invalid("recovery file is unreadable"))?;
            member
                .p2mr_note_restored()
                .map_err(|_| invalid("the Post-quantum seat's signing keys cannot be restored"))?;
            member
                .p2mr_import_records(&file.records)
                .map_err(|_| invalid("the recovery file's device records cannot be read"))?;
        }
        Work::Session(Box::new(WithMember {
            installation,
            member,
        }))
    }))
}
#[inline(never)]
fn session_stage(ready: Box<WithMember>) -> ResultStep {
    let WithMember {
        installation,
        member,
    } = *ready;
    let Installation {
        input,
        context,

        ownership,
    } = installation;
    let session = BrowserTableSession::with_member(
        input.home.clone(),
        input.custody,
        context,
        member,
        input.now,
        ownership,
    )?;
    finish(&input.home);
    Ok(Next::Output(session))
}

struct Source {
    token: ExecutionToken,
    stopped: Arc<AtomicBool>,
    progress: Mutex<Progress>,
}
impl Source {
    fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        if let Ok(mut progress) = self.progress.lock() {
            progress.stop();
        }
    }
    fn run(&self, work: Work) -> ResultStep {
        let _completion = self.token.begin()?;
        let receipt = self
            .progress
            .lock()
            .map_err(|_| accounting_error())?
            .invoke(work.step())
            .map_err(|_| accounting_error())?;

        // Once invoked, finish this phase even if cancellation arrives. The
        // worker owns all handles and the target permit, including on UI drop.

        let result = work.run();
        self.progress
            .lock()
            .map_err(|_| accounting_error())?
            .complete(receipt, result.is_ok())
            .map_err(|_| accounting_error())?;
        result
    }
}
fn accounting_error() -> BrowserError {
    BrowserError::Execution {
        status: crate::wallet::BrowserExecutionStatus::NeedsReconcile,
        details: "recovery installation requires reconciliation through its original home".into(),
    }
}
struct Host {
    source: Arc<Source>,
    clock: NativeClock,
}
impl stages::Host for Host {
    type Work = Work;
    type Task = Task;
    type Output = Output;
    type Value = Output;
    type Error = BrowserError;
    fn current(&mut self) -> Result<stages::Current, BrowserError> {
        self.source.token.check()?;
        Ok(stages::Current {
            owner: self.source.token.portable_owner()?,
            now: self
                .clock
                .sample()
                .map_err(|_| accounting_error())?
                .monotonic,
        })
    }
    fn refusal(reason: stages::Refusal) -> BrowserError {
        match reason {
            stages::Refusal::Owner => ExecutionError::Canceled.into(),
            stages::Refusal::Time(_) => ExecutionError::Deadline.into(),
            stages::Refusal::Consumed => invalid("recovery installation already consumed"),
        }
    }
    fn terminal(error: BrowserError) -> BrowserError {
        error
    }
    fn stop(&mut self) {
        self.source.stop();
    }
    fn dispatch(&mut self, work: Work) -> Result<Dispatch<Work, Task>, BrowserError> {
        let worker = match native_task::Reserved::new("roundtable-recovery-step") {
            Ok(worker) => worker,
            Err(BrowserError::Execution {
                status: crate::wallet::BrowserExecutionStatus::Limited,
                ..
            }) => {
                return Ok(Dispatch::Pending(work));
            }
            Err(error) => return Err(error),
        };
        let source = self.source.clone();
        Ok(Dispatch::Started(worker.start(move || source.run(work))?))
    }
    fn poll_task(
        &mut self,
        task: &mut Task,
        _stopped: bool,
    ) -> stages::TaskPoll<Work, Output, BrowserError> {
        match task.poll() {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => Poll::Ready(result.and_then(|result| result)),
        }
    }
    fn can_deliver(&mut self, _output: &Output) -> Poll<Result<(), BrowserError>> {
        Poll::Ready(self.source.token.check().map_err(Into::into))
    }
    fn finish(output: Output) -> Output {
        output
    }
}

/// Cancellation and observations do not take the polling/continuation mutex.
pub(super) struct Control(Arc<Source>);
impl Control {
    pub(super) fn cancel(&self) {
        self.0.stop();
    }
    pub(super) fn outcome(
        &self,
    ) -> Result<roundtable::runtime::installation::Outcome, BrowserError> {
        self.0
            .progress
            .lock()
            .map(|progress| progress.outcome())
            .map_err(|_| accounting_error())
    }
}

pub(in crate::wallet::session) struct Job {
    sequence: stages::Sequence<Work, Task, Output, BrowserError>,
    host: Host,
}
impl Job {
    pub(super) fn control(&self) -> Control {
        Control(self.host.source.clone())
    }
    pub(in crate::wallet::session) fn new(
        home: PathBuf,
        custody: Custody,
        wrapped: Vec<u8>,
        now: u64,
        resuming: bool,
        token: ExecutionToken,
    ) -> Result<Self, BrowserError> {
        Self::new_with_claim(home, custody, wrapped, now, resuming, token, None)
    }
    pub(in crate::wallet::session) fn new_with_claim(
        home: PathBuf,
        custody: Custody,
        wrapped: Vec<u8>,
        now: u64,
        resuming: bool,
        token: ExecutionToken,
        ownership: Option<session_retirement::Permit>,
    ) -> Result<Self, BrowserError> {
        token.check()?;
        let owner = token.portable_owner()?;
        let mut clock = NativeClock::new().map_err(|_| accounting_error())?;
        let mut id = [0; 32];
        roundtable::entropy::fill(&mut id).map_err(|_| accounting_error())?;
        let operation = OperationId::from_id(id).map_err(|_| accounting_error())?;
        let stopped = Arc::new(AtomicBool::new(false));
        let condition = stopped.clone();
        let token = token.restricted(move || {
            if condition.load(Ordering::Acquire) {
                Err(ExecutionError::Canceled)
            } else {
                Ok(())
            }
        });
        let work = Work::Validate(Box::new(Input {
            home,
            custody,
            wrapped: Zeroizing::new(wrapped),
            now,
            resuming,

            ownership,
        }));
        let sequence = match token.deadline() {
            Some(deadline) => stages::Sequence::new(
                owner,
                clock
                    .deadline_at(deadline)
                    .map_err(|_| ExecutionError::Deadline)?,
                work,
            ),
            None => stages::Sequence::without_deadline(owner, work),
        };
        Ok(Self {
            sequence,
            host: Host {
                source: Arc::new(Source {
                    token,
                    stopped,
                    progress: Mutex::new(Progress::new(operation, resuming)),
                }),
                clock,
            },
        })
    }
    pub(in crate::wallet::session) fn poll(&mut self) -> Poll<Result<Output, BrowserError>> {
        self.sequence.poll(&mut self.host)
    }

    pub(in crate::wallet::session) fn cancel(&self) {
        self.host.source.stop();
    }
    pub(in crate::wallet::session) fn wait(mut self) -> Result<Output, BrowserError> {
        loop {
            match self.poll() {
                Poll::Ready(result) => return result,
                Poll::Pending => crate::wallet::wait::again(Duration::from_millis(1)),
            }
        }
    }
}
impl Drop for Job {
    fn drop(&mut self) {
        self.cancel();
    }
}
