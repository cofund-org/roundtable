//! Captured execution authority shared by network and protected local work.
//!
//! A successful `begin` is the invocation boundary. Revocation prevents later
//! begins, but does not erase completion obligations for an invoked mutation.

use roundtable::elapsed::{Deadline as NativeDeadline, Instant as NativeInstant};
use roundtable_core::transport::authority::{
    AdmissionGate, CompletionDuty, GenerationCounter, RevocationRoot, RootEpoch,
};
use std::collections::BTreeMap;
use std::sync::{Arc, LazyLock, Mutex, Weak};
use std::time::Duration;

static NEXT_GENERATION: GenerationCounter = GenerationCounter::new();

/// The incarnation a token captures when it is created. The app has one root,
/// the process root. Retiring it cancels every token in the process, including
/// those of concurrently running tests, so a test retires a root of its own.
struct ExecutionRoot(RevocationRoot);
static PROCESS_ROOT: LazyLock<ExecutionRoot> =
    LazyLock::new(|| ExecutionRoot(RevocationRoot::new()));
impl ExecutionRoot {
    fn retire(&self) {
        self.0.retire();
    }
}

/// Final process-root retirement invalidates every captured execution capability.
/// Already-invoked private completion obligations remain valid. Ordinary route
/// changes deliberately do not change this incarnation.
pub(crate) fn retire_root_execution() {
    PROCESS_ROOT.retire();
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ExecutionError {
    #[error("execution was canceled")]
    Canceled,
    #[error("execution deadline expired")]
    Deadline,
}

type Interrupt = Arc<dyn Fn() + Send + Sync>;
type ExecutionCondition = Arc<dyn Fn() -> Result<(), ExecutionError> + Send + Sync>;

struct ExecutionState {
    portable_owner: std::sync::OnceLock<Result<[u8; 32], ()>>,
    root: &'static ExecutionRoot,
    root_incarnation: Option<RootEpoch>,
    generation: u64,
    deadline: Option<NativeDeadline>,
    clock_valid: std::sync::atomic::AtomicBool,
    admission: AdmissionGate,
    next_interrupt: GenerationCounter,
    interrupts: Mutex<BTreeMap<u64, Interrupt>>,
}

#[derive(Clone)]
pub struct ExecutionToken(Arc<ExecutionState>, Option<ExecutionCondition>);

impl ExecutionToken {
    /// Local admission component only. Callers must also check the native root,
    /// deadline and source epoch before/after I/O and decoded-result acceptance.
    pub(crate) fn shared_admission(&self) -> AdmissionGate {
        self.0.admission.clone()
    }
    pub fn new(deadline: Option<NativeDeadline>) -> Self {
        Self::under(&PROCESS_ROOT, deadline)
    }

    fn under(root: &'static ExecutionRoot, deadline: Option<NativeDeadline>) -> Self {
        Self(
            Arc::new(ExecutionState {
                portable_owner: std::sync::OnceLock::new(),
                root,
                root_incarnation: root.0.capture(),
                // Zero is never issued by the shared allocator. Preserve the
                // existing infallible constructor with an unusable token on
                // exhaustion; check/adoption refuse it before any invocation.
                generation: NEXT_GENERATION.allocate().unwrap_or(0),
                deadline,
                clock_valid: std::sync::atomic::AtomicBool::new(true),
                admission: AdmissionGate::new(),
                next_interrupt: GenerationCounter::new(),
                interrupts: Mutex::new(BTreeMap::new()),
            }),
            None,
        )
    }

    /// Add an in-memory admission condition while retaining the exact original
    /// owner, root, deadline, interruption registry and completion accounting.
    /// This does not mint a new execution generation or remove prior conditions.
    /// Adapters must check the full token before/after their actual invocation;
    /// `shared_admission` alone remains only the local admission component.

    pub(crate) fn restricted(
        &self,
        check: impl Fn() -> Result<(), ExecutionError> + Send + Sync + 'static,
    ) -> Self {
        let prior = self.1.clone();
        Self(
            self.0.clone(),
            Some(Arc::new(move || {
                if let Some(prior) = &prior {
                    prior()?;
                }
                check()
            })),
        )
    }

    pub fn generation(&self) -> u64 {
        self.0.generation
    }

    /// One unpredictable identity for this exact native token, including all
    /// clones. Allocate on a native worker; entropy failure is cached, never
    /// retried as a different owner for the same execution capability.

    pub(crate) fn portable_owner(
        &self,
    ) -> Result<roundtable::runtime::identity::OwnerGeneration, crate::wallet::BrowserError> {
        self.check()?;
        let id = self
            .0
            .portable_owner
            .get_or_init(|| {
                let mut id = [0; 32];
                roundtable::entropy::fill(&mut id).map_err(|_| ())?;
                if id == [0; 32] {
                    return Err(());
                }
                Ok(id)
            })
            .map_err(|_| crate::wallet::BrowserError::internal("execution identity unavailable"))?;
        self.check()?;
        roundtable::runtime::identity::OwnerGeneration::from_fresh_id(id)
            .map_err(|_| crate::wallet::BrowserError::internal("execution identity unavailable"))
    }
    pub fn deadline(&self) -> Option<NativeDeadline> {
        self.0.deadline
    }
    pub fn is_current(&self) -> bool {
        self.check().is_ok()
    }

    pub fn check(&self) -> Result<(), ExecutionError> {
        if self.0.generation == 0
            || self
                .0
                .root_incarnation
                .as_ref()
                .is_none_or(|epoch| !self.0.root.0.is_current(epoch))
            || !self.0.admission.is_current()
        {
            return Err(ExecutionError::Canceled);
        }
        if self.0.deadline.is_some() {
            self.check_time_at(NativeInstant::now())?;
        }
        if let Some(check) = &self.1 {
            check()?;
        }
        Ok(())
    }

    fn check_time_at(
        &self,
        now: Result<NativeInstant, roundtable::elapsed::Error>,
    ) -> Result<(), ExecutionError> {
        use std::sync::atomic::Ordering;
        if !self.0.clock_valid.load(Ordering::Acquire) {
            return Err(ExecutionError::Deadline);
        }
        if let Some(deadline) = self.0.deadline {
            if now.and_then(|now| deadline.remaining_at(now)).is_err() {
                // A failed/backwards read cannot later revive this owner.
                // Do not call interrupt callbacks while a registry/gate may
                // be held. Existing callers handle the refusal and shutdown.
                self.0.clock_valid.store(false, Ordering::Release);
                return Err(ExecutionError::Deadline);
            }
        }
        Ok(())
    }

    pub fn begin(&self) -> Result<ExecutionPermit, ExecutionError> {
        self.check()?;
        // Shared admission and revoke have one atomic linearization point.
        // Keep the native token/interrupt registry alive until completion.
        let duty = self.0.admission.admit().map_err(|_| {
            self.revoke();
            ExecutionError::Canceled
        })?;
        let permit = ExecutionPermit {
            _token: self.clone(),
            _duty: duty,
        };
        if let Err(error) = self.check() {
            drop(permit);
            return Err(error);
        }
        Ok(permit)
    }

    pub fn revoke(&self) {
        if !self.0.admission.revoke() {
            return;
        }
        let callbacks = {
            let mut callbacks = self.0.interrupts.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *callbacks)
        };
        // Never invoke shutdown while holding the registry or a stream lock.
        for callback in callbacks.into_values() {
            callback();
        }
    }

    pub fn add_interrupt(&self, interrupt: Interrupt) -> InterruptRegistration {
        let Some(id) = self.0.next_interrupt.allocate() else {
            // If this source cannot keep a cancellation registration, abort
            // the associated I/O now rather than lose its interrupt silently.
            interrupt();
            return InterruptRegistration {
                state: Weak::new(),
                id: 0,
            };
        };
        let mut callbacks = self.0.interrupts.lock().unwrap_or_else(|e| e.into_inner());
        if self.is_current() {
            callbacks.insert(id, Arc::clone(&interrupt));
            drop(callbacks);
        } else {
            drop(callbacks);
            interrupt();
        }
        InterruptRegistration {
            state: Arc::downgrade(&self.0),
            id,
        }
    }
}

/// Evidence that an effect began before revoke. Dropping it only releases the
/// activity count; it never renews or revokes its captured generation.
pub struct ExecutionPermit {
    _token: ExecutionToken,
    _duty: CompletionDuty,
}

pub struct InterruptRegistration {
    state: Weak<ExecutionState>,
    id: u64,
}
impl Drop for InterruptRegistration {
    fn drop(&mut self) {
        if let Some(state) = self.state.upgrade() {
            state
                .interrupts
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&self.id);
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BrowserExecutionStatus {
    Canceled,
    Deadline,
    Deferred,
    Limited,
    NeedsReconcile,
}

pub struct BrowserExecutionHandle {
    token: ExecutionToken,
}

impl BrowserExecutionHandle {
    pub fn new(timeout_ms: Option<u64>) -> Arc<Self> {
        let deadline = timeout_ms.map(|ms| {
            NativeDeadline::after(Duration::from_millis(ms))
                .unwrap_or_else(|_| NativeDeadline::expired())
        });
        Arc::new(Self {
            token: ExecutionToken::new(deadline),
        })
    }
    pub fn generation(&self) -> u64 {
        self.token.generation()
    }
    pub fn is_current(&self) -> bool {
        self.token.is_current()
    }
    pub fn revoke(&self) {
        self.token.revoke();
    }
}

impl BrowserExecutionHandle {
    pub(crate) fn token(&self) -> ExecutionToken {
        self.token.clone()
    }
}

/// A host adoption slot independent of wallet, member, and device registries.
/// Dormant sessions have no authority. Reattachment never renews an old token.
#[derive(Default)]
pub(crate) struct ExecutionBinding(Mutex<Option<ExecutionToken>>);
impl ExecutionBinding {
    pub(crate) fn adopt_pair(
        &self,
        other: &Self,
        token: ExecutionToken,
        application: ExecutionToken,
    ) -> Result<(), crate::wallet::BrowserError> {
        token.check()?;
        application.check()?;
        let (old_execution, old_application) = {
            let mut execution = self
                .0
                .lock()
                .map_err(|_| crate::wallet::BrowserError::internal("execution binding poisoned"))?;
            let mut app = other.0.lock().map_err(|_| {
                crate::wallet::BrowserError::internal("application binding poisoned")
            })?;
            for (existing, incoming) in [(execution.as_ref(), &token), (app.as_ref(), &application)]
            {
                incoming.check()?;
                if let Some(existing) = existing {
                    if existing.generation() > incoming.generation() {
                        return Err(ExecutionError::Canceled.into());
                    }
                    if existing.generation() == incoming.generation() {
                        existing.check()?;
                    }
                }
            }
            let old_execution = execution
                .replace(token.clone())
                .filter(|old| old.generation() != token.generation());
            let old_application = app
                .replace(application.clone())
                .filter(|old| old.generation() != application.generation());
            (old_execution, old_application)
        };
        if let Some(old) = old_execution {
            old.revoke();
        }
        if let Some(old) = old_application {
            old.revoke();
        }
        Ok(())
    }

    pub(crate) fn adopt(&self, token: ExecutionToken) -> Result<(), crate::wallet::BrowserError> {
        self.adopt_with_check(token, || Ok(()))
    }

    /// The owning effect's original deadline/source gate follows the lock wait,
    /// before replacing any binding. Runs on the native effect worker.
    pub(crate) fn adopt_with_check(
        &self,
        token: ExecutionToken,
        current_effect: impl FnOnce() -> Result<(), crate::wallet::BrowserError>,
    ) -> Result<(), crate::wallet::BrowserError> {
        token.check()?;

        let old = {
            let mut current = self
                .0
                .lock()
                .map_err(|_| crate::wallet::BrowserError::internal("execution binding poisoned"))?;
            // The incoming owner may expire or be revoked while waiting for
            // this slot. Refuse it before displacing a still-current owner.
            token.check()?;
            current_effect()?;
            if let Some(existing) = current.as_ref() {
                if existing.generation() == token.generation() {
                    return existing.check().map_err(Into::into);
                }
                if existing.generation() > token.generation() {
                    return Err(ExecutionError::Canceled.into());
                }
            }
            current.replace(token)
        };
        if let Some(old) = old {
            old.revoke();
        }
        Ok(())
    }

    // Every holder of this slot only copies, replaces or revokes a token and never
    // waits while holding it, so a capture waits for the lock. Refusing a person's
    // command because a background turn was copying the token at that instant was P34.
    pub(crate) fn capture(&self) -> Result<ExecutionToken, crate::wallet::BrowserError> {
        let current = self
            .0
            .lock()
            .map_err(|_| crate::wallet::BrowserError::internal("execution binding poisoned"))?;
        let token = current
            .clone()
            .ok_or_else(|| crate::wallet::BrowserError::from(ExecutionError::Canceled))?;
        token.check()?;
        Ok(token)
    }

    pub(crate) fn revoke(&self) {
        // Retain the generation to reject later stale reattachment.
        let current = self.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(current) = current {
            current.revoke();
        }
    }
}

impl From<ExecutionError> for crate::wallet::BrowserError {
    fn from(error: ExecutionError) -> Self {
        Self::Execution {
            status: match error {
                ExecutionError::Canceled => BrowserExecutionStatus::Canceled,
                ExecutionError::Deadline => BrowserExecutionStatus::Deadline,
            },
            details: error.to_string(),
        }
    }
}
