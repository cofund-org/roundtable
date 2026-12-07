//! One retained native job may advance one original private component through
//! local phases. Each core call still executes at most one phase. The Member
//! owns invoked completion independently of this job, including after refusal.
use super::*;
use roundtable::elapsed::Deadline as NativeDeadline;
use std::task::Poll;

pub(super) const SLICE: Duration = Duration::from_millis(50);

pub(super) struct Turn<'a> {
    now: u64,
    started: Instant,
    end: NativeDeadline,
    slice_end: Instant,
    owner: &'a ExecutionToken,
    operation: &'a ExecutionToken,
    admission: &'a Admission,
}
impl<'a> Turn<'a> {
    pub(super) fn new(
        now: u64,
        started: Instant,
        end: NativeDeadline,
        owner: &'a ExecutionToken,
        operation: &'a ExecutionToken,
        admission: &'a Admission,
    ) -> Self {
        Self {
            now,
            started,
            end,
            slice_end: started + SLICE,
            owner,
            operation,
            admission,
        }
    }
    pub(super) fn check(&self) -> Result<(), BrowserError> {
        self.owner.check()?;
        self.operation.check()?;
        self.admission.check()?;
        if self.end.remaining().is_err() {
            return Err(crate::wallet::network_runtime::ExecutionError::Deadline.into());
        }
        Ok(())
    }
    fn time(&self) -> u64 {
        self.now.saturating_add(self.started.elapsed().as_secs())
    }
}

impl Context {
    /// A retained stage waits without taking an ordinary worker slot. This
    /// only polls completion metadata/channels; receipt adoption still runs
    /// on its original worker. Cancellation is checked by the owning job.
    pub(in crate::wallet::session) fn signing_resume_available(
        &self,
    ) -> Result<bool, BrowserError> {
        let mut state = match self.try_state("signing completion owner is busy") {
            Err(BrowserError::Execution {
                status: crate::wallet::BrowserExecutionStatus::Deferred,
                ..
            }) => return Ok(false),
            result => result?,
        };
        if state.tally_storage.worker_running() {
            return Ok(false);
        }
        Ok(state.member.tally_storage_completion_ready() != Some(false))
    }

    pub(super) fn continue_signing_component<'a>(
        &'a self,
        mut state: MutexGuard<'a, SessionState>,
        turn: &Turn<'_>,
        resume: SigningWork,
    ) -> Result<SigningStep, BrowserError> {
        // Capture once. A public/reservation phase has no private component and
        // retains its single-phase behavior; it cannot acquire a batch here.
        let original = resume.or_else(|| state.member.tally_signing_component());
        // A resumed stage already owns unfinished local progress. Starting a
        // fresh phase without producing completion cannot manufacture a retry.
        let mut continuation = resume;
        loop {
            turn.check()?;
            if Instant::now() >= turn.slice_end || !state.signing_continuation_ready() {
                break;
            }
            continuation = None;
            let now = turn.time();
            state.execution_now = now;
            let evidence = state.evidence.clone();
            let progress = state
                .member
                .continue_tally_signing_until(&evidence, now, turn.end);
            // A handled turn is not proof of progress (e.g. a full read pool).
            // Wait only for a real completion queued by this private phase.
            let follow = original.is_some()
                && matches!(progress, Ok(true))
                && state.member.tally_storage_completion_ready().is_some();
            state.capture_tally_storage(turn.operation);
            let ready = state.poll_tally_worker(&self.inner)?;
            match progress {
                Err(roundtable::table::member::SpendError::Store(error))
                    if error != roundtable::store::LedgerError::Capacity =>
                {
                    return Err(core_error(error));
                }
                Err(_) | Ok(true) => state.revision = state.revision.saturating_add(1),
                Ok(false) => {}
            }
            if !follow {
                break;
            }
            continuation = original;
            if !ready || state.protocol_storage_pending() {
                match self.wait_signing_completion(state, turn)? {
                    Poll::Ready((settled, ready)) => {
                        state = settled;
                        if !ready {
                            break;
                        }
                    }
                    Poll::Pending => {
                        // Only a busy Member lock yields here. The already-
                        // captured component and its original request survive;
                        // storage/chain errors are never converted into work.
                        turn.check()?;
                        return Ok(stages::Next::Work(original));
                    }
                }
            }
            // Adoption can advance the ordinal, close the act, revoke the
            // original or lose chain freshness. None grants another component.
            if state.member.tally_signing_component() != original {
                continuation = None;
                break;
            }
        }
        turn.check()?;
        if continuation.is_some()
            && (state.protocol_storage_pending()
                || state.member.tally_signing_component() == continuation)
        {
            // The outer job retains the same component, tokens and absolute
            // deadline. The next dispatch gets a fresh work slice, not authority.
            return Ok(stages::Next::Work(continuation));
        }
        state.snapshot().map(stages::Next::Output)
    }

    /// A busy Member yields a local slice without ending its retained job.
    /// Check original revocation/expiry on every attempt and before yielding;
    /// neither Pending nor a lock acquisition grants private permission.
    pub(super) fn signing_state(
        &self,
        turn: &Turn<'_>,
    ) -> Result<Poll<MutexGuard<'_, SessionState>>, BrowserError> {
        loop {
            turn.check()?;
            match self.try_state("signing completion owner is busy") {
                Err(BrowserError::Execution {
                    status: crate::wallet::BrowserExecutionStatus::Deferred,
                    ..
                }) => {
                    if Instant::now() >= turn.slice_end {
                        turn.check()?;
                        return Ok(Poll::Pending);
                    }
                    if crate::wallet::wait::pause(
                        Duration::from_millis(1)
                            .min(turn.slice_end.saturating_duration_since(Instant::now())),
                    )
                    .is_err()
                    {
                        turn.check()?;
                        return Ok(Poll::Pending);
                    }
                }
                result => {
                    turn.check()?;
                    return result.map(Poll::Ready);
                }
            }
        }
    }

    pub(super) fn wait_signing_completion<'a>(
        &'a self,
        mut state: MutexGuard<'a, SessionState>,
        turn: &Turn<'_>,
    ) -> Result<Poll<(MutexGuard<'a, SessionState>, bool)>, BrowserError> {
        loop {
            turn.check()?;
            if Instant::now() >= turn.slice_end {
                return Ok(Poll::Ready((state, false)));
            }
            if state.poll_storage_completion(&self.inner)? {
                return Ok(Poll::Ready((state, true)));
            }
            // The adoption worker needs this same lock. Preserve ownership of
            // its receipt while allowing it to run; never recapture admission.
            drop(state);
            crate::wallet::wait::again(
                Duration::from_millis(1)
                    .min(turn.slice_end.saturating_duration_since(Instant::now())),
            );
            turn.check()?;
            state = match self.signing_state(turn)? {
                Poll::Ready(state) => state,
                Poll::Pending => return Ok(Poll::Pending),
            };
            turn.check()?;
            state.execution_now = turn.time();
        }
    }
}
