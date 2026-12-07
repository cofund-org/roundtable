//! Native command-record CAS and durability, under the already-owned journal
//! lease. No new schema/revision and no additional store owner are introduced.
use super::*;
use roundtable::elapsed::Deadline as NativeDeadline;
use roundtable::runtime::{
    identity::{command_record_digest, RecordKey},
    records::{PendingRecord, RecordReceipt},
};

pub(in crate::wallet::session) struct Change {
    pub(in crate::wallet::session) name: String,
    pub(in crate::wallet::session) expected: Option<[u8; 32]>,
    pub(in crate::wallet::session) payload: Zeroizing<Vec<u8>>,
}
pub(super) fn uncertain() -> BrowserError {
    BrowserError::Execution {
        status: crate::wallet::BrowserExecutionStatus::NeedsReconcile,
        details: "command record completion requires reopening the original store".into(),
    }
}
fn expired() -> BrowserError {
    BrowserError::Execution {
        status: crate::wallet::BrowserExecutionStatus::Deadline,
        details: "command record original deadline expired".into(),
    }
}
impl Opening {
    /// One marker effect, on the existing preparation completion worker (or
    /// synchronous compatibility path). The caller retains the original Member.
    /// The original command deadline is never extended by this boundary.
    pub(in crate::wallet::session) fn write_marker(
        &mut self,
        token: &ExecutionToken,
        operation: [u8; 32],
        deadline: Option<NativeDeadline>,
        change: Change,
    ) -> Result<(), BrowserError> {
        token.check()?;
        self.ready()?.require_certain()?;
        if change.name.len() > 128 || change.payload.len() > decision_store::MAX_RECORD_PLAINTEXT {
            return Err(invalid("command record exceeds its bound"));
        }
        // Production commands carry the deadline captured at command entry.
        // Legacy internal callers without one get one local marker attempt;
        // no yield/retry renews this budget.
        let deadline = match deadline.or_else(|| token.deadline()) {
            Some(deadline) => deadline,
            None => NativeDeadline::after(Duration::from_secs(10)).map_err(|_| uncertain())?,
        };
        let deadline = token.deadline().map_or(deadline, |d| d.intersect(deadline));
        let mut clock = NativeClock::new().map_err(|_| uncertain())?;
        let key = RecordKey::new(
            OperationKey::new(
                self.scope,
                token.portable_owner()?,
                OperationId::from_id(operation).map_err(|_| uncertain())?,
            ),
            EffectPhase::FIRST.next().map_err(|_| uncertain())?,
            change.name.as_bytes(),
            change.expected,
            &change.payload,
        );
        let pending =
            PendingRecord::offered(key, clock.deadline_at(deadline).map_err(|_| expired())?);
        self.apply_record(token, &mut clock, pending, change)
    }

    pub(super) fn apply_record(
        &mut self,
        token: &ExecutionToken,
        clock: &mut NativeClock,
        mut pending: PendingRecord,
        change: Change,
    ) -> Result<(), BrowserError> {
        token.check()?;
        self.ready()?.require_certain()?;
        if change.name.len() > 128 || change.payload.len() > decision_store::MAX_RECORD_PLAINTEXT {
            return Err(invalid("command record exceeds its bound"));
        }
        let key = pending.key();
        let owner = token.portable_owner()?;
        if key.operation().scope() != self.scope
            || key.operation().owner() != owner
            || key
                != RecordKey::new(
                    key.operation(),
                    key.phase(),
                    change.name.as_bytes(),
                    change.expected,
                    &change.payload,
                )
        {
            return Err(uncertain());
        }

        let store = self.store.as_ref().ok_or_else(uncertain)?;
        let observed = if store.exists(&change.name)? {
            Some(command_record_digest(&store.read(&change.name)?))
        } else {
            None
        };
        if observed != key.expected() {
            pending.stop();
            return Err(BrowserError::Execution {
                status: crate::wallet::BrowserExecutionStatus::NeedsReconcile,
                details: "command record changed before its write".into(),
            });
        }
        let _invocation = token.begin()?;
        pending
            .invoke(owner, clock.sample().map_err(|_| uncertain())?.monotonic)
            .map_err(|_| expired())?;
        // Store the duty before touching the filesystem. If the worker unwinds,
        // the holder remains poisoned; no caller can interpret this as absence.
        self.record = Some(pending);

        let result = self.store.as_mut().ok_or_else(uncertain)?.write(
            &change.name,
            &change.payload,
            change.expected.is_some(),
        );
        if let Err(error) = result {
            self.record
                .as_mut()
                .expect("invoked record")
                .indeterminate()
                .map_err(|_| uncertain())?;
            return Err(error);
        }
        // DecisionStore returned only after temporary fsync, rename and parent
        // directory fsync. This receipt describes those exact plaintext bytes.
        let receipt = RecordReceipt {
            key,
            payload: command_record_digest(&change.payload),
        };
        self.record
            .as_mut()
            .expect("invoked record")
            .committed(receipt)
            .map_err(|_| uncertain())?;
        let mut completed = self.record.take().expect("completed record");

        // Completion is accounted even when foreground authority has expired.
        // Returning the receipt cannot start dependent work for a new owner.
        if let Err(error) = token.check() {
            completed.stop();
            return Err(error.into());
        }
        if !completed.can_continue(
            key.operation().owner(),
            clock.sample().map_err(|_| uncertain())?.monotonic,
        ) {
            return Err(expired());
        }
        Ok(())
    }
}
