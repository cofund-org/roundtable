//! One bounded negative-state projection in the original receive execution.
use super::*;
use crate::runtime::identity::ProjectionKey;
use roundtable_core::store::tally_projection::NoticeCleanupScope;
impl TallyIntakeExecution {
    pub(crate) fn run_notice_cleanup(
        &mut self,
        ledger: &mut Ledger,
        target: NoticeCleanupScope,
        admission: &dyn TallyStorageAdmission,
    ) -> Result<(), LedgerError> {
        self.now()?;
        self.projection_capacity()?;
        let mut prepared = None;
        admission.invoke(&mut || {
            prepared = Some(
                self.now()
                    .and_then(|_| ledger.prepare_tally_notice_cleanup(target)),
            );
        })?;
        let work = prepared.ok_or(LedgerError::ContextMismatch)??;
        let key = ProjectionKey::new(self.operation, self.phase, work.plan(ledger)?);
        let (task, flight) = work.bind(ledger, key, self.deadline)?;
        let flight = self.invoke_projection(task, flight, ledger, admission)?;
        let completed = match flight.poll() {
            Poll::Ready(completed) => completed,
            Poll::Pending => return Err(LedgerError::Pending),
        };
        match completed.outcome {
            Some(ProjectionOutcome::Fact(fact))
                if fact.plan() == key.plan()
                    && matches!(completed.state, State::Committed | State::Unchanged) => {}
            Some(
                ProjectionOutcome::NotInvoked(e)
                | ProjectionOutcome::Aborted(e)
                | ProjectionOutcome::Indeterminate(e),
            ) => return Err(e),
            _ => return Err(LedgerError::ReopenRequired),
        }
        // Accounting remains retained after stop/expiry. Even negative work
        // cannot restore permission for later supply/signing in this turn.
        let mut result = Err(LedgerError::ContextMismatch);
        admission.invoke(&mut || {
            result = self.now().and_then(|now| {
                if flight.can_continue(self.operation.owner(), now) {
                    Ok(())
                } else {
                    #[cfg(test)]
                    Self::test_trace_refusal("notice_cleanup_continuation_stopped");
                    Err(LedgerError::StaleProposal)
                }
            });
        })?;
        result
    }
}
