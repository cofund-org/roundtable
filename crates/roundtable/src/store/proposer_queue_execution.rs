//! One exact proposer transaction on the original admitted native worker.
use super::*;
use crate::runtime::identity::ProjectionKey;
impl TallyIntakeExecution {
    pub(crate) fn run_proposer(
        &mut self,
        ledger: &mut Ledger,
        input: super::super::proposer_queue::Input,
        admission: &dyn TallyStorageAdmission,
    ) -> Result<(), LedgerError> {
        self.now()?;
        self.projection_capacity()?;
        let mut input = Some(input);
        let mut prepared = None;
        admission.invoke(&mut || {
            prepared =
                Some(self.now().and_then(|_| {
                    ledger.prepare_proposer_queue(input.take().expect("admitted once"))
                }));
        })?;
        let work = prepared.ok_or(LedgerError::ContextMismatch)??;
        let key = ProjectionKey::new(self.operation, self.phase, work.plan(ledger)?);
        let (task, flight) = work.bind(ledger, key, self.deadline)?;
        let flight = self.invoke_projection(task, flight, ledger, admission)?;
        let completed = match flight.poll() {
            Poll::Ready(c) => c,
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
        #[cfg(any(test, feature = "test-support"))]
        crate::table::cut::Cut::FixedProposerFragmentQueued.reached();
        // Account the completed storage fact even after stop. No send or live
        // continuation occurs here; each later fragment needs its own turn.
        Ok(())
    }
}
