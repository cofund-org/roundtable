//! One queue projection inside the already-admitted original receive worker.
use super::*;
use crate::runtime::identity::ProjectionKey;
impl TallyIntakeExecution {
    pub(crate) fn run_notice(
        &mut self,
        ledger: &mut Ledger,
        header: [u8; 32],
        rows: &[OutboxRow<'_>],
        admission: &dyn TallyStorageAdmission,
        publish: impl FnOnce(Vec<([u8; 32], Vec<u8>)>),
    ) -> Result<(), LedgerError> {
        self.now()?;
        self.projection_capacity()?;
        let mut prepared = None;
        admission.invoke(&mut || {
            prepared = Some(
                self.now()
                    .and_then(|_| ledger.prepare_tally_notice_queue(header, rows)),
            );
        })?;
        let work = prepared.ok_or(LedgerError::ContextMismatch)??;
        let outgoing = work.outgoing(ledger)?;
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
                ProjectionOutcome::NotInvoked(error)
                | ProjectionOutcome::Aborted(error)
                | ProjectionOutcome::Indeterminate(error),
            ) => return Err(error),
            _ => return Err(LedgerError::ReopenRequired),
        }
        #[cfg(any(test, feature = "test-support"))]
        crate::table::cut::Cut::TallyNoticeQueued.reached();
        // The exact durable rows are already recorded independently. Publication
        // is a separate live step, under fresh native admission and the original
        // clock/deadline. A late result leaves the outbox for ordinary recovery.
        let mut publish = Some(publish);
        let mut outgoing = Some(outgoing);
        let mut result = Err(LedgerError::ContextMismatch);
        admission.invoke(&mut || {
            result = self.now().and_then(|now| {
                if !flight.can_continue(self.operation.owner(), now) {
                    #[cfg(test)]
                    Self::test_trace_refusal("notice_continuation_stopped");
                    return Err(LedgerError::StaleProposal);
                }
                publish.take().expect("admission callback invoked once")(
                    outgoing.take().expect("one exact outgoing set"),
                );
                Ok(())
            });
        })?;
        result
    }
}
