//! Public queue input and independent completion retained on the original Member.
use super::proposer_queue::Input;
use super::*;
use crate::socket::hub::Authority;
use crate::elapsed::Deadline as NativeDeadline;
use std::task::Poll;

pub(crate) struct Recovery {
    history: [u8; 32],
    // Keep exact event bytes even when the transaction disposition is unknown.
    _input: Input,
    receipts: TallyIntakeReceipts,
}
impl Recovery {
    pub(crate) fn reconcile(&self, ledger: &Ledger) -> Result<(), LedgerError> {
        if ledger.history_identity() != self.history {
            return Err(LedgerError::ContextMismatch);
        }
        self.receipts.reconcile(ledger)
    }
    #[cfg(test)]
    pub(crate) fn event(&self) -> ([u8; 32], &[u8]) {
        (self._input.event, &self._input.body)
    }
}
pub(crate) struct Job {
    owner: Arc<Barriers>,
    history: [u8; 32],
    input: Option<Input>,
    expires: NativeDeadline,
    writer: Authority,
    retained: Option<TallyIntakeReceipts>,
    result: Option<Result<(), LedgerError>>,
}
impl Job {
    pub(crate) fn new(
        ledger: &Ledger,
        input: Input,
        expires: NativeDeadline,
        writer: Authority,
    ) -> Self {
        Self {
            owner: ledger.barriers.clone(),
            history: ledger.history_identity(),
            input: Some(input),
            expires,
            writer,
            retained: None,
            result: None,
        }
    }
    /// Scheduling only. The next turn must still inspect the durable outbox.
    pub(crate) fn following_fragment_payment(&self) -> Option<Txid> {
        self.input
            .as_ref()
            .filter(|input| input.has_following_fragment)
            .map(|input| input.artifact.txid)
    }
    pub(crate) fn deadline(&self) -> Option<NativeDeadline> {
        self.result.is_none().then_some(self.expires)
    }
    pub(crate) fn retain(&mut self, execution: &TallyIntakeExecution) -> Result<(), LedgerError> {
        if self.result.is_some()
            || self.retained.is_some()
            || execution.operation().scope().history() != self.history
        {
            return Err(LedgerError::ContextMismatch);
        }
        self.retained = Some(execution.receipts());
        Ok(())
    }
    pub(crate) fn refuse(&mut self, error: LedgerError) {
        if self.result.is_none() {
            if let Some(r) = &self.retained {
                r.stop();
            }
            self.result = Some(Err(error));
        }
    }
    pub(crate) fn take_recovery(&mut self) -> Option<Recovery> {
        if self.retained.as_ref().is_none_or(|r| r.accounted()) {
            return None;
        }
        Some(Recovery {
            history: self.history,
            _input: self.input.take()?,
            receipts: self.retained.take()?,
        })
    }
    #[cfg(test)]
    pub(crate) fn event(&self) -> ([u8; 32], &[u8]) {
        let i = self.input.as_ref().unwrap();
        (i.event, &i.body)
    }
    pub(crate) fn run(
        &mut self,
        ledger: &mut Ledger,
        mut execution: TallyIntakeExecution,
        admission: &dyn TallyStorageAdmission,
    ) {
        if self.result.is_some() {
            return;
        }
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if !Arc::ptr_eq(&self.owner, &ledger.barriers)
                || ledger.history_identity() != self.history
                || self
                    .retained
                    .as_ref()
                    .is_none_or(|r| !r.same_execution(&execution.receipts()))
            {
                return Err(LedgerError::ContextMismatch);
            }
            struct Current<'a> {
                inner: &'a dyn TallyStorageAdmission,
                writer: &'a Authority,
                expires: NativeDeadline,
            }
            impl TallyStorageAdmission for Current<'_> {
                fn invoke(&self, work: &mut dyn FnMut()) -> Result<(), LedgerError> {
                    let mut result = Err(LedgerError::ContextMismatch);
                    self.inner.invoke(&mut || {
                        let writer_current = self.writer.is_current();
                        if !writer_current || self.expires.remaining().is_err() {
                            #[cfg(debug_assertions)]
                            if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                                let reason = if writer_current { "deadline" } else { "writer" };
                                eprintln!(
                                    "Tally proposer queue refused: stage=admission reason={reason}"
                                );
                            }
                            result = Err(LedgerError::StaleProposal);
                            return;
                        }
                        work();
                        result = Ok(());
                    })?;
                    result
                }
            }
            let live = Current {
                inner: admission,
                writer: &self.writer,
                expires: self.expires,
            };
            execution.run_proposer(
                ledger,
                self.input
                    .as_ref()
                    .ok_or(LedgerError::ContextMismatch)?
                    .clone(),
                &live,
            )
        }));
        match result {
            Ok(r) => self.result = Some(r),
            Err(p) => {
                ledger.require_reopen();
                self.result = Some(Err(LedgerError::ReopenRequired));
                std::panic::resume_unwind(p);
            }
        }
    }
    pub(crate) fn poll(&self) -> Poll<Result<(), LedgerError>> {
        self.result.map_or(Poll::Pending, Poll::Ready)
    }
}
