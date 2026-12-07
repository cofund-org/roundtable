//! Public durable facts around one-use private admission; no restored permits.
use super::*;
use crate::{
    motion::{
        signing_context::{Checked, VerifiedTallyComponent},
        tally_codec::Id,
    },
    socket::seams::RelayLink,
    store::{
        proposal_journal::Record as Journal,
        tally_private::{Record, State},
    },
    table::tally_exchange::Confirmation,
};

/// Owned completion of one exact Entering append. This is not signing
/// permission: the caller must still recheck live authority and chain evidence.
/// It cannot be cloned, serialized, reconstructed from a restored journal or
/// applied to another opening of the same history.
pub(crate) struct TallyEntered {
    owner: Arc<Barriers>,
    history: Id,
    act: Id,
    ordinal: u8,
}
impl TallyEntered {
    pub(crate) fn matches(&self, ledger: &Ledger, act: Id, ordinal: u8) -> bool {
        Arc::ptr_eq(&self.owner, &ledger.barriers)
            && self.history == ledger.history_identity()
            && self.act == act
            && self.ordinal == ordinal
    }
}

/// Exact post-save state, produced by the original receipt's successful fold.
/// This move-only value updates a continuation; it is not a reusable protocol
/// read or signing permit. A later component must run all normal live gates.
pub(crate) struct TallySaved {
    owner: Arc<Barriers>,
    history: Id,
    act: Id,
    ordinal: u8,
    sequence: u64,
    head: Id,
    barriers: u64,
    state: State,
}
impl TallySaved {
    /// Only the same in-memory owner at the same adopted revision may consume
    /// this result. No journal stat, SQL query or independently opened reader
    /// is needed to adopt facts we just folded from the owned durable receipt.
    pub(crate) fn into_state(
        self,
        ledger: &Ledger,
        act: Id,
        ordinal: u8,
    ) -> Result<State, LedgerError> {
        ledger.ensure_usable()?;
        if !Arc::ptr_eq(&self.owner, &ledger.barriers)
            || self.history != ledger.history_identity()
            || self.act != act
            || self.ordinal != ordinal
            || self.barriers != ledger.barriers.count()
        {
            return Err(LedgerError::StaleProposal);
        }
        let cached = ledger.journal_index.borrow();
        let index = cached.as_ref().ok_or(LedgerError::ReopenRequired)?;
        if self.sequence != index.next_sequence || self.head != index.head {
            return Err(LedgerError::StaleProposal);
        }
        Ok(self.state)
    }
}
impl Ledger {
    #[cfg(any(test, feature = "test-support"))]
    fn tally_private_cut(&self, id: Id, cut: crate::table::cut::Cut) {
        // Use the receipt's already-folded public plan, without another SQL or
        // custody read at the private boundary. The binding cannot be supplied
        // by an integration test or changed by public-result cleanup later.
        let cached = self.journal_index.borrow();
        let plan = &cached
            .as_ref()
            .expect("adopted journal index")
            .fixed_acts
            .acts
            .get(&id)
            .expect("adopted private act")
            .plan;
        cut.tally_reached(plan.author, plan.manifest);
    }
    /// Adversarial restored-record fixture only. Production requires the read
    /// handed off by the completed original whole-vector reconciliation.
    #[cfg(test)]
    pub(crate) fn tally_bind_private(
        &mut self,
        checked: &Checked,
        author: u8,
        groups: &[u32],
        evidence: &[u8],
        state: State,
    ) -> Result<crate::store::fixed_acts::Act, LedgerError> {
        let id = checked
            .plan(author, groups)
            .map_err(|_| LedgerError::ContextMismatch)?
            .id()
            .map_err(|_| LedgerError::ContextMismatch)?;
        let read = self.protocol_read(|_| Ok(()))?;
        let mut flight = self.prepare_tally_bind_private(
            checked,
            author,
            groups,
            evidence,
            state,
            read,
            journal_worker::Reservation::new()?,
        )?;
        loop {
            match flight.poll(self) {
                std::task::Poll::Pending => std::thread::sleep(std::time::Duration::from_millis(1)),
                std::task::Poll::Ready(result) => {
                    result?;
                    return self.fixed_act(id);
                }
            }
        }
    }
    #[expect(
        clippy::too_many_arguments,
        reason = "Keep original checked plan, evidence, private state, revision read and reserved completion lane explicit."
    )]
    pub(crate) fn prepare_tally_bind_private(
        &mut self,
        checked: &Checked,
        author: u8,
        groups: &[u32],
        evidence: &[u8],
        state: State,
        read: ProtocolRead<()>,
        lane: journal_worker::Reservation,
    ) -> Result<TallyPrivateAppend, LedgerError> {
        let plan = checked
            .plan(author, groups)
            .map_err(|_| LedgerError::ContextMismatch)?;
        if checked.manifest().version().ok() != Some(2)
            || !state.valid(&plan)
            || checked
                .tally_components(&plan, &state.bindings)
                .map_err(|_| LedgerError::ContextMismatch)?
                != state.components
        {
            return Err(LedgerError::ContextMismatch);
        }
        let id = plan.id().map_err(|_| LedgerError::ContextMismatch)?;
        // Preparation and its authenticated delivery duty must already be
        // durable. Never drain the public preparation pipeline inside binding.
        let input = fixed_act_preparation::Input::capture(checked, author, groups, evidence)?;
        let act = input.existing(self)?.ok_or(LedgerError::ContextMismatch)?;
        if act.tally.is_some() || act.result.is_some() {
            return Err(LedgerError::ContextMismatch);
        }
        if self.tally_policy()?.is_some() && !self.tally_dependency_ready(id)? {
            return Err(LedgerError::Capacity);
        }
        let record = Record::Bound {
            act: id,
            state: Box::new(state),
        };
        read.current(self)?;
        let append = self.prepare_tally_private_record(record.clone())?;
        Ok(TallyPrivateAppend::new(
            self,
            read,
            record,
            lane.dispatch(append),
        ))
    }
    pub(crate) fn prepare_tally_confirm_private<L: RelayLink>(
        &mut self,
        plan: &crate::motion::sign_protocol::Plan,
        expected: &State,
        proof: &Confirmation<L>,
        lane: journal_worker::Reservation,
    ) -> Result<TallyPrivateAppend, LedgerError> {
        let read = self.protocol_read(|_| Ok(()))?;
        let id = plan.id().map_err(|_| LedgerError::ContextMismatch)?;
        let c = proof
            .check(self)
            .map_err(|_| LedgerError::ContextMismatch)?;
        let event = proof
            .event(self)
            .map_err(|_| LedgerError::ContextMismatch)?;
        let a = self.fixed_act(id)?;
        let state = a.tally.ok_or(LedgerError::ContextMismatch)?;
        if &a.plan != plan
            || &state != expected
            || a.result.is_some()
            || c.policy != state.policy
            || c.owner != state.owner
            || c.context != a.plan.manifest
            || c.plan != id
            || c.runtime != state.runtime
            || c.attempt != state.attempt
        {
            return Err(LedgerError::ContextMismatch);
        }
        let record = Record::Confirmed { act: id, event };
        read.current(self)?;
        let append = self.prepare_tally_private_record(record.clone())?;
        Ok(TallyPrivateAppend::new(
            self,
            read,
            record,
            lane.dispatch(append),
        ))
    }
    pub(crate) fn prepare_tally_enter_private<L: RelayLink>(
        &mut self,
        id: Id,
        ordinal: u8,
        proof: &Confirmation<L>,
    ) -> Result<JournalAppend, LedgerError> {
        let event = proof
            .event(self)
            .map_err(|_| LedgerError::ContextMismatch)?;
        let state = self
            .fixed_act(id)?
            .tally
            .ok_or(LedgerError::ContextMismatch)?;
        if state.confirmed != Some(event) {
            return Err(LedgerError::ContextMismatch);
        }
        self.prepare_tally_private_record(Record::Entering { act: id, ordinal })
    }
    pub(crate) fn complete_tally_enter_private(
        &mut self,
        id: Id,
        ordinal: u8,
        receipt: JournalReceipt,
    ) -> Result<TallyEntered, LedgerError> {
        if !receipt.is_tally_private(&Record::Entering { act: id, ordinal }) {
            return Err(LedgerError::ContextMismatch);
        }
        self.complete_journal_append(receipt)?;
        #[cfg(any(test, feature = "test-support"))]
        self.tally_private_cut(id, crate::table::cut::Cut::TallyPrivateEntered);
        Ok(TallyEntered {
            owner: self.barriers.clone(),
            history: self.history_identity(),
            act: id,
            ordinal,
        })
    }
    pub(crate) fn prepare_tally_save_private(
        &mut self,
        result: &VerifiedTallyComponent,
    ) -> Result<JournalAppend, LedgerError> {
        let state = self
            .fixed_act(result.act())?
            .tally
            .ok_or(LedgerError::ContextMismatch)?;
        if state.components.get(result.ordinal() as usize) != Some(&result.component()) {
            return Err(LedgerError::ContextMismatch);
        }
        self.prepare_tally_private_record(Record::Saved {
            act: result.act(),
            ordinal: result.ordinal(),
            partial: result.partial(),
        })
    }
    pub(crate) fn complete_tally_save_private(
        &mut self,
        result: &VerifiedTallyComponent,
        receipt: JournalReceipt,
    ) -> Result<TallySaved, LedgerError> {
        if !receipt.is_tally_private(&Record::Saved {
            act: result.act(),
            ordinal: result.ordinal(),
            partial: result.partial(),
        }) {
            return Err(LedgerError::ContextMismatch);
        }
        self.complete_journal_append(receipt)?;
        #[cfg(any(test, feature = "test-support"))]
        self.tally_private_cut(result.act(), crate::table::cut::Cut::TallyPrivateSaved);
        let cached = self.journal_index.borrow();
        let index = cached.as_ref().ok_or(LedgerError::ReopenRequired)?;
        let state = index
            .fixed_acts
            .acts
            .get(&result.act())
            .and_then(|act| act.tally.as_ref())
            .ok_or(LedgerError::ReopenRequired)?;
        if state.saved.get(usize::from(result.ordinal())) != Some(&result.partial()) {
            return Err(LedgerError::ReopenRequired);
        }
        Ok(TallySaved {
            owner: self.barriers.clone(),
            history: self.history_identity(),
            act: result.act(),
            ordinal: result.ordinal(),
            sequence: index.next_sequence,
            head: index.head,
            barriers: self.barriers.count(),
            state: state.clone(),
        })
    }
    fn prepare_tally_private_record(
        &mut self,
        record: Record,
    ) -> Result<JournalAppend, LedgerError> {
        self.check_durable()?;
        let record = Journal::TallyPrivate(record);
        self.reserve_journal_records(std::slice::from_ref(&record))?;
        match self.prepare_journal_append(&record.encode().ok_or(LedgerError::Capacity)?) {
            Ok(append) => Ok(append),
            Err(_) => {
                self.require_reopen();
                Err(LedgerError::ReopenRequired)
            }
        }
    }
}
