//! Strict private entry for Tally. Public result recovery has no secret input.
use super::{
    fixed_signing,
    nonce_marker::NonceMarker,
    nonce_windows,
    tally_chain::View,
    tally_exchange::{Confirmation, Exchange},
    tally_supply::Owner,
};
use crate::{
    motion::{
        sign_protocol::{ManifestOffer, Plan},
        signing_context::{self, Checked, Preprocessor, VerifiedTallyComponent},
        tally_checkpoint::{Checkpoint, Delta},
        tally_codec::Id,
        tally_nonce::Header,
        tally_policy::Policy,
    },
    socket::seams::RelayLink,
    store::{
        fixed_acts::Act,
        nonce_domain,
        nonce_windows::Claim,
        orderings::{
            journal_worker, JournalAppend, JournalReceipt, Ledger, LedgerError, TallyEntered,
            TallySaved,
        },
        tally_private::{Binding, State},
    },
};
use std::{sync::Arc, task::Poll, time::Duration};
#[path = "tally_approval_check.rs"]
mod approval_check;
pub(crate) use approval_check::Inspection;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Error {
    Binding,
    Closed,
    Consumed,
    Chain,
    Store(LedgerError),
    Window(nonce_windows::Error),
    Authority(fixed_signing::Error),
    Crypto,
}
impl From<LedgerError> for Error {
    fn from(e: LedgerError) -> Self {
        Self::Store(e)
    }
}
impl From<nonce_windows::Error> for Error {
    fn from(e: nonce_windows::Error) -> Self {
        Self::Window(e)
    }
}
impl From<fixed_signing::Error> for Error {
    fn from(e: fixed_signing::Error) -> Self {
        Self::Authority(e)
    }
}
pub(crate) struct Request<'a> {
    pub checked: &'a Checked,
    pub groups: &'a [u32],
    pub evidence: &'a [u8],
    pub view: &'a View,
}
pub(crate) struct Signer<'a, 'b> {
    pub source: &'a Preprocessor<'b>,
    pub domain: &'a nonce_domain::Secret,
}
/// Created only after all exact native claims stand in this live attempt.
pub(crate) struct Reserved {
    plan: Plan,
    state: State,
    history: Id,
    policy: Policy,
}
pub(crate) struct Private<L> {
    reserved: Reserved,
    proof: Confirmation<L>,
    cursor: u8,
    episode: Arc<()>,
    phase: Phase,
    // Public bytes retained after a failed/unknown save. They never authorize
    // another scalar call; explicit store reconciliation is the only exit.
    unsaved: Option<PublicSave>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Ready,
    EnterPending,
    Entered,
    Computed,
    SavePending,
    Stopped,
}

/// Single-use continuations around the storage/compute boundaries. Neither
/// carries custody or grants authority for a later component. Production retains
/// and polls these continuations; synchronous drivers exist only in unit tests.
#[must_use = "retain this exact durable entry; dropping it cannot make the component reusable"]
pub(crate) struct Entered {
    episode: Arc<()>,
    receipt: TallyEntered,
}
#[must_use = "retain the computed public result through saving or explicit reconciliation"]
pub(crate) struct Computed {
    entered: Entered,
    result: VerifiedTallyComponent,
}

/// Native storage effects contain public facts only. Sending one to a worker
/// cannot execute a scalar operation or recreate a live signing permit.
#[must_use = "retain the entering write through delivery or explicit reopen"]
pub(crate) struct EnterPending {
    episode: Arc<()>,
    act: Id,
    ordinal: u8,
    append: JournalAppend,
}
#[must_use = "deliver this exact entering outcome to its original operation"]
pub(crate) struct EnterWritten {
    episode: Arc<()>,
    act: Id,
    ordinal: u8,
    receipt: Result<JournalReceipt, LedgerError>,
}
impl EnterPending {
    pub(crate) fn dispatch(self, lane: journal_worker::Reservation) -> EnterFlight {
        EnterFlight {
            episode: self.episode,
            act: self.act,
            ordinal: self.ordinal,
            pending: lane.dispatch(self.append),
        }
    }

    #[cfg(test)]
    pub(crate) fn write(self) -> EnterWritten {
        EnterWritten {
            episode: self.episode,
            act: self.act,
            ordinal: self.ordinal,
            receipt: self.append.write(),
        }
    }
}

/// Completion can be delivered even if the live Private has been retired.
/// Only that original Private can subsequently consume this entry for compute.
impl EnterWritten {
    pub(crate) fn complete(self, ledger: &mut Ledger) -> Result<Entered, Error> {
        let receipt = ledger.complete_tally_enter_private(self.act, self.ordinal, self.receipt?)?;
        Ok(Entered {
            episode: self.episode,
            receipt,
        })
    }
}

pub(crate) struct EnterFlight {
    episode: Arc<()>,
    act: Id,
    ordinal: u8,
    pending: journal_worker::Pending,
}
impl EnterFlight {
    pub(crate) fn ready(&mut self) -> bool {
        self.pending.ready()
    }
    pub(crate) fn poll(
        &mut self,
    ) -> Poll<Result<(EnterWritten, journal_worker::Reservation), Error>> {
        self.pending.poll().map(|outcome| {
            let outcome = outcome?;
            Ok((
                EnterWritten {
                    episode: self.episode.clone(),
                    act: self.act,
                    ordinal: self.ordinal,
                    receipt: outcome.receipt,
                },
                outcome.lane,
            ))
        })
    }
    #[cfg(test)]
    fn wait(mut self) -> Result<(EnterWritten, journal_worker::Reservation), Error> {
        loop {
            match self.poll() {
                Poll::Ready(result) => return result,
                Poll::Pending => std::thread::sleep(Duration::from_millis(1)),
            }
        }
    }
}
/// Public completion ownership is independent of Private and its live relay
/// proof. It may survive dropping that signer, but can never resume private work.
#[must_use = "retain the verified public result until saving or reconciliation completes"]
pub(crate) struct PublicSave {
    computed: Computed,
    history: Id,
    plan: Plan,
}
#[must_use = "retain the verified public result through saving or reconciliation"]
pub(crate) struct SavePending {
    public: PublicSave,
    append: JournalAppend,
}
#[must_use = "deliver the save outcome, including its public bytes on failure"]
pub(crate) struct SaveWritten {
    public: PublicSave,
    receipt: Result<JournalReceipt, LedgerError>,
}
#[must_use = "retain this public completion for explicit reconciliation"]
pub(crate) struct SaveIncomplete {
    pub(crate) public: PublicSave,
    pub(crate) error: Error,
}
#[must_use = "deliver or recover this exact durable public completion"]
pub(crate) struct Saved {
    public: PublicSave,
    adopted: TallySaved,
}
impl SavePending {
    pub(crate) fn dispatch(self, lane: journal_worker::Reservation) -> SaveFlight {
        SaveFlight {
            public: Some(self.public),
            pending: lane.dispatch(self.append),
        }
    }

    #[cfg(test)]
    pub(crate) fn write(self) -> SaveWritten {
        SaveWritten {
            public: self.public,
            receipt: self.append.write(),
        }
    }
}

/// The public result stays with the completion owner. The I/O worker receives
/// only the append: even worker failure cannot drop these exact public bytes.
pub(crate) struct SaveFlight {
    public: Option<PublicSave>,
    pending: journal_worker::Pending,
}
impl SaveFlight {
    pub(crate) fn take_incomplete(&mut self) -> Option<SaveIncomplete> {
        self.public.take().map(|public| SaveIncomplete {
            public,
            error: LedgerError::ReopenRequired.into(),
        })
    }
    pub(crate) fn ready(&mut self) -> bool {
        self.pending.ready()
    }
    pub(crate) fn poll(
        &mut self,
    ) -> Poll<Result<(SaveWritten, journal_worker::Reservation), Error>> {
        self.pending.poll().map(|outcome| {
            let outcome = outcome?;
            let public = self.public.take().ok_or(Error::Binding)?;
            Ok((
                SaveWritten {
                    public,
                    receipt: outcome.receipt,
                },
                outcome.lane,
            ))
        })
    }
    #[cfg(test)]
    fn wait(mut self) -> Result<(SaveWritten, journal_worker::Reservation), Error> {
        loop {
            match self.poll() {
                Poll::Ready(result) => return result,
                Poll::Pending => std::thread::sleep(Duration::from_millis(1)),
            }
        }
    }
}
impl SaveWritten {
    /// Native projection/durability completion only. No live signer, relay
    /// confirmation or signing deadline is needed to finish an invoked save.
    #[expect(
        clippy::result_large_err,
        reason = "Failure must return the sole computed public output intact without allocating after private computation."
    )]
    pub(crate) fn complete(self, ledger: &mut Ledger) -> Result<Saved, SaveIncomplete> {
        let Self { public, receipt } = self;
        let complete = || -> Result<TallySaved, Error> {
            let result = &public.computed.result;
            if !public
                .computed
                .entered
                .receipt
                .matches(ledger, result.act(), result.ordinal())
            {
                return Err(Error::Binding);
            }
            #[cfg(test)]
            adoption_test::hit(false);
            let saved = ledger.complete_tally_save_private(result, receipt?)?;
            #[cfg(test)]
            adoption_test::hit(true);
            Ok(saved)
        };
        // Keep public outside the unwind boundary: a projection panic must not
        // destroy the only copy of an already-computed signature.
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(complete))
            .unwrap_or_else(|_| {
                ledger.require_reopen();
                Err(LedgerError::ReopenRequired.into())
            });
        match result {
            Ok(adopted) => Ok(Saved { public, adopted }),
            Err(error) => Err(SaveIncomplete { public, error }),
        }
    }
}
#[cfg(test)]
pub(crate) mod adoption_test {
    std::thread_local! {
        static PANIC: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
    }
    pub(crate) fn panic_at(after: bool) {
        PANIC.set(Some(after));
    }
    pub(super) fn hit(after: bool) {
        if PANIC.get() == Some(after) {
            PANIC.set(None);
            panic!("lost Saved adoption at after={after}");
        }
    }
}
impl Saved {
    /// A caller with no surviving Private can finish public-vector recovery.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "pending native controller cutover")
    )]
    pub(crate) fn recover(
        &self,
        ledger: &mut Ledger,
        checked: &Checked,
    ) -> Result<Option<Act>, Error> {
        self.public.reconcile(ledger, checked)
    }
}
impl PublicSave {
    /// Public-only recovery into the explicitly reopened original history.
    /// An already-saved exact component is recognized without another append.
    /// On error the caller retains this value; neither path mints private entry.
    pub(crate) fn reconcile(
        &self,
        ledger: &mut Ledger,
        checked: &Checked,
    ) -> Result<Option<Act>, Error> {
        if checked
            .plan(self.plan.author, &self.plan.groups)
            .map_err(|_| Error::Binding)?
            != self.plan
        {
            return Err(Error::Binding);
        }
        self.reconcile_component(ledger)?;
        recover_complete(ledger, checked, self.plan.author, &self.plan.groups)
    }

    /// Finish only the exact already-verified public component. The normal
    /// public recovery path can assemble the vector after manifest validation.
    pub(crate) fn reconcile_component(&self, ledger: &mut Ledger) -> Result<(), Error> {
        if ledger.history_identity() != self.history {
            return Err(Error::Closed);
        }
        let result = &self.computed.result;
        let id = self.plan.id().map_err(|_| Error::Binding)?;
        let act = ledger.fixed_act(id)?;
        let state = act.tally.as_ref().ok_or(Error::Binding)?;
        if act.plan != self.plan
            || result.act() != id
            || state.components.get(usize::from(result.ordinal())) != Some(&result.component())
        {
            return Err(Error::Binding);
        }
        match state.saved.get(usize::from(result.ordinal())) {
            Some(partial) if *partial == result.partial() => {}
            Some(_) => return Err(Error::Binding),
            None => {
                let append = ledger.prepare_tally_save_private(result)?;
                ledger.complete_tally_save_private(result, append.write()?)?;
            }
        }
        Ok(())
    }
}
/// Only the strict gate below can construct this move-only component token.
pub(crate) struct ComponentPermit<'a, L> {
    plan: &'a Plan,
    state: &'a State,
    ordinal: u8,
    policy: &'a Policy,
    view: &'a View,
    proof: &'a Confirmation<L>,
}
impl<L: RelayLink> ComponentPermit<'_, L> {
    pub(crate) fn trace_phase(&self, phase: &'static str) {
        self.view.trace_supply(phase);
    }
    pub(crate) fn binding(&self) -> (&Plan, &State, u8, &Policy) {
        (self.plan, self.state, self.ordinal, self.policy)
    }
    pub(crate) fn invoke(
        self,
        header: &Header,
        action: impl FnOnce() -> Result<Id, signing_context::Error>,
    ) -> Result<Id, signing_context::Error> {
        // No disk/network/custody work under this final entry gate. The closure
        // is the native session's bounded scalar computation and verification.
        self.proof
            .with_private_entry(|| {
                self.view.trace_supply("private-final-gate");
                self.view
                    .private_eligible(header, self.policy)
                    .map_err(|_| signing_context::Error::Binding)?;
                action()
            })
            .ok_or(signing_context::Error::Binding)?
    }
}

#[path = "tally_reservation.rs"]
mod reservation;
#[cfg(test)]
pub(crate) use reservation::prepare_reservation;
#[cfg(test)]
pub(crate) use reservation::reserve;
pub(crate) use reservation::{
    prepare_vector, BindingFlight, ClaimedVector, PreparationFlight, ReconciledVector,
    ReservationFlight,
};

impl Reserved {
    pub(crate) fn checkpoint(
        &self,
        ledger: &Ledger,
        owner: &Owner,
        now: u32,
    ) -> Result<Checkpoint, Error> {
        if ledger.history_identity() != self.history || owner.runtime() != self.state.runtime {
            return Err(Error::Closed);
        }
        let mut c = owner
            .next_checkpoint_attempt(
                ledger,
                &self.policy,
                self.plan.author,
                &[],
                now,
                self.state.attempt,
            )
            .map_err(|_| Error::Binding)?;
        c.context = self.plan.manifest;
        c.plan = self.plan.id().map_err(|_| Error::Binding)?;
        c.delta = self
            .state
            .bindings
            .iter()
            .map(|b| Delta {
                header: b.header,
                mask: b.mask,
            })
            .collect();
        c.validate_for(&self.policy, self.plan.author)
            .map_err(|_| Error::Binding)?;
        Ok(c)
    }
    /// Compatibility fixture drain of the same owned confirmation operation.
    #[cfg(test)]
    pub(crate) fn confirm<L: RelayLink>(
        self,
        ledger: &mut Ledger,
        proof: Confirmation<L>,
    ) -> Result<Private<L>, Error> {
        let (confirming, mut flight) =
            self.prepare_confirmation(ledger, proof, journal_worker::Reservation::new()?)?;
        loop {
            match flight.poll(ledger) {
                Poll::Pending => std::thread::sleep(Duration::from_millis(1)),
                Poll::Ready(result) => return confirming.complete(ledger, result?),
            }
        }
    }
}

#[path = "tally_confirmation.rs"]
mod confirmation;
#[cfg(test)]
pub(crate) use confirmation::ConfirmedRecord;
pub(crate) use confirmation::{ConfirmationFlight, Confirming};
impl<L: RelayLink> Private<L> {
    /// Let the original local entry/compute turn precede optional display
    /// work, only while its existing confirmation remains live. No SQL, key
    /// material, chain refresh or signing permission is obtained by this hint.
    pub(crate) fn local_continuation_ready(&self) -> bool {
        matches!(self.phase, Phase::Ready | Phase::Entered) && self.proof.locally_live()
    }

    /// The original confirmation still stands, whatever step this vector is at.
    /// Once it does not, no further component can be entered or computed.
    pub(crate) fn confirmation_live(&self) -> bool {
        self.proof.locally_live()
    }

    /// A current chain view puts the next component's window at or past its
    /// expiry height. Unlike a stale view or a changed creation block, that
    /// never reverses: the window is not usable again even if a later view is
    /// lower. Entering still makes its own check; this only lets the caller
    /// tell a permanent refusal from a wait.
    pub(crate) fn next_window_expired(&self, checked: &Checked, view: &View) -> bool {
        checked
            .tally_component_offer(&self.reserved.plan, &self.reserved.state, self.cursor)
            .is_ok_and(|offer| {
                matches!(
                    view.private_eligible(&offer.header, &self.reserved.policy),
                    Err(crate::table::tally_chain::Error::Expired)
                )
            })
    }

    #[cfg(test)]
    pub(crate) fn test_expire_confirmation(&mut self) {
        self.proof.test_expire();
    }

    /// An error before durable entry can be retried with fresh chain/custody
    /// observations. After entry, any error permanently stops this live token.
    #[cfg(test)]
    pub(crate) fn step(
        &mut self,
        ledger: &mut Ledger,
        checked: &Checked,
        signer: Signer<'_, '_>,
        view: &View,
    ) -> Result<Option<Act>, Error> {
        // Secure the entire component's native completion capacity before
        // consuming Entering. A full pool is only a deferred, uninvoked turn.
        let lane = match journal_worker::Reservation::new() {
            Ok(lane) => lane,
            Err(LedgerError::Capacity) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let (written, lane) = self
            .prepare_enter(ledger, checked, view)?
            .dispatch(lane)
            .wait()?;
        let entered = self.complete_enter(ledger, written)?;
        let computed = self.compute(ledger, checked, signer, view, entered)?;
        let (written, _lane) = self.prepare_save(ledger, computed)?.dispatch(lane).wait()?;
        self.complete_save(ledger, checked, written)
    }

    #[cfg(test)]
    pub(crate) fn enter(
        &mut self,
        ledger: &mut Ledger,
        checked: &Checked,
        view: &View,
    ) -> Result<Entered, Error> {
        let pending = self.prepare_enter(ledger, checked, view)?;
        self.complete_enter(ledger, pending.write())
    }

    /// Its phase, the components done, and why it is no longer live, for the
    /// attempt's own record. A measurement; nothing decides by it.
    /// The kind of error that failed its exchange, for the attempt's record.
    pub(crate) fn failure(&self) -> Option<&'static str> {
        self.proof.failure()
    }
    pub(crate) fn trace(&self) -> (&'static str, u8, Option<&'static str>) {
        let phase = match self.phase {
            Phase::Ready => "ready",
            Phase::EnterPending => "entering",
            Phase::Entered => "entered",
            Phase::Computed => "computed",
            Phase::SavePending => "saving",
            Phase::Stopped => "stopped",
        };
        (phase, self.cursor, self.proof.why_lost())
    }
    pub(crate) fn ordinal(&self) -> u8 {
        self.cursor
    }

    pub(crate) fn prepare_enter(
        &mut self,
        ledger: &mut Ledger,
        checked: &Checked,
        view: &View,
    ) -> Result<EnterPending, Error> {
        if self.phase != Phase::Ready || ledger.history_identity() != self.reserved.history {
            return Err(Error::Closed);
        }
        let id = self.reserved.plan.id().map_err(|_| Error::Binding)?;
        let read = ledger.tally_private_read(id)?;
        let facts = read.current(ledger)?;
        if !facts.policy_allowed(self.reserved.state.policy) {
            return Err(Error::Closed);
        }
        if !facts.resources_live {
            return Err(Error::Consumed);
        }
        self.proof
            .check_read(&facts.checkpoint)
            .map_err(|_| Error::Closed)?;
        let act = &facts.act;
        if act.plan != self.reserved.plan
            || act.tally.as_ref() != Some(&self.reserved.state)
            || self.cursor as usize != self.reserved.state.saved.len()
        {
            return Err(Error::Binding);
        }
        fixed_signing::authority_facts(ledger, act, &facts.signing)?;
        let offer = checked
            .tally_component_offer(&self.reserved.plan, &self.reserved.state, self.cursor)
            .map_err(|_| Error::Binding)?;
        view.private_eligible(&offer.header, &self.reserved.policy)
            .map_err(|_| Error::Chain)?;
        // Consume in memory before the entering fsync. An uncertain append or
        // a subsequent revocation never permits this component to be retried.
        self.phase = Phase::Stopped;
        let append = ledger.prepare_tally_enter_private(id, self.cursor, &self.proof)?;
        self.phase = Phase::EnterPending;
        Ok(EnterPending {
            episode: self.episode.clone(),
            act: id,
            ordinal: self.cursor,
            append,
        })
    }

    pub(crate) fn complete_enter(
        &mut self,
        ledger: &mut Ledger,
        written: EnterWritten,
    ) -> Result<Entered, Error> {
        let phase = self.phase;
        self.phase = Phase::Stopped;
        if phase != Phase::EnterPending
            || !Arc::ptr_eq(&written.episode, &self.episode)
            || self.reserved.plan.id().map_err(|_| Error::Binding)? != written.act
            || self.cursor != written.ordinal
        {
            return Err(Error::Binding);
        }
        let entered = written.complete(ledger)?;
        self.phase = Phase::Entered;
        Ok(entered)
    }

    pub(crate) fn compute(
        &mut self,
        ledger: &Ledger,
        checked: &Checked,
        signer: Signer<'_, '_>,
        view: &View,
        entered: Entered,
    ) -> Result<Computed, Error> {
        let phase = self.phase;
        // Consume this phase before any fallible validation or private call.
        // An error or uncertain caller outcome cannot reenter it.
        self.phase = Phase::Stopped;
        let id = self.reserved.plan.id().map_err(|_| Error::Binding)?;
        if phase != Phase::Entered
            || !Arc::ptr_eq(&entered.episode, &self.episode)
            || !entered.receipt.matches(ledger, id, self.cursor)
        {
            return Err(Error::Closed);
        }
        let read = ledger.tally_private_read(id)?;
        let facts = read.current(ledger)?;
        if !facts.policy_allowed(self.reserved.state.policy) {
            return Err(Error::Closed);
        }
        if !facts.resources_live {
            return Err(Error::Consumed);
        }
        let mut expected = self.reserved.state.clone();
        expected.entered = self.cursor.checked_add(1).ok_or(Error::Binding)?;
        let act = &facts.act;
        if act.plan != self.reserved.plan || act.tally.as_ref() != Some(&expected) {
            return Err(Error::Binding);
        }
        fixed_signing::authority_facts(ledger, act, &facts.signing)?;
        self.proof
            .check_read(&facts.checkpoint)
            .map_err(|_| Error::Closed)?;
        let permit = ComponentPermit {
            plan: &self.reserved.plan,
            state: &self.reserved.state,
            ordinal: self.cursor,
            policy: &self.reserved.policy,
            view,
            proof: &self.proof,
        };
        let result = checked
            .sign_tally_component(permit, signer.source, signer.domain)
            .map_err(|_| Error::Crypto)?;
        #[cfg(any(test, feature = "test-support"))]
        crate::table::cut::Cut::TallyPrivateComputed
            .tally_reached(self.reserved.plan.author, self.reserved.plan.manifest);
        self.phase = Phase::Computed;
        Ok(Computed { entered, result })
    }

    /// Saving already-computed public output is a completion duty. It does not
    /// recheck relay/private authority, and cannot perform a private operation.
    #[cfg(test)]
    pub(crate) fn save(
        &mut self,
        ledger: &mut Ledger,
        checked: &Checked,
        computed: Computed,
    ) -> Result<Option<Act>, Error> {
        let pending = self.prepare_save(ledger, computed)?;
        self.complete_save(ledger, checked, pending.write())
    }

    pub(crate) fn prepare_save(
        &mut self,
        ledger: &mut Ledger,
        computed: Computed,
    ) -> Result<SavePending, Error> {
        let phase = self.phase;
        self.phase = Phase::Stopped;
        let id = self.reserved.plan.id().map_err(|_| Error::Binding)?;
        if phase != Phase::Computed
            || !Arc::ptr_eq(&computed.entered.episode, &self.episode)
            || !computed.entered.receipt.matches(ledger, id, self.cursor)
            || computed.result.act() != id
            || computed.result.ordinal() != self.cursor
        {
            return Err(Error::Binding);
        }
        // Preserve the public output even when preparation itself fails. A
        // native dispatcher can reconcile it without ever invoking compute.
        self.unsaved = Some(PublicSave {
            computed,
            history: self.reserved.history,
            plan: self.reserved.plan.clone(),
        });
        let append = ledger.prepare_tally_save_private(
            &self.unsaved.as_ref().ok_or(Error::Binding)?.computed.result,
        )?;
        self.phase = Phase::SavePending;
        Ok(SavePending {
            public: self.unsaved.take().ok_or(Error::Binding)?,
            append,
        })
    }

    #[cfg(test)]
    pub(crate) fn complete_save(
        &mut self,
        ledger: &mut Ledger,
        checked: &Checked,
        written: SaveWritten,
    ) -> Result<Option<Act>, Error> {
        match written.complete(ledger) {
            Ok(saved) => self.accept_saved(ledger, checked, saved),
            Err(incomplete) => {
                self.phase = Phase::Stopped;
                self.unsaved = Some(incomplete.public);
                Err(incomplete.error)
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn accept_saved(
        &mut self,
        ledger: &mut Ledger,
        checked: &Checked,
        saved: Saved,
    ) -> Result<Option<Act>, Error> {
        if self.accept_saved_component(ledger, saved)? {
            return recover_complete(
                ledger,
                checked,
                self.reserved.plan.author,
                &self.reserved.plan.groups,
            );
        }
        Ok(None)
    }

    /// Adopt exact durable component facts without signing or requiring a
    /// checked manifest. Public vector recovery remains a separate operation.
    pub(crate) fn accept_saved_component(
        &mut self,
        ledger: &mut Ledger,
        saved: Saved,
    ) -> Result<bool, Error> {
        let phase = self.phase;
        self.phase = Phase::Stopped;
        let id = self.reserved.plan.id().map_err(|_| Error::Binding)?;
        let computed = &saved.public.computed;
        if phase != Phase::SavePending
            || !Arc::ptr_eq(&computed.entered.episode, &self.episode)
            || !computed.entered.receipt.matches(ledger, id, self.cursor)
            || computed.result.act() != id
            || computed.result.ordinal() != self.cursor
        {
            return Err(Error::Binding);
        }
        let state = saved.adopted.into_state(ledger, id, self.cursor)?;
        self.cursor = self.cursor.checked_add(1).ok_or(Error::Binding)?;
        self.reserved.state = state;
        let complete = self.reserved.state.complete();
        if !complete {
            self.phase = Phase::Ready;
        }
        Ok(complete)
    }

    pub(crate) fn take_public_completion(&mut self) -> Option<PublicSave> {
        self.phase = Phase::Stopped;
        self.unsaved.take()
    }
}
/// This path accepts only complete verified public output; no nonce domain,
/// fresh relay confirmation, marker or private signer is available here.
#[expect(
    clippy::large_enum_variant,
    reason = "Move the one saved public act or unsaved verified approval without adding an allocation to recovery."
)]
pub(crate) enum Recovery {
    Incomplete,
    Ready(Act),
    Unsaved {
        id: Id,
        approval: crate::motion::signing_context::VerifiedApproval,
    },
}
/// Inspect verified public output before any private authority or custody.
/// A caller must reserve storage capacity before dispatching the unsaved case.
pub(crate) fn inspect_complete(
    ledger: &Ledger,
    checked: &Checked,
    author: u8,
    groups: &[u32],
) -> Result<Recovery, Error> {
    let plan = checked.plan(author, groups).map_err(|_| Error::Binding)?;
    let id = plan.id().map_err(|_| Error::Binding)?;
    let Some(act) = ledger.fixed_act_lookup(id)? else {
        return Ok(Recovery::Incomplete);
    };
    if !act.tally_profile || act.plan != plan {
        return Err(Error::Binding);
    }
    if let Some(result) = &act.result {
        let bytes = ledger.fixed_read(result)?;
        let approval =
            crate::motion::sign_protocol::Approval::decode(&bytes).map_err(|_| Error::Binding)?;
        checked
            .verify_approval(approval, author)
            .map_err(|_| Error::Crypto)?;
        return Ok(Recovery::Ready(act));
    }
    let Some(state) = &act.tally else {
        return Ok(Recovery::Incomplete);
    };
    if !state.complete() {
        return Ok(Recovery::Incomplete);
    }
    let approval = checked
        .tally_saved_approval(&plan, state)
        .map_err(|_| Error::Crypto)?;
    Ok(Recovery::Unsaved { id, approval })
}

/// Existing native compatibility callers drain public recovery synchronously.
/// The production Member uses inspect_complete and its owned completion instead.
pub(crate) fn recover_complete(
    ledger: &mut Ledger,
    checked: &Checked,
    author: u8,
    groups: &[u32],
) -> Result<Option<Act>, Error> {
    match inspect_complete(ledger, checked, author, groups)? {
        Recovery::Incomplete => Ok(None),
        Recovery::Ready(act) => Ok(Some(act)),
        Recovery::Unsaved { id, approval } => Ok(Some(ledger.fixed_save_approval(id, &approval)?)),
    }
}
