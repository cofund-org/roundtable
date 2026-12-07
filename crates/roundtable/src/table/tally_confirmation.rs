//! Keep the original live proof apart from its owed public Confirmed write.
use super::*;
use crate::store::orderings::TallyPrivateAppend;

/// Remains on the original signer. Closure drops this proof; an append or a
/// restored Confirmed record cannot construct a replacement continuation.
pub(crate) struct Confirming<L> {
    reserved: Reserved,
    proof: Confirmation<L>,
    episode: Arc<()>,
}
/// Contains public storage state only, independently of the live signer.
pub(crate) struct ConfirmationFlight {
    write: Option<TallyPrivateAppend>,
    episode: Arc<()>,
}
/// An exact adopted record, not a private permission. Even the original live
/// proof cannot consume it against another opening or continuation.
pub(crate) struct ConfirmedRecord {
    write: TallyPrivateAppend,
    episode: Arc<()>,
}
impl Reserved {
    pub(crate) fn prepare_confirmation<L: RelayLink>(
        self,
        ledger: &mut Ledger,
        proof: Confirmation<L>,
        lane: journal_worker::Reservation,
    ) -> Result<(Confirming<L>, ConfirmationFlight), Error> {
        if ledger.history_identity() != self.history {
            return Err(Error::Closed);
        }
        let write = ledger.prepare_tally_confirm_private(&self.plan, &self.state, &proof, lane)?;
        let episode = Arc::new(());
        Ok((
            Confirming {
                reserved: self,
                proof,
                episode: episode.clone(),
            },
            ConfirmationFlight {
                write: Some(write),
                episode,
            },
        ))
    }
}
impl ConfirmationFlight {
    pub(crate) fn ready(&mut self) -> bool {
        self.write.as_mut().is_none_or(TallyPrivateAppend::ready)
    }
    pub(crate) fn poll(&mut self, ledger: &mut Ledger) -> Poll<Result<ConfirmedRecord, Error>> {
        let Some(write) = self.write.as_mut() else {
            return Poll::Ready(Err(Error::Consumed));
        };
        // A foreign owner cannot take the completion away from its original.
        if !write.owns(ledger) {
            return Poll::Ready(Err(LedgerError::ContextMismatch.into()));
        }
        match write.poll(ledger) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => {
                self.write = None;
                Poll::Ready(Err(error.into()))
            }
            Poll::Ready(Ok(_lane)) => Poll::Ready(Ok(ConfirmedRecord {
                write: self.write.take().expect("checked original write"),
                episode: self.episode.clone(),
            })),
        }
    }
}
impl<L: RelayLink> Confirming<L> {
    /// The original confirmation still stands while its record is written.
    pub(crate) fn confirmation_live(&self) -> bool {
        self.proof.locally_live()
    }
    pub(crate) fn complete(
        mut self,
        ledger: &Ledger,
        record: ConfirmedRecord,
    ) -> Result<Private<L>, Error> {
        if !record.write.owns(ledger)
            || !Arc::ptr_eq(&self.episode, &record.episode)
            || self.reserved.history != ledger.history_identity()
        {
            return Err(Error::Closed);
        }
        // The receipt never replaces the original live relay proof. Fresh
        // chain/custody/approval gates still apply before every private entry.
        let event = self.proof.event(ledger).map_err(|_| Error::Closed)?;
        let id = self.reserved.plan.id().map_err(|_| Error::Binding)?;
        let act = ledger.fixed_act(id)?;
        self.reserved.state.confirmed = Some(event);
        if act.plan != self.reserved.plan
            || act.tally.as_ref() != Some(&self.reserved.state)
            || act.result.is_some()
        {
            return Err(Error::Binding);
        }
        Ok(Private {
            reserved: self.reserved,
            proof: self.proof,
            cursor: 0,
            episode: Arc::new(()),
            phase: Phase::Ready,
            unsaved: None,
        })
    }
}
