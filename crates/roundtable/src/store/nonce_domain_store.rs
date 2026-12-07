//! Persist ciphertext first, then its protected-journal reference. A missing
//! referenced object refuses private material access without recreating supply.
//! Public-result recovery may still open the ledger.
use super::*;
use crate::store::{
    nonce_domain::{Record, Scope, Secret},
    proposal_journal::Record as Journal,
    signing_blobs::Kind,
};
use bitcoin::secp256k1::SecretKey;

pub(crate) enum DomainPreparation {
    Existing(Secret),
    Initialize(DomainWrite),
}

impl Ledger {
    #[cfg(test)]
    pub(crate) fn nonce_domain(
        &self,
        scope: &Scope,
        owner: &SecretKey,
    ) -> Result<Option<Secret>, LedgerError> {
        let record =
            self.with_journal_index(|i| Ok(i.nonce_domains.domains.get(&scope.id()).cloned()))?;
        record
            .map(|r| {
                let bytes = self.signing_blobs(false)?.read(&r.sealed)?;
                Secret::open(&bytes, scope, self.history_identity(), owner, r.domain)
                    .map_err(|_| LedgerError::ContextMismatch)
            })
            .transpose()
    }
    /// A protected reference is enough to choose the initialization stage, but
    /// never enough to read material: nonce_domain still authenticates the blob.
    #[cfg(test)]
    pub(crate) fn has_nonce_domain(&self, scope: &Scope) -> Result<bool, LedgerError> {
        self.with_journal_index(|i| Ok(i.nonce_domains.domains.contains_key(&scope.id())))
    }
    #[cfg(test)]
    pub(crate) fn nonce_domain_reference(
        &self,
        scope: &Scope,
    ) -> Result<Option<crate::store::blob_format::BlobRef>, LedgerError> {
        self.with_journal_index(|i| {
            Ok(i.nonce_domains
                .domains
                .get(&scope.id())
                .map(|r| r.sealed.clone()))
        })
    }
    #[cfg(test)]
    pub(crate) fn prepare_nonce_domain(
        &mut self,
        scope: &Scope,
        owner: &SecretKey,
        entropy: &mut impl Entropy,
    ) -> Result<Option<DomainWrite>, LedgerError> {
        self.check_durable()?;
        if self.nonce_domain(scope, owner)?.is_some() {
            return Ok(None);
        }
        self.prepare_new_nonce_domain(scope, owner, entropy)
            .map(Some)
    }

    pub(crate) fn prepare_observed_nonce_domain(
        &mut self,
        scope: &Scope,
        owner: &SecretKey,
        observation: nonce_domain_read::DomainObservation,
        entropy: &mut impl Entropy,
    ) -> Result<DomainPreparation, LedgerError> {
        self.check_durable()?;
        match observation.open_optional(self, scope, owner)? {
            Some(secret) => Ok(DomainPreparation::Existing(secret)),
            None => self
                .prepare_new_nonce_domain(scope, owner, entropy)
                .map(DomainPreparation::Initialize),
        }
    }

    fn prepare_new_nonce_domain(
        &mut self,
        scope: &Scope,
        owner: &SecretKey,
        entropy: &mut impl Entropy,
    ) -> Result<DomainWrite, LedgerError> {
        // The absence observation was consumed on this same serialized turn.
        // A second protected reference can never replace the original domain.
        if self.with_journal_index(|i| Ok(i.nonce_domains.domains.contains_key(&scope.id())))? {
            return Err(LedgerError::ContextMismatch);
        }
        let secret = Secret::fresh(entropy).map_err(|_| LedgerError::ContextMismatch)?;
        let sealed = secret
            .seal(scope, self.history_identity(), owner, entropy)
            .map_err(|_| LedgerError::ContextMismatch)?;
        let blobs = self.signing_blobs(true)?;
        let (reference, bytes) = blobs.encode(secret.id(), Kind::NonceDomain, &sealed)?;
        let record = Record {
            scope: scope.id(),
            domain: secret.id(),
            sealed: reference.clone(),
        };
        let journal = Journal::NonceDomain(record.clone());
        self.reserve_journal_records(std::slice::from_ref(&journal))?;
        let append = self
            .prepare_journal_append(&journal.encode().ok_or(LedgerError::Capacity)?)?
            .with_nonce_domain_blob(blobs, reference, bytes);
        // Secret zeroizes here. Neither plaintext nor a live creation capability
        // crosses the journal lane; a later live turn must read the stored domain.
        Ok(DomainWrite {
            owner: self.barriers.clone(),
            record,
            append,
        })
    }
    #[cfg(test)]
    pub(crate) fn initialize_nonce_domain(
        &mut self,
        scope: &Scope,
        owner: &SecretKey,
        entropy: &mut impl Entropy,
    ) -> Result<Secret, LedgerError> {
        if let Some(write) = self.prepare_nonce_domain(scope, owner, entropy)? {
            write.write(self)?;
        }
        self.nonce_domain(scope, owner)?
            .ok_or(LedgerError::ContextMismatch)
    }
}

/// Ciphertext-before-reference duty on the original opening. No secret or
/// authority is returned by its completion, including after owner retirement.
pub(crate) struct DomainWrite {
    owner: Arc<Barriers>,
    record: Record,
    append: JournalAppend,
}
impl DomainWrite {
    pub(crate) fn dispatch(self, lane: journal_worker::Reservation) -> DomainFlight {
        DomainFlight {
            owner: self.owner,
            record: self.record,
            pending: Some(lane.dispatch(self.append)),
        }
    }
    #[cfg(test)]
    pub(crate) fn write(self, ledger: &mut Ledger) -> Result<(), LedgerError> {
        complete(ledger, &self.owner, &self.record, self.append.write())
    }
}
pub(crate) struct DomainFlight {
    owner: Arc<Barriers>,
    record: Record,
    pending: Option<journal_worker::Pending>,
}
impl DomainFlight {
    pub(crate) fn ready(&mut self) -> bool {
        self.pending
            .as_mut()
            .is_none_or(journal_worker::Pending::ready)
    }
    pub(crate) fn poll(&mut self, ledger: &mut Ledger) -> std::task::Poll<Result<(), LedgerError>> {
        use std::task::Poll;
        if !Arc::ptr_eq(&self.owner, &ledger.barriers) {
            return Poll::Ready(Err(LedgerError::ContextMismatch));
        }
        let Some(pending) = &mut self.pending else {
            return Poll::Ready(Err(LedgerError::ReopenRequired));
        };
        let outcome = match pending.poll() {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(outcome) => outcome,
        };
        self.pending = None;
        Poll::Ready(complete(
            ledger,
            &self.owner,
            &self.record,
            outcome.and_then(|outcome| outcome.receipt),
        ))
    }
}

fn complete(
    ledger: &mut Ledger,
    owner: &Arc<Barriers>,
    record: &Record,
    receipt: Result<JournalReceipt, LedgerError>,
) -> Result<(), LedgerError> {
    if !Arc::ptr_eq(owner, &ledger.barriers) {
        return Err(LedgerError::ContextMismatch);
    }
    let result = receipt.and_then(|receipt| {
        if !receipt.is_nonce_domain(record) {
            return Err(LedgerError::ContextMismatch);
        }
        ledger.complete_journal_append(receipt)
    });
    if result.is_err() {
        ledger.require_reopen();
        return Err(LedgerError::ReopenRequired);
    }
    Ok(())
}
