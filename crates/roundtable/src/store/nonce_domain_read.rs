//! A bounded ciphertext observation, never a mutation receipt or signing permit.
//! The worker receives an exact file reference and the original lease, but no
//! Ledger, decryption key, nonce secret, signer, or live authority.
use super::*;
use crate::os::worker::{self, Requests, Results, TryRecvError};
use crate::{
    runtime::{
        identity::{OperationKey, Phase, ReadKey, StoreKind},
        reads::{PendingRead, ReadReceipt},
        time::Deadline,
        SharedClock,
    },
    socket::hub::Authority,
    store::{
        nonce_domain::{Record, Scope, Secret},
        signing_blobs::Blobs,
    },
};
use bitcoin::secp256k1::SecretKey;
#[cfg(test)]
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::{sync::atomic::AtomicUsize, task::Poll};

// Separate from the reserved Entering->Saved workers: a signer may already own
// its save lane when it needs this read. Sharing the pool would permit deadlock.
static ACTIVE: AtomicUsize = AtomicUsize::new(0);
const LIMIT: usize = 4;
struct Slot;
impl Drop for Slot {
    fn drop(&mut self) {
        ACTIVE.fetch_sub(1, Ordering::AcqRel);
    }
}

struct FileRead {
    object: Option<(Blobs, Record)>,
    _lease: Arc<crate::store::lease::Lease>,
}
pub(crate) struct Reader {
    send: Requests<FileRead>,
    receive: Results<Result<Option<Vec<u8>>, LedgerError>>,
}
impl Reader {
    pub(crate) fn new() -> Result<Self, LedgerError> {
        Self::with_before(|| {})
    }
    fn with_before(before: impl FnOnce() + Send + 'static) -> Result<Self, LedgerError> {
        ACTIVE
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < LIMIT).then_some(n + 1)
            })
            .map_err(|_| LedgerError::Capacity)?;
        let mut slot = Some(Slot);
        let mut before = Some(before);
        // One read per reader: the caller sends once and drops its half.
        let (send, receive) = worker::start("protocol-domain-read", move |read: FileRead| {
            if let Some(before) = before.take() {
                before();
            }
            let result = read
                .object
                .as_ref()
                .map(|(blobs, record)| blobs.read(&record.sealed))
                .transpose();
            // The original writer lease survives even if the caller drops
            // its read while file I/O is still in flight.
            drop(read);
            drop(slot.take());
            result
        })
        .map_err(|_| LedgerError::Io)?;
        Ok(Self { send, receive })
    }
    #[cfg(test)]
    pub(crate) fn gated() -> (Self, Receiver<()>, SyncSender<()>) {
        let (entered, observe) = sync_channel(1);
        let (release, wait) = sync_channel(1);
        let reader = Self::with_before(move || {
            let _ = entered.send(());
            let _ = wait.recv_timeout(std::time::Duration::from_secs(15));
        })
        .unwrap();
        (reader, observe, release)
    }
}

struct Facts {
    scope: Scope,
    history: [u8; 32],
    record: Option<Record>,
}
struct Context {
    read: protocol_read::Read<Facts>,
    key: ReadKey,
    pending: PendingRead,
    authority: Authority,
    clock: SharedClock,
    deadline: Deadline,
}
pub(crate) struct DomainRead {
    context: Option<Context>,
    receive: Results<Result<Option<Vec<u8>>, LedgerError>>,
    ready: Option<Result<Option<Vec<u8>>, LedgerError>>,
}
pub(crate) struct DomainObservation {
    context: Context,
    ciphertext: Option<Vec<u8>>,
}
impl Ledger {
    #[expect(
        clippy::too_many_arguments,
        reason = "Original operation, request, authority, clock, deadline and reader are independently captured inputs."
    )]
    pub(crate) fn read_nonce_domain(
        &self,
        scope: &Scope,
        operation: OperationKey,
        request: &[u8],
        authority: Authority,
        clock: SharedClock,
        deadline: Deadline,
        reader: Reader,
    ) -> Result<DomainRead, LedgerError> {
        if operation.scope().history() != self.history_identity()
            || operation.scope().wallet() != scope.wallet
        {
            return Err(LedgerError::ContextMismatch);
        }
        let read = self.protocol_read(|ledger| {
            let record = ledger
                .with_journal_index(|i| Ok(i.nonce_domains.domains.get(&scope.id()).cloned()))?;
            Ok(Facts {
                scope: scope.clone(),
                history: ledger.history_identity(),
                record,
            })
        })?;
        let facts = read.current(self)?;
        let mut canonical = request.to_vec();
        canonical.extend(scope.id());
        canonical.extend(facts.history);
        canonical.push(u8::from(facts.record.is_some()));
        if let Some(record) = &facts.record {
            canonical.extend(
                crate::store::proposal_journal::Record::NonceDomain(record.clone())
                    .encode()
                    .ok_or(LedgerError::ContextMismatch)?,
            );
        }
        let key = ReadKey::new(
            operation,
            StoreKind::Protocol,
            Phase::FIRST,
            Some(read.sequence()),
            &canonical,
        );
        let mut pending = PendingRead::offered(key, deadline);
        if !authority.is_current() {
            return Err(LedgerError::StaleProposal);
        }
        let now = clock
            .sample()
            .map_err(|_| LedgerError::StaleProposal)?
            .monotonic;
        pending
            .invoke(operation.owner(), now)
            .map_err(|_| LedgerError::StaleProposal)?;
        let file = FileRead {
            object: facts
                .record
                .as_ref()
                .map(|record| Ok::<_, LedgerError>((self.signing_blobs(false)?, record.clone())))
                .transpose()?,
            _lease: self.store.lease.clone(),
        };
        read.current(self)?;
        reader.send.try_send(file).map_err(|_| LedgerError::Io)?;
        Ok(DomainRead {
            context: Some(Context {
                read,
                key,
                pending,
                authority,
                clock,
                deadline,
            }),
            receive: reader.receive,
            ready: None,
        })
    }
}
impl Context {
    fn stale(reason: &'static str) -> LedgerError {
        #[cfg(debug_assertions)]
        if std::env::var_os("MDK_TALLY_TRACE").is_some() {
            eprintln!("Tally domain context refused: reason={reason}");
        }
        let _ = reason;
        LedgerError::StaleProposal
    }
    fn current(&self, ledger: &Ledger) -> Result<(), LedgerError> {
        if !self.authority.is_current() {
            return Err(Self::stale("authority"));
        }
        self.deadline
            .check(
                self.clock
                    .sample()
                    .map_err(|_| Self::stale("clock"))?
                    .monotonic,
            )
            .map_err(|_| Self::stale("deadline"))?;
        self.read.current(ledger)?;
        Ok(())
    }
}
impl DomainRead {
    /// Memory/channel only; no file/SQL reads and no receipt adoption.
    pub(crate) fn ready(&mut self) -> bool {
        if self.ready.is_none() {
            self.ready = match self.receive.try_recv() {
                Ok(value) => Some(value),
                Err(TryRecvError::Empty) => None,
                Err(TryRecvError::Disconnected) => Some(Err(LedgerError::Io)),
            };
        }
        self.ready.is_some()
    }
    pub(crate) fn poll(&mut self, ledger: &Ledger) -> Poll<Result<DomainObservation, LedgerError>> {
        if !self.ready() {
            return Poll::Pending;
        }
        Poll::Ready((|| {
            let mut context = self.context.take().ok_or(LedgerError::ContextMismatch)?;
            let ciphertext = self.ready.take().ok_or(LedgerError::Io)??;
            context.current(ledger)?;
            context
                .pending
                .observed(ReadReceipt {
                    key: context.key,
                    revision: context.read.sequence(),
                })
                .map_err(|_| LedgerError::StaleProposal)?;
            Ok(DomainObservation {
                context,
                ciphertext,
            })
        })())
    }
}
impl DomainObservation {
    pub(crate) fn current(&self, ledger: &Ledger) -> Result<(), LedgerError> {
        self.context.current(ledger)
    }
    /// Decrypt only on the original owner turn. A held ciphertext observation
    /// must pass the full revision/deadline/authority checks again at consumption.
    pub(crate) fn open(
        self,
        ledger: &Ledger,
        scope: &Scope,
        owner: &SecretKey,
    ) -> Result<Secret, LedgerError> {
        self.open_optional(ledger, scope, owner)?
            .ok_or(LedgerError::ContextMismatch)
    }
    /// Only a captured absence of the protected reference returns None. File
    /// errors behind an existing reference can never be interpreted as absence.
    pub(super) fn open_optional(
        self,
        ledger: &Ledger,
        scope: &Scope,
        owner: &SecretKey,
    ) -> Result<Option<Secret>, LedgerError> {
        self.context.current(ledger)?;
        let facts = self.context.read.current(ledger)?;
        if &facts.scope != scope {
            return Err(LedgerError::ContextMismatch);
        }
        let now = self
            .context
            .clock
            .sample()
            .map_err(|_| LedgerError::StaleProposal)?
            .monotonic;
        self.context
            .pending
            .accept(self.context.key.operation().owner(), now)
            .map_err(|_| LedgerError::StaleProposal)?;
        match (&facts.record, self.ciphertext) {
            (None, None) => Ok(None),
            (Some(record), Some(ciphertext)) => {
                Secret::open(&ciphertext, scope, facts.history, owner, record.domain)
                    .map(Some)
                    .map_err(|_| LedgerError::ContextMismatch)
            }
            _ => Err(LedgerError::ContextMismatch),
        }
    }
}
