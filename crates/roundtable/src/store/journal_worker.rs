//! Bounded journal completion lane. Reserve it before admitting a private
//! component; the same worker remains available through its Saved write. Only
//! owned durable effects (journal bytes or exact public-file repair) and their
//! distinct receipts cross the worker boundary. Natively the worker is a
//! thread; in the browser the write runs when it is dispatched
//! (`crate::os::worker`).
use super::proposer_output::{FileReceipt as ProposerReceipt, FileStage as ProposerStage};
use super::{
    fixed_approval_recovery::{FileReceipt, FileRepair},
    JournalAppend, JournalReceipt, LedgerError,
};
use crate::os::worker::{self, Requests, Results, TryRecvError};
#[cfg(test)]
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::{
    sync::atomic::{AtomicUsize, Ordering},
    task::Poll,
};

const MAX_WRITERS: usize = 4;
static ACTIVE: AtomicUsize = AtomicUsize::new(0);

struct Slot(&'static AtomicUsize);
impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// One worker, one command slot and one receipt slot, allocated before Entering.
/// Moving this reservation back from a completed write does not admit another
/// private computation. That requires its original live gates separately.
pub(crate) struct Reservation {
    send: Requests<Command>,
    receive: Results<Result<Completion, LedgerError>>,
}

enum Command {
    Append(JournalAppend),
    Repair(FileRepair),
    Proposer(ProposerStage),
}
enum Completion {
    Append(JournalReceipt),
    Repair(FileReceipt),
    Proposer(ProposerReceipt),
}
struct RawOutcome {
    lane: Reservation,
    receipt: Result<Completion, LedgerError>,
}
pub(crate) struct ProposerPending(Pending);
pub(crate) struct ProposerOutcome {
    pub(crate) lane: Reservation,
    pub(crate) receipt: Result<ProposerReceipt, LedgerError>,
}
pub(crate) struct RepairPending(Pending);
pub(crate) struct RepairOutcome {
    pub(crate) lane: Reservation,
    pub(crate) receipt: Result<FileReceipt, LedgerError>,
}

pub(crate) struct Pending {
    lane: Option<Reservation>,
    dispatch_failed: bool,
    ready: Option<Result<Completion, LedgerError>>,
}

pub(crate) struct Outcome {
    pub(crate) lane: Reservation,
    pub(crate) receipt: Result<JournalReceipt, LedgerError>,
}

impl Reservation {
    pub(crate) fn new() -> Result<Self, LedgerError> {
        Self::in_pool(&ACTIVE, MAX_WRITERS)
    }

    fn in_pool(active: &'static AtomicUsize, limit: usize) -> Result<Self, LedgerError> {
        Self::with_before(active, limit, || {})
    }

    fn with_before(
        active: &'static AtomicUsize,
        limit: usize,
        mut before: impl FnMut() + Send + 'static,
    ) -> Result<Self, LedgerError> {
        active
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (count < limit).then_some(count + 1)
            })
            .map_err(|_| LedgerError::Capacity)?;
        let slot = Slot(active);
        let (send, receive) = worker::start("protocol-journal-write", move |command| {
            // The slot is held for as long as the worker lives.
            let _slot = &slot;
            before();
            // No Ledger, signer, chain view or live permission is borrowed.
            // The append itself keeps its original lease alive.
            match command {
                Command::Append(append) => append.write().map(Completion::Append),
                Command::Repair(repair) => repair.write().map(Completion::Repair),
                Command::Proposer(stage) => stage.write().map(Completion::Proposer),
            }
        })
        .map_err(|_| LedgerError::Io)?;
        Ok(Self { send, receive })
    }

    #[cfg(test)]
    pub(crate) fn gated() -> (Self, Receiver<()>, SyncSender<()>) {
        let (entered, observe) = sync_channel(1);
        let (release, wait) = sync_channel(1);
        let lane = Self::with_before(&ACTIVE, MAX_WRITERS, move || {
            entered.send(()).unwrap();
            wait.recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
        })
        .unwrap();
        (lane, observe, release)
    }

    /// Gate only the first append; later stages still reuse this same worker.
    #[cfg(test)]
    pub(crate) fn gated_once() -> (Self, Receiver<()>, SyncSender<()>) {
        Self::gated_after(0)
    }

    /// Gate one specific append while retaining the same worker throughout.
    #[cfg(test)]
    pub(crate) fn gated_after(mut preceding: usize) -> (Self, Receiver<()>, SyncSender<()>) {
        let (entered, observe) = sync_channel(1);
        let (release, wait) = sync_channel(1);
        let mut first = true;
        let lane = Self::with_before(&ACTIVE, MAX_WRITERS, move || {
            if preceding > 0 {
                preceding -= 1;
                return;
            }
            if std::mem::take(&mut first) {
                entered.send(()).unwrap();
                wait.recv_timeout(std::time::Duration::from_secs(5))
                    .unwrap();
            }
        })
        .unwrap();
        (lane, observe, release)
    }

    #[cfg(test)]
    pub(crate) fn worker_id(&self) -> std::thread::ThreadId {
        self.receive.thread_id()
    }

    /// Arm a single held effect after an earlier phase has returned this lane.
    #[cfg(test)]
    pub(crate) fn gated_when(
        armed: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> (Self, Receiver<()>, SyncSender<()>) {
        let (entered, observe) = sync_channel(1);
        let (release, wait) = sync_channel(1);
        let lane = Self::with_before(&ACTIVE, MAX_WRITERS, move || {
            if armed.swap(false, Ordering::AcqRel) {
                entered.send(()).unwrap();
                wait.recv_timeout(std::time::Duration::from_secs(5))
                    .unwrap();
            }
        })
        .unwrap();
        (lane, observe, release)
    }

    pub(crate) fn dispatch(self, append: JournalAppend) -> Pending {
        // Consuming the lane permits exactly one in-flight message. No new
        // thread, queue allocation or worker admission happens after compute.
        let dispatch_failed = self.send.try_send(Command::Append(append)).is_err();
        Pending {
            lane: Some(self),
            dispatch_failed,
            ready: None,
        }
    }
    pub(crate) fn dispatch_proposer(self, stage: ProposerStage) -> ProposerPending {
        let dispatch_failed = self.send.try_send(Command::Proposer(stage)).is_err();
        ProposerPending(Pending {
            lane: Some(self),
            dispatch_failed,
            ready: None,
        })
    }
    pub(crate) fn dispatch_repair(self, repair: FileRepair) -> RepairPending {
        let dispatch_failed = self.send.try_send(Command::Repair(repair)).is_err();
        RepairPending(Pending {
            lane: Some(self),
            dispatch_failed,
            ready: None,
        })
    }
}

impl Pending {
    /// Memory-only, non-consuming readiness. Keep the exact receipt and lane
    /// here until their original owner can adopt them on an I/O worker.
    pub(crate) fn ready(&mut self) -> bool {
        if self.ready.is_some() || self.lane.is_none() {
            return true;
        }
        let receipt = if self.dispatch_failed {
            Err(LedgerError::ReopenRequired)
        } else {
            match self.lane.as_ref().expect("checked lane").receive.try_recv() {
                Ok(receipt) => receipt,
                Err(TryRecvError::Empty) => return false,
                Err(TryRecvError::Disconnected) => Err(LedgerError::ReopenRequired),
            }
        };
        self.ready = Some(receipt);
        true
    }

    /// Dropping this handle cannot stop an invoked write. Once no receipt owner
    /// survives, the Ledger's weak ownership witness requires explicit reopen.
    fn poll_raw(&mut self) -> Poll<Result<RawOutcome, LedgerError>> {
        if !self.ready() {
            return Poll::Pending;
        }
        let Some(lane) = self.lane.take() else {
            return Poll::Ready(Err(LedgerError::ReopenRequired));
        };
        let receipt = self
            .ready
            .take()
            .unwrap_or(Err(LedgerError::ReopenRequired));
        Poll::Ready(Ok(RawOutcome { lane, receipt }))
    }

    pub(crate) fn poll(&mut self) -> Poll<Result<Outcome, LedgerError>> {
        self.poll_raw().map(|result| {
            result.map(|outcome| Outcome {
                lane: outcome.lane,
                receipt: outcome.receipt.and_then(|receipt| match receipt {
                    Completion::Append(receipt) => Ok(receipt),
                    Completion::Repair(_) | Completion::Proposer(_) => {
                        Err(LedgerError::ContextMismatch)
                    }
                }),
            })
        })
    }
}

impl RepairPending {
    pub(crate) fn ready(&mut self) -> bool {
        self.0.ready()
    }
    pub(crate) fn poll(&mut self) -> Poll<Result<RepairOutcome, LedgerError>> {
        self.0.poll_raw().map(|result| {
            result.map(|outcome| RepairOutcome {
                lane: outcome.lane,
                receipt: outcome.receipt.and_then(|receipt| match receipt {
                    Completion::Repair(receipt) => Ok(receipt),
                    Completion::Append(_) | Completion::Proposer(_) => {
                        Err(LedgerError::ContextMismatch)
                    }
                }),
            })
        })
    }
}

impl ProposerPending {
    pub(crate) fn ready(&mut self) -> bool {
        self.0.ready()
    }
    pub(crate) fn poll(&mut self) -> Poll<Result<ProposerOutcome, LedgerError>> {
        self.0.poll_raw().map(|result| {
            result.map(|outcome| ProposerOutcome {
                lane: outcome.lane,
                receipt: outcome.receipt.and_then(|receipt| match receipt {
                    Completion::Proposer(receipt) => Ok(receipt),
                    _ => Err(LedgerError::ContextMismatch),
                }),
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn completion_capacity_is_reserved_before_effect_admission() {
        static TEST_ACTIVE: AtomicUsize = AtomicUsize::new(0);
        let lane = Reservation::in_pool(&TEST_ACTIVE, 1).unwrap();
        assert!(matches!(
            Reservation::in_pool(&TEST_ACTIVE, 1),
            Err(LedgerError::Capacity)
        ));
        assert_eq!(TEST_ACTIVE.load(Ordering::Acquire), 1);
        drop(lane);
        let until = crate::clock::Instant::now() + std::time::Duration::from_secs(2);
        while TEST_ACTIVE.load(Ordering::Acquire) != 0 {
            assert!(crate::clock::Instant::now() < until);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(Reservation::in_pool(&TEST_ACTIVE, 1).is_ok());
    }
}
