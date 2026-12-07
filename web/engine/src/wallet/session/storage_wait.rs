//! What a loop waiting for this session's protocol storage is waiting for.
//!
//! Protocol storage can be pending for two different reasons, and a loop waits
//! for each differently (`crate::wallet::wait`):
//!
//! - Work this session has already handed to its own storage workers: a Tally
//!   receive, a receipt adoption, a wallet opening. It is done once those
//!   workers have run and a poll has taken the result. The loop waits with
//!   `wait::again`: natively it sleeps while the worker threads run, and in a
//!   browser, which has no other thread, it runs the queued work in place.
//! - Anything only someone else can change: another job's preparation lane, a
//!   worker pool held by effects that are not this thread's to run, a
//!   completion that is not ready. The loop waits with `wait::pause`, which a
//!   browser cannot do; a loop that has done nothing irreversible yet then
//!   hands its untouched input back to its owner, which tries again at its
//!   next poll.
//!
//! [`SessionState::storage_wait`] polls the workers once and says which of the
//! two applies. The wallet scan's adoption, a payment's binding, the command
//! journal's opening, a recovery read and a review restore used to pause for
//! both, so in a browser they gave up on storage work that running the queue
//! would have finished: a payment's wallet check then said "The Bitcoin check
//! timed out".

use super::tally_storage::TallyStep;
use super::*;

/// What a loop waiting for protocol storage waits for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum StorageWait {
    /// Nothing is pending.
    Settled,
    /// This session's own storage workers hold the work, or the next poll goes
    /// on by itself.
    Queued,
    /// Only someone else can change it.
    Later,
}

impl StorageWait {
    /// Wait one `slice` for this, after releasing `held`: every guard the caller
    /// still holds, so that the workers a browser runs in place can take the
    /// session.
    ///
    /// # Errors
    /// [`crate::wallet::wait::Spent`] for a `Later` wait on a platform that cannot
    /// wait (a browser). The caller has not waited.
    #[cfg_attr(test, track_caller)]
    pub(super) fn wait(
        self,
        held: impl Sized,
        slice: Duration,
    ) -> Result<(), crate::wallet::wait::Spent> {
        drop(held);
        match self {
            Self::Settled => Ok(()),
            Self::Queued => {
                crate::wallet::wait::again(slice);
                Ok(())
            }
            Self::Later => crate::wallet::wait::pause(slice),
        }
    }
}

/// Which protocol storage a loop waits for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Settle {
    /// The Member's journal only. A preparation lane does not stop this wait,
    /// though nothing is polled while one is held.
    Journal,
    /// The preparation lane and the journal.
    Protocol,
    /// The lane, the journal and the wallet opening: what
    /// `poll_storage_completion` waits for.
    Wallet,
}

impl SessionState {
    /// Poll this session's storage workers once and say what a loop waiting for
    /// `settle` waits for. The poll only accounts for work already handed to the
    /// workers, under the owner captured with it; it starts no new operation.
    /// `Settle::Wallet` takes exactly the steps of `poll_storage_completion`.
    ///
    /// # Errors
    /// A report from the workers' poll: a refused or failed stage, or a retained
    /// adoption failure.
    pub(super) fn storage_wait(
        &mut self,
        original: &Arc<Mutex<SessionState>>,
        settle: Settle,
    ) -> Result<StorageWait, BrowserError> {
        match settle {
            Settle::Journal if !self.protocol_journal_pending() => return Ok(StorageWait::Settled),
            Settle::Protocol if !self.protocol_storage_pending() => {
                return Ok(StorageWait::Settled)
            }
            _ => {}
        }
        // The original preparation worker owns marker, SQL and retained review.
        // Nothing adopts competing protocol work in that interval, and only the
        // holder's own later poll releases the lane.
        if self.preparation_commit.pending() {
            return Ok(StorageWait::Later);
        }

        match self.tally_step(original)? {
            TallyStep::Settled => {}
            TallyStep::Running | TallyStep::Advanced => return Ok(StorageWait::Queued),
            // A full pool frees as the effects holding it run. Where they are
            // queued for this thread (a browser), running them is the wait.
            TallyStep::Blocked if crate::wallet::native_task::queued() => {
                return Ok(StorageWait::Queued)
            }
            TallyStep::Blocked => return Ok(StorageWait::Later),
        }

        if settle == Settle::Wallet {
            // A wallet-open failure must not strand a preceding journal receipt.
            self.poll_wallet_open()?;
            if self.wallet_open.running() {
                return Ok(StorageWait::Queued);
            }
            if self.wallet_open.pending() {
                return Ok(StorageWait::Later);
            }
        }
        Ok(if self.protocol_journal_pending() {
            StorageWait::Later
        } else {
            StorageWait::Settled
        })
    }

    /// [`Self::storage_wait`] for a waiter that queued none of the work it waits
    /// for: a payment's binding, the command journal's opening, a recovery read,
    /// a review restore. These waited for some other poller (a relay turn, the
    /// app's storage refresh) to account for the work; now they account for it
    /// themselves. A one-time report from that poll (an ended admission, a
    /// refused stage) belongs to the operation that queued the work, as it did
    /// when the other poller collected it: the Member keeps its consequences,
    /// and this waiter's own reads still refuse a store left unusable. So the
    /// waiter goes on waiting for storage to settle. Only a retained adoption
    /// failure, reported on every poll, ends the wait.
    ///
    /// # Errors
    /// A retained adoption failure.
    pub(super) fn settle_unowned(
        &mut self,
        original: &Arc<Mutex<SessionState>>,
        settle: Settle,
    ) -> Result<StorageWait, BrowserError> {
        debug_assert_ne!(settle, Settle::Wallet);
        match self.storage_wait(original, settle) {
            Err(_report) if self.tally_storage.failure().is_none() => {
                #[cfg(debug_assertions)]
                if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                    eprintln!("Tally storage report left to its operation: {_report:?}");
                }
                let pending = match settle {
                    Settle::Journal => self.protocol_journal_pending(),
                    Settle::Protocol | Settle::Wallet => self.protocol_storage_pending(),
                };
                Ok(if pending {
                    StorageWait::Queued
                } else {
                    StorageWait::Settled
                })
            }
            result => result,
        }
    }
}
