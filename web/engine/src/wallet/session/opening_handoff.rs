//! One bounded handoff for public verification or opening, never authority.
use super::*;
use crate::wallet::network_runtime::ExecutionToken;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Weak,
};

struct Notice {
    revision: u64,
    owner: ExecutionToken,
    pending: Weak<AtomicBool>,
}
#[derive(Default)]
pub(super) struct Handoff {
    pending: Option<Notice>,
    yielded_last: bool,
    opening_since_delivery_poll: bool,
}
impl Handoff {
    /// Public verification shares the same single handoff as an opening. A
    /// repeated hint cannot postpone consecutive receive admissions. A negative
    /// early check does not replenish the allowance; the final admission does.
    pub(super) fn try_public_turn(&mut self, eligible: bool) -> bool {
        let yield_now = eligible && !self.yielded_last;
        if yield_now {
            self.yielded_last = true;
        }
        yield_now
    }
    pub(super) fn opening_available(&self) -> bool {
        !self.opening_since_delivery_poll
    }
    pub(super) fn claim_opening(&mut self) -> bool {
        let available = self.opening_available();
        self.opening_since_delivery_poll = true;
        available
    }
    pub(super) fn delivery_polled(&mut self) {
        // Only an actual original public-read poll replenishes this allowance.
        // New requests, snapshots and completed-opening handoffs cannot do so.
        self.opening_since_delivery_poll = false;
    }

    pub(super) fn record(
        &mut self,
        revision: u64,
        owner: ExecutionToken,
        pending: Weak<AtomicBool>,
    ) {
        // Bounded to one notice. Replacing it cannot replenish a spent turn.
        self.pending = Some(Notice {
            revision,
            owner,
            pending,
        });
    }
    fn try_early_turn(&mut self, revision: u64, eligible: bool) -> bool {
        let yield_now = eligible
            && !self.yielded_last
            && self.pending.as_ref().is_some_and(|notice| {
                notice.revision == revision
                    && notice
                        .pending
                        .upgrade()
                        .is_some_and(|pending| pending.load(Ordering::Acquire))
                    && notice.owner.check().is_ok()
            });
        if yield_now {
            self.pending = None;
            self.yielded_last = true;
        }
        // A negative early check is not a receive admission. Chain acquisition
        // releases Member, and an opening may finish before the final boundary.
        // In particular, do not replenish the previous admission's spent turn.
        yield_now
    }
    fn take_turn(&mut self, revision: u64, eligible: bool) -> bool {
        let yield_now = self.try_early_turn(revision, eligible);
        // Even a continuous stream of ready openings/screens cannot postpone two
        // consecutive admissions. The notice is consumed on either outcome.
        self.pending = None;
        self.yielded_last = yield_now;
        yield_now
    }
}
impl SessionState {
    pub(super) fn yield_before_chain_for_public_inbox(&mut self) -> bool {
        let eligible = !self.protocol_storage_pending()
            && !self.wallet_open.pending()
            && !self.signing_continuation_ready()
            && self.member.public_inbox_continuation_ready();
        self.opening_handoff.try_public_turn(eligible)
    }
    fn opening_handoff_eligible(&self) -> bool {
        !self.protocol_storage_pending()
            && !self.wallet_open.pending()
            && !self.member.tally_payment_continuation_pending()
            && !self.member.public_inbox_continuation_ready()
    }
    pub(super) fn yield_before_chain_for_opening(&mut self) -> bool {
        let eligible = self.opening_handoff_eligible();
        self.opening_handoff.try_early_turn(self.revision, eligible)
    }
    pub(super) fn yield_new_receive_for_opening(&mut self) -> bool {
        let eligible = self.opening_handoff_eligible();
        // A pending advisory peer/supply read is not a storage obligation or
        // private continuation. It may yield this one driver admission to
        // a computed opening/screen, or an opening whose owed projection just
        // completed. take_turn consumes the notice and never
        // defers consecutive admissions; the read keeps its original deadline.
        self.opening_handoff.take_turn(self.revision, eligible)
    }
}
