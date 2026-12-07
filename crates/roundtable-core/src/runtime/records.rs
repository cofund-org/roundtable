//! Exact command-record completion without inventing a durable revision.
//! Receipts originate in the owning adapter after its real durability boundary.
//! No state here authenticates bytes, arbitrates a lease or authorizes signing.
use super::{
    effects::{Error, ReceiptDisposition, State},
    identity::{OwnerGeneration, RecordKey},
    time::{Deadline, Moment},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecordReceipt {
    pub key: RecordKey,
    pub payload: [u8; 32],
}

/// Nonserializable accounting retained by the original adapter while invoked
/// completion is unresolved. There is no retry/reset or restored permit API.
pub struct PendingRecord {
    key: RecordKey,
    deadline: Deadline,
    state: State,
    stopped: bool,
}
impl PendingRecord {
    pub fn offered(key: RecordKey, deadline: Deadline) -> Self {
        Self {
            key,
            deadline,
            state: State::Offered,
            stopped: false,
        }
    }
    pub fn key(&self) -> RecordKey {
        self.key
    }
    pub fn state(&self) -> State {
        self.state
    }
    pub fn needs_completion(&self) -> bool {
        matches!(self.state, State::Invoked | State::Indeterminate)
    }
    pub fn stop(&mut self) {
        self.stopped = true;
        if self.state == State::Offered {
            self.state = State::NotStarted;
        }
    }
    /// The adapter checks the authenticated prior bytes and holds its original
    /// admission guard/lease immediately before invoking the native write.
    pub fn invoke(&mut self, owner: OwnerGeneration, now: Moment) -> Result<(), Error> {
        if self.state != State::Offered {
            return Err(Error::WrongState);
        }
        if self.stopped || owner != self.key.operation().owner() {
            self.stop();
            return Err(Error::Revoked);
        }
        if let Err(error) = self.deadline.check(now) {
            self.stop();
            return Err(Error::Time(error));
        }
        self.state = State::Invoked;
        Ok(())
    }
    pub fn indeterminate(&mut self) -> Result<(), Error> {
        if !self.needs_completion() {
            return Err(Error::WrongState);
        }
        self.stopped = true;
        self.state = State::Indeterminate;
        Ok(())
    }
    fn poison(&mut self) {
        self.stopped = true;
        if matches!(self.state, State::Offered | State::NotStarted) {
            self.state = State::Indeterminate;
        }
    }
    pub fn committed(&mut self, receipt: RecordReceipt) -> Result<ReceiptDisposition, Error> {
        if receipt.key != self.key || receipt.payload != self.key.result() {
            self.poison();
            return Err(Error::Binding);
        }
        if self.state == State::Committed {
            return Ok(ReceiptDisposition::Duplicate);
        }
        if !self.needs_completion() {
            self.poison();
            return Err(Error::WrongState);
        }
        self.state = State::Committed;
        Ok(if self.stopped {
            ReceiptDisposition::RecordedAfterStop
        } else {
            ReceiptDisposition::Recorded
        })
    }
    /// This only resolves effect ordering. Every dependent private operation
    /// still requires its independent live admission and signing gates.
    pub fn can_continue(&self, owner: OwnerGeneration, now: Moment) -> bool {
        self.state == State::Committed
            && !self.stopped
            && owner == self.key.operation().owner()
            && self.deadline.check(now).is_ok()
    }
}

#[cfg(test)]
mod tests;

mod reads;
pub use reads::{PendingRecordRead, RecordReadReceipt};
