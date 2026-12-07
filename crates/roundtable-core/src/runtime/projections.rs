//! Completion accounting for one public SQL projection. Only the owning
//! adapter reports facts; these values contain no live/private signing permit.
use super::{
    effects::{Error, ReceiptDisposition},
    identity::{OwnerGeneration, ProjectionKey},
    time::{Deadline, Moment},
};
use crate::store::tally_projection::Fact;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Receipt {
    pub key: ProjectionKey,
    pub fact: Fact,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Offered,
    Invoked,
    Unchanged,
    Committed,
    NotStarted,
    Aborted,
    Indeterminate,
    /// Exact resulting state was observed after uncertainty. This does not
    /// claim that this invocation committed and never permits live continuation.
    Reconciled,
}

pub struct Pending {
    key: ProjectionKey,
    deadline: Deadline,
    state: State,
    stopped: bool,
}
impl Pending {
    pub fn offered(key: ProjectionKey, deadline: Deadline) -> Self {
        Self {
            key,
            deadline,
            state: State::Offered,
            stopped: false,
        }
    }
    pub fn key(&self) -> ProjectionKey {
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
    /// Original owner/revoke guard and read validation must remain held from
    /// this transition through actual invocation, with no intervening yield.
    pub fn invoke(&mut self, owner: OwnerGeneration, now: Moment) -> Result<(), Error> {
        if self.state != State::Offered {
            return Err(Error::WrongState);
        }
        if self.stopped || owner != self.key.operation().owner() {
            self.stop();
            return Err(Error::Revoked);
        }
        if let Err(e) = self.deadline.check(now) {
            self.stop();
            return Err(Error::Time(e));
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
    /// The native adapter positively observed that the mutation body did not
    /// run. A lost reply or cancellation alone can never take this transition.
    pub fn not_invoked(&mut self) -> Result<(), Error> {
        if self.state != State::Invoked {
            return Err(Error::WrongState);
        }
        self.stopped = true;
        self.state = State::NotStarted;
        Ok(())
    }
    /// Require positive rollback evidence from the native transaction adapter.
    /// A timeout or missing reply cannot take this transition.
    pub fn aborted(&mut self) -> Result<(), Error> {
        if self.state != State::Invoked {
            return Err(Error::WrongState);
        }
        self.stopped = true;
        self.state = State::Aborted;
        Ok(())
    }
    fn poison(&mut self) {
        self.stopped = true;
        if matches!(
            self.state,
            State::Offered | State::NotStarted | State::Aborted
        ) {
            self.state = State::Indeterminate;
        }
    }
    pub fn completed(&mut self, receipt: Receipt) -> Result<ReceiptDisposition, Error> {
        if receipt.key != self.key
            || receipt.fact.plan() != self.key.plan()
            || receipt.fact.validate().is_err()
        {
            self.poison();
            return Err(Error::Binding);
        }
        let state = match receipt.fact {
            Fact::Unchanged(_) => State::Unchanged,
            Fact::Committed(_) => State::Committed,
        };
        if self.state == state {
            return Ok(ReceiptDisposition::Duplicate);
        }
        if !self.needs_completion() {
            self.poison();
            return Err(Error::WrongState);
        }
        self.state = state;
        Ok(if self.stopped {
            ReceiptDisposition::RecordedAfterStop
        } else {
            ReceiptDisposition::Recorded
        })
    }
    /// Positive exact-state observation by a same-history adapter. Readback is
    /// deliberately distinct from a commit receipt and cannot restart this job.
    pub fn reconciled(&mut self, key: ProjectionKey, rows: [u8; 32]) -> Result<(), Error> {
        if key != self.key || rows != self.key.plan().after() {
            self.poison();
            return Err(Error::Binding);
        }
        if !self.needs_completion() {
            return Err(Error::WrongState);
        }
        self.stopped = true;
        self.state = State::Reconciled;
        Ok(())
    }
    pub fn can_continue(&self, owner: OwnerGeneration, now: Moment) -> bool {
        matches!(self.state, State::Unchanged | State::Committed)
            && !self.stopped
            && owner == self.key.operation().owner()
            && self.deadline.check(now).is_ok()
    }
}

#[cfg(test)]
mod tests;
