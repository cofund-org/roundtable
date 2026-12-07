//! Ordered public preparation effects. Completion is a storage fact, never a
//! nonce claim or permission to sign. The host owns validation and exact I/O.
use std::sync::Arc;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    PaymentBudget,
    Payment,
    Capacity,
    Child(u8),
    Consent,
    Prepared,
    Dependencies,
    DeliveryBudget,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Invalid,
    State,
    Foreign,
    Closed,
}

#[must_use = "retain through the exact original effect"]
pub struct Request {
    owner: Arc<()>,
    action: Action,
}
impl Request {
    pub fn action(&self) -> Action {
        self.action
    }
    pub fn complete(self) -> Receipt {
        Receipt(self)
    }
}
#[must_use]
pub struct Receipt(Request);

pub struct Sequence {
    owner: Arc<()>,
    next: Option<Action>,
    members: u8,
    issued: bool,
    stopped: bool,
}
impl Sequence {
    pub fn consent(members: u8) -> Result<Self, Error> {
        if !(2..=20).contains(&members) {
            return Err(Error::Invalid);
        }
        Ok(Self::new(Action::PaymentBudget, members))
    }
    pub fn prepared() -> Self {
        Self::new(Action::Prepared, 0)
    }
    pub fn delivery() -> Self {
        Self::new(Action::Dependencies, 0)
    }
    fn new(action: Action, members: u8) -> Self {
        Self {
            owner: Arc::new(()),
            next: Some(action),
            members,
            issued: false,
            stopped: false,
        }
    }
    pub fn stop(&mut self) {
        self.stopped = true;
    }
    pub fn request(&mut self) -> Result<Request, Error> {
        if self.stopped {
            return Err(Error::Closed);
        }
        if self.issued {
            return Err(Error::State);
        }
        let action = self.next.ok_or(Error::State)?;
        self.issued = true;
        Ok(Request {
            owner: self.owner.clone(),
            action,
        })
    }
    /// Adopt an already invoked duty even after stop. No further action can be
    /// issued after stop, including when this was the final durable write.
    pub fn apply(&mut self, Receipt(request): Receipt) -> Result<bool, Error> {
        if !Arc::ptr_eq(&self.owner, &request.owner) {
            return Err(Error::Foreign);
        }
        if !self.issued || self.next != Some(request.action) {
            return Err(Error::State);
        }
        self.issued = false;
        self.next = match request.action {
            Action::PaymentBudget => Some(Action::Payment),
            Action::Payment => Some(Action::Capacity),
            Action::Capacity => Some(Action::Child(0)),
            Action::Child(seat) if seat + 1 < self.members => Some(Action::Child(seat + 1)),
            Action::Child(_) => Some(Action::Consent),
            Action::Dependencies => Some(Action::DeliveryBudget),
            Action::Consent | Action::Prepared | Action::DeliveryBudget => None,
        };
        if self.stopped {
            return Err(Error::Closed);
        }
        Ok(self.next.is_none())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn consent_follows_every_child_and_accepts_only_original_receipts() {
        let mut sequence = Sequence::consent(3).unwrap();
        let mut foreign = Sequence::consent(3).unwrap();
        let receipt = foreign.request().unwrap().complete();
        let request = sequence.request().unwrap();
        assert_eq!(sequence.apply(receipt), Err(Error::Foreign));
        assert!(!sequence.apply(request.complete()).unwrap());
        let expected = [
            Action::Payment,
            Action::Capacity,
            Action::Child(0),
            Action::Child(1),
            Action::Child(2),
            Action::Consent,
        ];
        for action in expected {
            let request = sequence.request().unwrap();
            assert_eq!(request.action(), action);
            assert!(matches!(sequence.request(), Err(Error::State)));
            assert_eq!(
                sequence.apply(request.complete()),
                Ok(action == Action::Consent)
            );
        }
        assert!(matches!(sequence.request(), Err(Error::State)));
    }
    #[test]
    fn stopped_final_write_is_adoptable_but_never_a_live_completion() {
        let mut sequence = Sequence::prepared();
        let request = sequence.request().unwrap();
        sequence.stop();
        assert_eq!(sequence.apply(request.complete()), Err(Error::Closed));
        assert!(matches!(sequence.request(), Err(Error::Closed)));
        let mut sequence = Sequence::delivery();
        sequence.stop();
        assert!(matches!(sequence.request(), Err(Error::Closed)));
    }
}
