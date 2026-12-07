//! Ordered public originals and release. This grants no queue or signing authority.
use std::sync::Arc;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Originals,
    Release,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    State,
    Foreign,
    Closed,
}
#[must_use]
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
    issued: bool,
    stopped: bool,
}
impl Default for Sequence {
    fn default() -> Self {
        Self::new()
    }
}
impl Sequence {
    pub fn new() -> Self {
        Self {
            owner: Arc::new(()),
            next: Some(Action::Originals),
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
    /// Already invoked writes are still accounted after stop. No successor
    /// action can then be requested, including when release was already invoked.
    pub fn apply(&mut self, Receipt(r): Receipt) -> Result<bool, Error> {
        if !Arc::ptr_eq(&self.owner, &r.owner) {
            return Err(Error::Foreign);
        }
        if !self.issued || self.next != Some(r.action) {
            return Err(Error::State);
        }
        self.issued = false;
        self.next = match r.action {
            Action::Originals => Some(Action::Release),
            Action::Release => None,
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
    fn original_receipts_order_originals_before_release() {
        let mut s = Sequence::new();
        let mut foreign = Sequence::new();
        let original = s.request().unwrap();
        assert_eq!(original.action(), Action::Originals);
        assert_eq!(
            s.apply(foreign.request().unwrap().complete()),
            Err(Error::Foreign)
        );
        assert!(matches!(s.request(), Err(Error::State)));
        assert_eq!(s.apply(original.complete()), Ok(false));
        let release = s.request().unwrap();
        assert_eq!(release.action(), Action::Release);
        assert_eq!(s.apply(release.complete()), Ok(true));
        assert!(matches!(s.request(), Err(Error::State)));
    }
    #[test]
    fn closure_accounts_each_invoked_fact_without_issuing_another() {
        for phase in [Action::Originals, Action::Release] {
            let mut s = Sequence::new();
            if phase == Action::Release {
                let r = s.request().unwrap();
                s.apply(r.complete()).unwrap();
            }
            let r = s.request().unwrap();
            s.stop();
            assert_eq!(s.apply(r.complete()), Err(Error::Closed));
            assert!(matches!(s.request(), Err(Error::Closed)));
        }
        let mut s = Sequence::new();
        s.stop();
        assert!(matches!(s.request(), Err(Error::Closed)));
    }
}
