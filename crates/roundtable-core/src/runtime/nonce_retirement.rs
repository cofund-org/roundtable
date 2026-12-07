//! Negative nonce-state ordering. Completion never grants signing authority.
//! Hosts pin the original opening/revision and validate real durable receipts.
//! Active work uses `park`: its claims and saved-result recovery remain intact.
use super::nonce_allocation::{window_key, MarkerKey};
use crate::{
    motion::nonce_window::{self, Id, Scope, WindowId},
    store::nonce_windows::{Record, Retirement as Reason, Window},
};
use std::sync::Arc;

/// Outside every valid 32-position consumed mask.
pub const RETIRED: u64 = 1 << 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Invalid,
    WrongScope,
    State,
    Reply,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Action {
    Installation(Id),
    Preflight(Record),
    Read(MarkerKey),
    Park(MarkerKey),
    Append(Record),
    Remove(MarkerKey),
}
#[derive(Debug, Eq, PartialEq)]
pub enum Value {
    Binding(Id),
    Counter(Option<u64>),
    Done,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Stage {
    Installation,
    Preflight,
    Read,
    Park,
    Retire,
    Remove,
    Clean,
    Done,
    Failed,
}
#[must_use = "retain the original request across its host effect"]
pub struct Request {
    owner: Arc<()>,
    stage: Stage,
    action: Action,
}
impl Request {
    pub fn action(&self) -> &Action {
        &self.action
    }
    /// A host completion claim. The host must validate the actual receipt first.
    pub fn complete(self, value: Value) -> Reply {
        Reply {
            request: self,
            value,
        }
    }
}
#[must_use]
pub struct Reply {
    request: Request,
    value: Value,
}
pub struct Retirement {
    owner: Arc<()>,
    history: Id,
    window: WindowId,
    installation: Option<Id>,
    retired: bool,
    stage: Stage,
    issued: bool,
}
impl Retirement {
    /// The host separately proves no active work still needs this allocation.
    pub fn remove(history: Id, window: &Window, expected: &Scope) -> Result<Self, Error> {
        if history == [0; 32] || !window.descriptor.valid() {
            return Err(Error::Invalid);
        }
        if window.descriptor.scope != *expected {
            return Err(Error::WrongScope);
        }
        Ok(Self {
            owner: Arc::new(()),
            history,
            window: window.descriptor.id(),
            installation: Some(window.descriptor.installation),
            retired: window.retired.is_some(),
            stage: Stage::Installation,
            issued: false,
        })
    }
    /// Only raise an existing readable marker. Absence remains absence; no
    /// journal claim, retirement or cleanup may erase active recovery state.
    pub fn park(history: Id, window: WindowId) -> Result<Self, Error> {
        if history == [0; 32] {
            return Err(Error::Invalid);
        }
        Ok(Self {
            owner: Arc::new(()),
            history,
            window,
            installation: None,
            retired: false,
            stage: Stage::Read,
            issued: false,
        })
    }
    pub fn request(&mut self) -> Result<Request, Error> {
        if self.issued {
            return Err(Error::State);
        }
        let key = window_key(self.history, self.window);
        let action = match self.stage {
            Stage::Installation => Action::Installation(self.history),
            Stage::Preflight => Action::Preflight(self.retirement()),
            Stage::Read => Action::Read(key),
            Stage::Park => Action::Park(key),
            Stage::Retire => Action::Append(self.retirement()),
            Stage::Remove => Action::Remove(key),
            Stage::Clean => Action::Append(Record::Cleaned {
                window: self.window,
            }),
            Stage::Done | Stage::Failed => return Err(Error::State),
        };
        self.issued = true;
        Ok(Request {
            owner: self.owner.clone(),
            stage: self.stage,
            action,
        })
    }
    fn retirement(&self) -> Record {
        Record::Retired {
            window: self.window,
            reason: Reason::Local,
        }
    }
    fn parked(&self) -> Stage {
        if self.installation.is_none() {
            Stage::Done
        } else if self.retired {
            Stage::Remove
        } else {
            Stage::Retire
        }
    }
    /// Foreign same-bytes replies do not consume the original pending request.
    /// Malformed own replies permanently refuse this operation.
    pub fn apply(&mut self, reply: Reply) -> Result<bool, Error> {
        if !Arc::ptr_eq(&self.owner, &reply.request.owner)
            || !self.issued
            || self.stage != reply.request.stage
        {
            return Err(Error::Reply);
        }
        self.issued = false;
        match self.advance(reply.value) {
            Ok(stage) => {
                self.stage = stage;
                Ok(stage == Stage::Done)
            }
            Err(error) => {
                self.stage = Stage::Failed;
                Err(error)
            }
        }
    }
    fn advance(&self, value: Value) -> Result<Stage, Error> {
        Ok(match (self.stage, value) {
            (Stage::Installation, Value::Binding(binding)) if binding != [0; 32] => {
                if self.installation != Some(nonce_window::installation(self.history, binding)) {
                    return Err(Error::WrongScope);
                }
                if self.retired {
                    Stage::Read
                } else {
                    Stage::Preflight
                }
            }
            (Stage::Preflight, Value::Done) => Stage::Read,
            (Stage::Read, Value::Counter(Some(value))) if value < RETIRED => Stage::Park,
            (Stage::Read, Value::Counter(_)) | (Stage::Park, Value::Done) => self.parked(),
            (Stage::Retire, Value::Done) => Stage::Remove,
            (Stage::Remove, Value::Done) => Stage::Clean,
            (Stage::Clean, Value::Done) => Stage::Done,
            _ => return Err(Error::State),
        })
    }
}

#[cfg(test)]
mod tests;
