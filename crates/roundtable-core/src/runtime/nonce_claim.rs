//! Strict nonce claims: a confirmed consume followed by its own durable record.
//! Reconciliation can add negative evidence but never substitutes for a claim.
//! Cancellation stops new consumes; an already successful consume still owes
//! its exact append. Completion reports a claim fact, not signing permission.
use super::nonce_evidence::{self as evidence, Action, MarkerError, Value, Write};
use crate::{
    motion::nonce_window::{self, Id, Scope, WindowId},
    store::nonce_windows::{Claim as Binding, Record, Window},
};
use std::sync::Arc;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Window(evidence::Error),
    Used,
    Closed,
    State,
    Reply,
}
impl From<evidence::Error> for Error {
    fn from(e: evidence::Error) -> Self {
        Self::Window(e)
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Stage {
    Initial,
    Installation,
    Reconcile,
    Preflight,
    Consume,
    Append,
    Done,
    Failed,
}
#[must_use = "retain this exact request through its original effect"]
pub struct Request {
    owner: Arc<()>,
    stage: Stage,
    action: Action,
    inner: Option<evidence::Request>,
}
impl Request {
    pub fn action(&self) -> &Action {
        &self.action
    }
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
pub struct Claim {
    owner: Arc<()>,
    history: Id,
    id: WindowId,
    scope: Scope,
    binding: Binding,
    act: Option<Id>,
    stage: Stage,
    issued: bool,
    stopped: bool,
    window: Option<Window>,
    inner: Option<evidence::Evidence>,
}
impl Claim {
    pub fn new(
        history: Id,
        id: WindowId,
        scope: Scope,
        binding: Binding,
        act: Option<Id>,
    ) -> Result<Self, Error> {
        if history == [0; 32] {
            return Err(evidence::Error::Invalid.into());
        }
        Ok(Self {
            owner: Arc::new(()),
            history,
            id,
            scope,
            binding,
            act,
            stage: Stage::Initial,
            issued: false,
            stopped: false,
            window: None,
            inner: None,
        })
    }
    pub fn consuming(&self) -> bool {
        self.stage == Stage::Consume
    }
    pub fn stop(&mut self) {
        self.stopped = true;
    }
    fn write(&self) -> Write {
        Write {
            act: self.act,
            record: Record::Claimed {
                window: self.id,
                claim: self.binding,
            },
        }
    }
    pub fn request(&mut self) -> Result<Request, Error> {
        if self.issued {
            return Err(Error::State);
        }
        if self.stopped && !matches!(self.stage, Stage::Reconcile | Stage::Append) {
            self.stage = Stage::Failed;
            return Err(Error::Closed);
        }
        let mut inner = None;
        let action = match self.stage {
            Stage::Initial => Action::ReadWindow(self.id),
            Stage::Installation => Action::Installation(self.history),
            Stage::Reconcile => {
                let request = self.inner.as_mut().ok_or(Error::State)?.request()?;
                let action = request.action().clone();
                inner = Some(request);
                action
            }
            Stage::Preflight => Action::Preflight(self.write()),
            Stage::Consume => {
                let used = self.window.as_ref().ok_or(Error::State)?.used();
                Action::Consume {
                    key: super::nonce_allocation::window_key(self.history, self.id),
                    previous: u64::from(used),
                    next: u64::from(used | self.binding.mask),
                }
            }
            Stage::Append => Action::Append(self.write()),
            Stage::Done | Stage::Failed => return Err(Error::State),
        };
        self.issued = true;
        Ok(Request {
            owner: self.owner.clone(),
            stage: self.stage,
            action,
            inner,
        })
    }
    /// False means another effect is required. True means the exact claim append
    /// completed; a caller still needs all original live gates before signing.
    pub fn apply(&mut self, reply: Reply) -> Result<bool, Error> {
        if !Arc::ptr_eq(&self.owner, &reply.request.owner)
            || !self.issued
            || reply.request.stage != self.stage
        {
            return Err(Error::Reply);
        }
        self.issued = false;
        match self.advance(reply) {
            Ok(done) => {
                if done {
                    self.stage = Stage::Done;
                }
                Ok(done)
            }
            Err(error) => {
                self.stage = Stage::Failed;
                Err(error)
            }
        }
    }
    fn advance(&mut self, reply: Reply) -> Result<bool, Error> {
        if self.stage == Stage::Reconcile {
            let inner = reply.request.inner.ok_or(Error::State)?;
            let Some(outcome) = self
                .inner
                .as_mut()
                .ok_or(Error::State)?
                .apply(inner.complete(reply.value))?
            else {
                return Ok(false);
            };
            let evidence::Outcome::Window(window) = outcome else {
                return Err(Error::State);
            };
            self.inner = None;
            if self.stopped {
                return Err(Error::Closed);
            }
            if window.used() & self.binding.mask != 0 {
                return Err(Error::Used);
            }
            self.window = Some(*window);
            self.stage = Stage::Preflight;
            return Ok(false);
        }
        match (self.stage, reply.value) {
            (Stage::Initial, Value::Window(window)) => {
                let window = window.ok_or(evidence::Error::Unknown)?;
                if window.retired.is_some() {
                    return Err(evidence::Error::Retired.into());
                }
                if !window.valid() || window.descriptor.id() != self.id {
                    return Err(evidence::Error::Invalid.into());
                }
                if !self.scope.valid() || window.descriptor.scope != self.scope {
                    return Err(evidence::Error::WrongScope.into());
                }
                self.window = Some(window);
                self.stage = Stage::Installation;
            }
            (Stage::Installation, Value::Binding(binding)) => {
                let binding = binding.map_err(evidence::Error::Marker)?;
                if binding == [0; 32] {
                    return Err(evidence::Error::Marker(MarkerError::Unavailable).into());
                }
                let window = self.window.as_ref().ok_or(Error::State)?;
                if window.descriptor.installation
                    != nonce_window::installation(self.history, binding)
                {
                    return Err(evidence::Error::WrongScope.into());
                }
                if self.binding.mask == 0
                    || self.binding.mask & !window.descriptor.full_mask() != 0
                    || self.binding.owner == [0; 32]
                    || self.binding.transcript == [0; 32]
                {
                    return Err(evidence::Error::Invalid.into());
                }
                self.inner = Some(evidence::Evidence::reconcile(
                    self.history,
                    self.id,
                    self.scope.clone(),
                    self.act,
                )?);
                self.stage = Stage::Reconcile;
            }
            (Stage::Preflight, Value::Done) => self.stage = Stage::Consume,
            (Stage::Consume, Value::Marker(result)) => {
                result.map_err(evidence::Error::Marker)?;
                // This duty survives stop(), even if the live owner ended while
                // the host operation was in flight. Never repeat this consume.
                self.stage = Stage::Append;
            }
            (Stage::Append, Value::Done) => return Ok(true),
            _ => return Err(Error::State),
        }
        Ok(false)
    }
}
#[cfg(test)]
mod tests;
