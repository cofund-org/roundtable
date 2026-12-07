//! Reconcile host bits and retain authenticated negative evidence. No outcome
//! grants a private claim. Hosts pin the original opening/revision and validate
//! durable append receipts before completing requests. Marker failures are
//! values: they must not suppress a journal write already owed by public proof.
use super::{
    nonce_allocation::{window_key, MarkerKey},
    nonce_retirement::RETIRED,
};
use crate::{
    motion::nonce_window::{self, Id, Scope, WindowId},
    store::nonce_windows::{Record, Retirement, Window},
};
use std::sync::Arc;

/// Why the host could not answer. A failed write may have taken effect.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MarkerError {
    /// Unconfirmed operation; a failed write may have taken effect.
    Unavailable,
    /// Would lower a marker, reuse a claim or change a bound manifest.
    Refused,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Invalid,
    WrongScope,
    Unknown,
    Retired,
    Marker(MarkerError),
    State,
    Reply,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Burn {
    /// Already unavailable in this history, or no live local window.
    Nothing,
    /// Unavailability is journaled. This does not assert a successful host write.
    Burned,
    /// A different local claim overlaps the proof; the window is retired.
    Conflict,
}
#[derive(Debug, Eq, PartialEq)]
pub enum Outcome {
    Window(Box<Window>),
    Burn(Burn),
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Write {
    pub act: Option<Id>,
    pub record: Record,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Action {
    ReadWindow(WindowId),
    Installation(Id),
    ReadMarker(MarkerKey),
    Park(MarkerKey),
    Consume {
        key: MarkerKey,
        previous: u64,
        next: u64,
    },
    Preflight(Write),
    Append(Write),
}
#[derive(Debug, Eq, PartialEq)]
pub enum Value {
    Window(Option<Window>),
    Binding(Result<Id, MarkerError>),
    Counter(Result<Option<u64>, MarkerError>),
    Marker(Result<(), MarkerError>),
    Done,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Stage {
    Initial,
    Installation,
    ReadMarker,
    AppendUnknown,
    FinalRead,
    FinalInstallation,
    BurnRead,
    PreflightBurn,
    Consume,
    AppendBurn,
    PreflightConflict,
    ReadPark,
    Park,
    AppendRetired,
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
    /// Host completion claim, after checking the actual durable receipt.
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
#[derive(Clone, Copy)]
struct Proof {
    mask: u32,
    owner: Id,
    transcript: Id,
}
pub struct Evidence {
    owner: Arc<()>,
    history: Id,
    id: WindowId,
    expected: Scope,
    act: Option<Id>,
    proof: Option<Proof>,
    stage: Stage,
    issued: bool,
    window: Option<Window>,
    host: Option<u32>,
    write: Option<Write>,
    conflict: bool,
}
impl Evidence {
    pub fn reconcile(
        history: Id,
        id: WindowId,
        expected: Scope,
        act: Option<Id>,
    ) -> Result<Self, Error> {
        Self::new(history, id, expected, act, None)
    }
    pub fn burn(
        history: Id,
        id: WindowId,
        expected: Scope,
        mask: u32,
        owner: Id,
        transcript: Id,
    ) -> Result<Self, Error> {
        Self::new(
            history,
            id,
            expected,
            None,
            Some(Proof {
                mask,
                owner,
                transcript,
            }),
        )
    }
    fn new(
        history: Id,
        id: WindowId,
        expected: Scope,
        act: Option<Id>,
        proof: Option<Proof>,
    ) -> Result<Self, Error> {
        if history == [0; 32] {
            return Err(Error::Invalid);
        }
        Ok(Self {
            owner: Arc::new(()),
            history,
            id,
            expected,
            act,
            proof,
            stage: Stage::Initial,
            issued: false,
            window: None,
            host: None,
            write: None,
            conflict: false,
        })
    }
    pub fn request(&mut self) -> Result<Request, Error> {
        if self.issued {
            return Err(Error::State);
        }
        let key = window_key(self.history, self.id);
        let action = match self.stage {
            Stage::Initial | Stage::FinalRead | Stage::BurnRead => Action::ReadWindow(self.id),
            Stage::Installation | Stage::FinalInstallation => Action::Installation(self.history),
            Stage::ReadMarker | Stage::ReadPark => Action::ReadMarker(key),
            Stage::Park => Action::Park(key),
            Stage::PreflightConflict | Stage::PreflightBurn => {
                Action::Preflight(self.write.clone().ok_or(Error::State)?)
            }
            Stage::AppendUnknown | Stage::AppendBurn | Stage::AppendRetired => {
                Action::Append(self.write.clone().ok_or(Error::State)?)
            }
            Stage::Consume => {
                let used = self.window.as_ref().ok_or(Error::State)?.used();
                let mask = self.proof.ok_or(Error::State)?.mask;
                Action::Consume {
                    key,
                    previous: u64::from(used),
                    next: u64::from(used | mask),
                }
            }
            Stage::Done | Stage::Failed => return Err(Error::State),
        };
        self.issued = true;
        Ok(Request {
            owner: self.owner.clone(),
            stage: self.stage,
            action,
        })
    }
    /// Foreign replies do not consume our pending request. Invalid own replies
    /// permanently refuse this operation; nothing is retried after ambiguity.
    pub fn apply(&mut self, reply: Reply) -> Result<Option<Outcome>, Error> {
        if !Arc::ptr_eq(&self.owner, &reply.request.owner)
            || !self.issued
            || self.stage != reply.request.stage
        {
            return Err(Error::Reply);
        }
        self.issued = false;
        match self.advance(reply.value) {
            Ok(outcome) => {
                if outcome.is_some() {
                    self.stage = Stage::Done;
                }
                Ok(outcome)
            }
            Err(error) => {
                self.stage = Stage::Failed;
                Err(error)
            }
        }
    }
    fn set_write(&mut self, record: Record) {
        self.write = Some(Write {
            act: self.act,
            record,
        });
    }
    fn checked(&self, window: Option<Window>) -> Result<Window, Error> {
        let window = window.ok_or(Error::Unknown)?;
        if window.retired.is_some() {
            return Err(Error::Retired);
        }
        if !window.valid() || window.descriptor.id() != self.id {
            return Err(Error::Invalid);
        }
        if !self.expected.valid() || window.descriptor.scope != self.expected {
            return Err(Error::WrongScope);
        }
        Ok(window)
    }
    fn binding(&self, value: Result<Id, MarkerError>) -> Result<(), Error> {
        let binding = value.map_err(Error::Marker)?;
        if binding == [0; 32] {
            return Err(Error::Marker(MarkerError::Unavailable));
        }
        if self
            .window
            .as_ref()
            .ok_or(Error::State)?
            .descriptor
            .installation
            != nonce_window::installation(self.history, binding)
        {
            return Err(Error::WrongScope);
        }
        Ok(())
    }
    fn host_failure(&mut self, error: Error) -> Result<Option<Outcome>, Error> {
        if self.proof.is_some() {
            match error {
                Error::Marker(_) | Error::WrongScope => {
                    self.host = None;
                    self.stage = Stage::BurnRead;
                    return Ok(None);
                }
                Error::Retired => return Ok(Some(Outcome::Burn(Burn::Burned))),
                _ => {}
            }
        }
        Err(error)
    }
    fn advance(&mut self, value: Value) -> Result<Option<Outcome>, Error> {
        match (self.stage, value) {
            (Stage::Initial, Value::Window(window)) => {
                if self.proof.is_some() && window.as_ref().is_none_or(|w| w.retired.is_some()) {
                    return Ok(Some(Outcome::Burn(Burn::Nothing)));
                }
                let window = self.checked(window)?;
                if let Some(proof) = self.proof {
                    if proof.mask == 0 || proof.mask & !window.descriptor.full_mask() != 0 {
                        return Err(Error::Invalid);
                    }
                    if window.claims.iter().any(|c| {
                        c.mask & proof.mask != 0
                            && (c.owner != proof.owner || c.transcript != proof.transcript)
                    }) {
                        self.conflict = true;
                        self.set_write(Record::Retired {
                            window: self.id,
                            reason: Retirement::Local,
                        });
                        self.stage = Stage::PreflightConflict;
                        return Ok(None);
                    }
                    if proof.mask & !window.used() == 0 {
                        return Ok(Some(Outcome::Burn(Burn::Nothing)));
                    }
                }
                self.window = Some(window);
                self.stage = Stage::Installation;
            }
            (Stage::Installation, Value::Binding(value)) => {
                if let Err(error) = self.binding(value) {
                    return self.host_failure(error);
                }
                self.stage = Stage::ReadMarker;
            }
            (Stage::ReadMarker, Value::Counter(value)) => {
                let value = match value {
                    Ok(value) => value,
                    Err(error) => return self.host_failure(Error::Marker(error)),
                };
                let window = self.window.as_ref().ok_or(Error::State)?;
                let known = window.used();
                let reason = match value {
                    None => Retirement::MarkerMissing,
                    Some(RETIRED) => Retirement::Local,
                    Some(value) if value > u64::from(window.descriptor.full_mask()) => {
                        Retirement::MarkerInvalid
                    }
                    Some(value) if value as u32 & known != known => Retirement::MarkerBehind,
                    Some(value) => {
                        let unknown = value as u32 & !known;
                        self.stage = if unknown == 0 {
                            Stage::FinalRead
                        } else {
                            self.set_write(Record::Skipped {
                                window: self.id,
                                mask: unknown,
                            });
                            Stage::AppendUnknown
                        };
                        return Ok(None);
                    }
                };
                self.set_write(Record::Retired {
                    window: self.id,
                    reason,
                });
                self.stage =
                    if matches!(reason, Retirement::MarkerBehind | Retirement::MarkerInvalid) {
                        Stage::ReadPark
                    } else {
                        Stage::AppendRetired
                    };
            }
            (Stage::AppendUnknown, Value::Done) => {
                self.stage = Stage::FinalRead;
            }
            (Stage::FinalRead, Value::Window(window)) => {
                self.window = Some(match self.checked(window) {
                    Ok(window) => window,
                    Err(error) => return self.host_failure(error),
                });
                self.stage = Stage::FinalInstallation;
            }
            (Stage::FinalInstallation, Value::Binding(value)) => {
                if let Err(error) = self.binding(value) {
                    return self.host_failure(error);
                }
                let window = self.window.as_ref().ok_or(Error::State)?;
                if self.proof.is_none() {
                    return Ok(Some(Outcome::Window(Box::new(window.clone()))));
                }
                self.host = Some(window.used());
                self.stage = Stage::BurnRead;
            }
            (Stage::BurnRead, Value::Window(window)) => {
                let window = self.checked(window)?;
                let missing = self.proof.ok_or(Error::State)?.mask & !window.used();
                if missing == 0 {
                    return Ok(Some(Outcome::Burn(Burn::Burned)));
                }
                self.window = Some(window);
                self.set_write(Record::Skipped {
                    window: self.id,
                    mask: missing,
                });
                self.stage = Stage::PreflightBurn;
            }
            (Stage::PreflightBurn, Value::Done) => {
                self.stage = if self.host == Some(self.window.as_ref().ok_or(Error::State)?.used())
                {
                    Stage::Consume
                } else {
                    Stage::AppendBurn
                };
            }
            (Stage::Consume, Value::Marker(_)) => {
                self.stage = Stage::AppendBurn;
            }
            (Stage::AppendBurn, Value::Done) => return Ok(Some(Outcome::Burn(Burn::Burned))),
            (Stage::PreflightConflict, Value::Done) => {
                self.stage = Stage::ReadPark;
            }
            (Stage::ReadPark, Value::Counter(value)) => {
                self.stage = if matches!(value, Ok(Some(v)) if v < RETIRED) {
                    Stage::Park
                } else {
                    Stage::AppendRetired
                };
            }
            (Stage::Park, Value::Marker(_)) => {
                self.stage = Stage::AppendRetired;
            }
            (Stage::AppendRetired, Value::Done) => {
                return if self.proof.is_some() {
                    Ok(Some(Outcome::Burn(if self.conflict {
                        Burn::Conflict
                    } else {
                        Burn::Burned
                    })))
                } else {
                    Err(Error::Retired)
                };
            }
            _ => return Err(Error::State),
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests;
