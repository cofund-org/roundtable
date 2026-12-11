//! One-shot nonce allocation ordering, without I/O or a signing capability.
//!
//! Each issued request is move-only and bound to this in-memory operation and
//! phase. Hosts retain it across I/O; serialized replies cannot recreate it.
//! Hosts must also pin their original opening/revision and independent marker.
use crate::{
    motion::nonce_window::{self, Descriptor, Id, Scope},
    store::nonce_windows::{Index, Record},
};
use std::sync::Arc;

/// Logical host-marker address. The namespace is derived from the immutable
/// table history; the stream identifies the exact window or allocation counter.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct MarkerKey {
    pub history: Id,
    pub stream: [u8; 16],
}
pub fn allocation_key(history: Id) -> MarkerKey {
    MarkerKey {
        history: nonce_window::digest(b"allocation-marker", &history),
        stream: [0; 16],
    }
}
pub fn window_key(history: Id, stream: [u8; 16]) -> MarkerKey {
    MarkerKey {
        history: nonce_window::digest(b"consumption-marker", &history),
        stream,
    }
}
/// The marker of a Post-quantum static key's SHRINCS positions: one stream per device id this
/// installation drew, in its own namespace (`docs/post-quantum-multisig.md` §4). Its value is
/// the number of positions the key has reserved.
pub fn p2mr_state_key(history: Id, device: &[u8; 20]) -> MarkerKey {
    let mut stream = [0; 16];
    stream.copy_from_slice(&nonce_window::digest(b"p2mr-state-stream", device)[..16]);
    MarkerKey {
        history: nonce_window::digest(b"p2mr-state-marker", &history),
        stream,
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Invalid,
    Capacity,
    WrongScope,
    State,
    Reply,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Action {
    Installation(Id),
    ReadAllocation(MarkerKey),
    InitializeAllocation(MarkerKey),
    Preflight(Record),
    Consume {
        key: MarkerKey,
        previous: u64,
        next: u64,
    },
    ReadWindow(MarkerKey),
    Append(Record),
    InitializeWindow(MarkerKey),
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
    InitialRead,
    Initialize,
    JournalInit,
    Read,
    Preflight,
    Consume,
    WindowRead,
    JournalOpen,
    WindowInit,
    Done,
    Failed,
}

#[must_use = "retain this exact request until its I/O result is accounted"]
pub struct Request {
    owner: Arc<()>,
    stage: Stage,
    action: Action,
}
impl Request {
    pub fn action(&self) -> &Action {
        &self.action
    }
    /// A host's completion claim, not a durable proof. The adapter validates
    /// actual storage receipts before making this claim.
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

pub struct Allocation {
    owner: Arc<()>,
    history: Id,
    initialized: bool,
    installation: Option<Id>,
    last_generation: u64,
    descriptor: Descriptor,
    previous: u64,
    stage: Stage,
    issued: bool,
}
impl Allocation {
    pub fn new(
        history: Id,
        index: &Index,
        scope: Scope,
        salt: Id,
        count: u8,
    ) -> Result<Self, Error> {
        if history == [0; 32]
            || !index.valid()
            || !scope.valid()
            || salt == [0; 32]
            || !(1..=nonce_window::MAX_NONCES).contains(&count)
        {
            return Err(Error::Invalid);
        }
        if !index.can_open() {
            return Err(Error::Capacity);
        }
        Ok(Self {
            owner: Arc::new(()),
            history,
            initialized: index.allocation_initialized,
            installation: index.host_installation,
            last_generation: index.last_generation,
            descriptor: Descriptor {
                scope,
                installation: [0; 32],
                generation: 0,
                salt,
                count,
            },
            previous: 0,
            stage: Stage::Installation,
            issued: false,
        })
    }
    pub fn request(&mut self) -> Result<Request, Error> {
        if self.issued {
            return Err(Error::State);
        }
        let key = allocation_key(self.history);
        let window = window_key(self.history, self.descriptor.id());
        let action = match self.stage {
            Stage::Installation => Action::Installation(self.history),
            Stage::InitialRead | Stage::Read => Action::ReadAllocation(key),
            Stage::Initialize => Action::InitializeAllocation(key),
            Stage::JournalInit => Action::Append(Record::AllocationInitialized),
            Stage::Preflight => Action::Preflight(Record::Opened(self.descriptor.clone())),
            Stage::Consume => Action::Consume {
                key,
                previous: self.previous,
                next: self.descriptor.generation,
            },
            Stage::WindowRead => Action::ReadWindow(window),
            Stage::JournalOpen => Action::Append(Record::Opened(self.descriptor.clone())),
            Stage::WindowInit => Action::InitializeWindow(window),
            Stage::Done | Stage::Failed => return Err(Error::State),
        };
        self.issued = true;
        Ok(Request {
            owner: self.owner.clone(),
            stage: self.stage,
            action,
        })
    }
    /// A foreign reply is rejected without consuming this operation's pending
    /// request. A malformed own reply permanently refuses the operation.
    pub fn apply(&mut self, reply: Reply) -> Result<Option<Descriptor>, Error> {
        if !Arc::ptr_eq(&self.owner, &reply.request.owner)
            || !self.issued
            || self.stage != reply.request.stage
        {
            return Err(Error::Reply);
        }
        self.issued = false;
        let result = self.advance(reply.value);
        if result.is_err() {
            self.stage = Stage::Failed;
        }
        result
    }
    fn advance(&mut self, value: Value) -> Result<Option<Descriptor>, Error> {
        self.stage = match (self.stage, value) {
            (Stage::Installation, Value::Binding(binding)) if binding != [0; 32] => {
                let installation = nonce_window::installation(self.history, binding);
                if self.installation.is_some_and(|old| old != installation) {
                    return Err(Error::WrongScope);
                }
                self.descriptor.installation = installation;
                if self.initialized {
                    Stage::Read
                } else {
                    Stage::InitialRead
                }
            }
            (Stage::InitialRead, Value::Counter(value)) => {
                if value.is_none() {
                    Stage::Initialize
                } else {
                    Stage::JournalInit
                }
            }
            (Stage::Initialize, Value::Done) => Stage::JournalInit,
            (Stage::JournalInit, Value::Done) => Stage::Read,
            (Stage::Read, Value::Counter(Some(previous))) if previous >= self.last_generation => {
                self.previous = previous;
                self.descriptor.generation = previous.checked_add(1).ok_or(Error::Capacity)?;
                Stage::Preflight
            }
            (Stage::Preflight, Value::Done) => Stage::Consume,
            (Stage::Consume, Value::Done) => Stage::WindowRead,
            (Stage::WindowRead, Value::Counter(None)) => Stage::JournalOpen,
            (Stage::JournalOpen, Value::Done) => Stage::WindowInit,
            (Stage::WindowInit, Value::Done) => {
                self.stage = Stage::Done;
                return Ok(Some(self.descriptor.clone()));
            }
            _ => return Err(Error::State),
        };
        Ok(None)
    }
}

#[cfg(test)]
mod tests;
