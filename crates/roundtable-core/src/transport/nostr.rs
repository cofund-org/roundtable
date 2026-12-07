//! Send evidence for one exact Nostr request, without I/O or protocol authority.
//!
//! Hosts bind these ephemeral tokens to their actual connection/owner, enforce
//! the original deadline at codec admission and after decoding, and revoke on
//! loss or replacement. Callers still authenticate and process every reply,
//! require complete history, and check durable negative facts. Neither receipt
//! class establishes retention, consent, or permission to sign.
pub mod probe;

use std::sync::{
    atomic::{AtomicBool, AtomicU8, Ordering},
    Arc,
};

/// Selected once for a driver generation. It cannot change after a failed send.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EvidenceClass {
    LocalFlushed,
    CorrelatedResponse,
}

/// Exact wire identity; subscription IDs have Roundtable's fixed ASCII form.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestId {
    Subscription([u8; 36]),
    Authentication([u8; 32]),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Purpose {
    Live,
    Interactive,
    Finite,
    Authentication,
    Keepalive,
}

#[derive(Clone)]
pub struct ConnectionToken(Arc<AtomicBool>);
#[derive(Clone)]
pub struct OwnerToken(Arc<AtomicBool>);
macro_rules! token {
    ($name:ident) => {
        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }
        impl $name {
            pub fn new() -> Self {
                Self(Arc::new(AtomicBool::new(true)))
            }
            pub fn revoke(&self) {
                self.0.store(false, Ordering::Release);
            }
            pub fn is_current(&self) -> bool {
                self.0.load(Ordering::Acquire)
            }
            fn same(&self, other: &Self) -> bool {
                Arc::ptr_eq(&self.0, &other.0)
            }
        }
    };
}
token!(ConnectionToken);
token!(OwnerToken);

/// Nonserializable identity, including exact-byte digest and local purpose.
#[derive(Clone)]
pub struct RequestKey {
    connection: ConnectionToken,
    owner: OwnerToken,
    id: RequestId,
    digest: [u8; 32],
    purpose: Purpose,
}
impl RequestKey {
    pub fn new(
        connection: ConnectionToken,
        owner: OwnerToken,
        id: RequestId,
        digest: [u8; 32],
        purpose: Purpose,
    ) -> Self {
        Self {
            connection,
            owner,
            id,
            digest,
            purpose,
        }
    }
    fn current(&self) -> bool {
        self.connection.is_current() && self.owner.is_current()
    }
    fn same(&self, other: &Self) -> bool {
        self.connection.same(&other.connection)
            && self.owner.same(&other.owner)
            && self.id == other.id
            && self.digest == other.digest
            && self.purpose == other.purpose
    }
}

const STARTED: u8 = 1;
const FLUSHED: u8 = 2;
const RETIRED: u8 = 4;
struct State {
    key: RequestKey,
    class: EvidenceClass,
    stage: AtomicU8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    WrongRequest,
    NotAdmitted,
    AwaitingFlush,
    Retired,
    AlreadyStarted,
    Unsupported,
}

/// Historical send outcome, independent of whether authority remains live.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SendState {
    NotAdmitted,
    MayHaveSent,
    LocallyFlushed,
}

/// Reducer-side observation. Dropping it retires further admission; already
/// started bytes remain possible. There is no retry/reset/deserialize method.
pub struct SendEvidence(Arc<State>);
/// Driver-side one-use handoff. Only the actual codec adapter may call start.
/// No Clone: a queued command owns its single driver handle.
pub struct SendTicket(Arc<State>);

impl SendEvidence {
    pub fn new(key: RequestKey, class: EvidenceClass) -> (Self, SendTicket) {
        let state = Arc::new(State {
            key,
            class,
            stage: AtomicU8::new(0),
        });
        (Self(state.clone()), SendTicket(state))
    }
    pub fn key(&self) -> &RequestKey {
        &self.0.key
    }
    /// Check only the transport prerequisite for this exact parsed response.
    /// AwaitingFlush may retain bounded credited input; NotAdmitted may not.
    pub fn response(&self, key: &RequestKey) -> Result<EvidenceClass, Error> {
        if !self.0.key.same(key) {
            return Err(Error::WrongRequest);
        }
        let stage = self.0.stage.load(Ordering::Acquire);
        if !self.0.key.current() || stage & RETIRED != 0 {
            return Err(Error::Retired);
        }
        if stage & STARTED == 0 {
            return Err(Error::NotAdmitted);
        }
        if self.0.class == EvidenceClass::LocalFlushed && stage & FLUSHED == 0 {
            return Err(Error::AwaitingFlush);
        }
        Ok(self.0.class)
    }
    pub fn locally_flushed(&self) -> bool {
        self.0.stage.load(Ordering::Acquire) & FLUSHED != 0
    }
    pub fn send_state(&self) -> SendState {
        let stage = self.0.stage.load(Ordering::Acquire);
        if stage & FLUSHED != 0 {
            SendState::LocallyFlushed
        } else if stage & STARTED != 0 {
            SendState::MayHaveSent
        } else {
            SendState::NotAdmitted
        }
    }
    pub fn retire(&self) {
        self.0.stage.fetch_or(RETIRED, Ordering::AcqRel);
    }
}
impl Drop for SendEvidence {
    fn drop(&mut self) {
        self.retire();
    }
}
impl SendTicket {
    pub fn evidence_class(&self) -> EvidenceClass {
        self.0.class
    }
    /// Adapter verifies parsed identity, purpose and digest of the bytes it
    /// will actually send, before queueing. No remote strings are retained.
    pub fn matches(&self, id: RequestId, digest: [u8; 32], purpose: Purpose) -> bool {
        self.0.key.id == id && self.0.key.digest == digest && self.0.key.purpose == purpose
    }
    /// Must be ordered with host revocation/deadline checks immediately before
    /// codec handoff. If handoff then fails, its outcome is potentially sent.
    pub fn start(&self) -> Result<(), Error> {
        if !self.0.key.current() {
            return Err(Error::Retired);
        }
        self.0
            .stage
            .compare_exchange(0, STARTED, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| ())
            .map_err(|s| {
                if s & RETIRED != 0 {
                    Error::Retired
                } else {
                    Error::AlreadyStarted
                }
            })
    }
    /// An actual native flush only. A correlated-only driver cannot mint one.
    pub fn local_flushed(&self) -> Result<(), Error> {
        if self.0.class != EvidenceClass::LocalFlushed {
            return Err(Error::Unsupported);
        }
        let mut stage = self.0.stage.load(Ordering::Acquire);
        loop {
            if stage & STARTED == 0 {
                return Err(Error::NotAdmitted);
            }
            match self.0.stage.compare_exchange_weak(
                stage,
                stage | FLUSHED,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(()),
                Err(next) => stage = next,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn key() -> RequestKey {
        RequestKey::new(
            ConnectionToken::new(),
            OwnerToken::new(),
            RequestId::Subscription([1; 36]),
            [2; 32],
            Purpose::Interactive,
        )
    }
    #[test]
    fn nostr_send_requires_actual_admission_and_selected_evidence() {
        for class in [
            EvidenceClass::LocalFlushed,
            EvidenceClass::CorrelatedResponse,
        ] {
            let key = key();
            let (e, ticket) = SendEvidence::new(key.clone(), class);
            assert_eq!(e.send_state(), SendState::NotAdmitted);
            assert_eq!(e.response(&key), Err(Error::NotAdmitted));
            assert_eq!(
                ticket.local_flushed(),
                Err(if class == EvidenceClass::LocalFlushed {
                    Error::NotAdmitted
                } else {
                    Error::Unsupported
                })
            );
            ticket.start().unwrap();
            assert_eq!(e.send_state(), SendState::MayHaveSent);
            assert_eq!(ticket.start(), Err(Error::AlreadyStarted));
            assert!(!e.locally_flushed());
            if class == EvidenceClass::LocalFlushed {
                assert_eq!(e.response(&key), Err(Error::AwaitingFlush));
                ticket.local_flushed().unwrap();
            } else {
                assert_eq!(ticket.local_flushed(), Err(Error::Unsupported));
            }
            assert_eq!(e.response(&key), Ok(class));
            e.retire();
            assert_eq!(
                e.send_state(),
                if class == EvidenceClass::LocalFlushed {
                    SendState::LocallyFlushed
                } else {
                    SendState::MayHaveSent
                }
            );
            assert_eq!(e.response(&key), Err(Error::Retired));
        }
    }
    #[test]
    fn nostr_send_binds_generation_owner_id_digest_and_purpose() {
        let original = key();
        let (e, ticket) = SendEvidence::new(original.clone(), EvidenceClass::LocalFlushed);
        ticket.start().unwrap();
        ticket.local_flushed().unwrap();
        for dimension in 0..5 {
            let mut stale = original.clone();
            match dimension {
                0 => stale.connection = ConnectionToken::new(),
                1 => stale.owner = OwnerToken::new(),
                2 => stale.id = RequestId::Subscription([3; 36]),
                3 => stale.digest = [4; 32],
                _ => stale.purpose = Purpose::Finite,
            }
            assert_eq!(e.response(&stale), Err(Error::WrongRequest));
        }
        assert!(ticket.matches(original.id, original.digest, original.purpose));
        assert!(!ticket.matches(original.id, [9; 32], original.purpose));
        original.connection.revoke();
        assert_eq!(e.response(&original), Err(Error::Retired));
    }
    #[test]
    fn nostr_send_retirement_cancels_queue_but_never_rearms_started_bytes() {
        for started in [false, true] {
            let k = key();
            let (e, ticket) = SendEvidence::new(k.clone(), EvidenceClass::LocalFlushed);
            if started {
                ticket.start().unwrap();
            }
            drop(e);
            assert_eq!(ticket.start(), Err(Error::Retired));
            assert_eq!(
                ticket.local_flushed(),
                if started {
                    Ok(())
                } else {
                    Err(Error::NotAdmitted)
                }
            );
            let (next, _) = SendEvidence::new(k, EvidenceClass::LocalFlushed);
            assert_eq!(next.response(next.key()), Err(Error::NotAdmitted));
        }
        let k = key();
        let (e, ticket) = SendEvidence::new(k.clone(), EvidenceClass::CorrelatedResponse);
        k.owner.revoke();
        assert_eq!(ticket.start(), Err(Error::Retired));
        assert_eq!(e.response(&k), Err(Error::Retired));
    }
}
