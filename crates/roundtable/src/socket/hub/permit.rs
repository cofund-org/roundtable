//! One-use write capabilities. SQLite authorization precedes `arm`; the actor
//! alone performs `start` immediately before codec handoff.

use crate::elapsed::{Deadline as NativeDeadline, Instant};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

// Contains capability transitions and the nonblocking codec handoff only.
// No awaited I/O, callbacks or durable work may run under this gate.
static CAPABILITY_GATE: Mutex<()> = Mutex::new(());

/// Ephemeral execution authority. Revocation is ordered against codec start
/// using one short metadata mutex, never a wallet or database lock.
#[derive(Default)]
struct AuthorityState {
    current: AtomicBool,
    deadline: Option<NativeDeadline>,
    parent: Option<Authority>,
}
/// Revocable execution authority with an optional absolute deadline.
#[derive(Clone, Default)]
pub struct Authority(Arc<AuthorityState>);
impl Authority {
    /// New authorities must be explicitly adopted by their owner.
    pub fn adopted() -> Self {
        Self::adopted_until(None)
    }
    /// Adopt an absolute execution deadline; socket queueing cannot extend it.
    pub fn adopted_until(deadline: Option<NativeDeadline>) -> Self {
        Self(Arc::new(AuthorityState {
            current: AtomicBool::new(true),
            deadline,
            parent: None,
        }))
    }
    pub(crate) fn child(&self) -> Self {
        Self(Arc::new(AuthorityState {
            current: AtomicBool::new(true),
            deadline: None,
            parent: Some(self.clone()),
        }))
    }
    /// A transaction authority whose parent can revoke queued codec admission.
    pub(crate) fn child_until(&self, deadline: NativeDeadline) -> Self {
        Self(Arc::new(AuthorityState {
            current: AtomicBool::new(true),
            deadline: Some(deadline),
            parent: Some(self.clone()),
        }))
    }
    /// Close admission without waiting on any network or wallet operation.
    pub fn revoke(&self) {
        let _gate = CAPABILITY_GATE
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        self.0.current.store(false, Ordering::Release);
    }
    /// Whether this capability has not been revoked.
    pub fn is_current(&self) -> bool {
        if !self.0.current.load(Ordering::Acquire)
            || self
                .0
                .parent
                .as_ref()
                .is_some_and(|parent| !parent.is_current())
        {
            return false;
        }
        if self
            .0
            .deadline
            .is_some_and(|deadline| deadline.remaining().is_err())
        {
            // Refusal is permanent for this owner and safe inside CAPABILITY_GATE.
            self.0.current.store(false, Ordering::Release);
            return false;
        }
        true
    }
    /// Capability identity, used only to avoid replacing an unchanged adoption.
    pub fn same_generation(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
    pub(crate) fn with_current<T>(authorities: &[&Self], action: impl FnOnce() -> T) -> Option<T> {
        let _gate = CAPABILITY_GATE.lock().ok()?;
        if !authorities.iter().all(|authority| authority.is_current()) {
            return None;
        }
        Some(action())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Observable stages of one exact-byte publication attempt.
pub enum WriteState {
    /// Local admission offer, which cannot write until durably armed.
    Offered,
    /// Durable arm committed and delivery queued.
    Submitted,
    /// Handed to the codec; it may transmit even before flush completes.
    Started,
    /// The transport completed its flush, without a relay acknowledgement.
    Flushed,
    /// The relay positively acknowledged these exact event bytes.
    Accepted,
    /// An attributable negative acknowledgement was received.
    Refused,
    /// Transmission may have occurred; reconciliation is required.
    Unknown,
    /// Revoked or expired before codec handoff; no bytes were admitted.
    RevokedBeforeStart,
}

/// Durable accounting class; a retained original must not be charged a
/// maintenance quota merely because it shares a socket with maintenance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WriteClass {
    /// Existing persisted original and per-route delivery debt.
    DurableOriginal,
    /// Existing charged maintenance opportunity.
    ChargedMaintenance,
    /// Negotiation carrier backed by a Reserved/Armed durable grant.
    NegotiationCarrier,
}

struct Inner {
    state: WriteState,
    armed: bool,
    started_at: Option<Instant>,
    flushed_at: Option<Instant>,
}

/// This token never persists across restart. Its identity refers to durable
/// exact bytes/grant history, and cloning it does not produce another write.
#[derive(Clone)]
pub struct WritePermit {
    pub(crate) owner: Authority,
    pub(crate) carrier: Authority,
    pub(crate) expires: NativeDeadline,
    pub(crate) identity: [u8; 32],
    pub(crate) event: [u8; 32],
    pub(crate) class: WriteClass,
    generation: Option<Authority>,
    inner: Arc<Mutex<Inner>>,
}
impl WritePermit {
    /// Bind a one-use offer to exact durable identity, event and authorities.
    pub fn offer(
        owner: Authority,
        carrier: Authority,
        identity: [u8; 32],
        event: [u8; 32],
        class: WriteClass,
        expires: NativeDeadline,
    ) -> Self {
        Self {
            owner,
            carrier,
            expires,
            identity,
            event,
            class,
            generation: None,
            inner: Arc::new(Mutex::new(Inner {
                state: WriteState::Offered,
                armed: false,
                started_at: None,
                flushed_at: None,
            })),
        }
    }
    pub(crate) fn bind_generation(mut self, generation: Authority) -> Self {
        self.generation = Some(generation);
        self
    }
    /// Call only after the corresponding durable grant/debt is committed.
    /// Marking a late offer armed does not restore its ability to start.
    pub fn arm(&self) -> bool {
        let Ok(mut inner) = self.inner.lock() else {
            return false;
        };
        if inner.state != WriteState::Offered {
            return false;
        }
        inner.armed = true;
        true
    }
    /// Read the current attempt stage without inventing a retry authorization.
    pub fn state(&self) -> WriteState {
        self.inner
            .lock()
            .map(|inner| inner.state)
            .unwrap_or(WriteState::Unknown)
    }
    /// Actual first handoff, never the time a consumer observed its receipt.
    pub fn first_started_at(&self) -> Option<Instant> {
        self.inner.lock().ok().and_then(|inner| inner.started_at)
    }
    /// Actual first flush, preserved independently from the relay verdict.
    pub fn first_flushed_at(&self) -> Option<Instant> {
        self.inner.lock().ok().and_then(|inner| inner.flushed_at)
    }
    pub(crate) fn submit(&self) -> bool {
        let Ok(mut inner) = self.inner.lock() else {
            return false;
        };
        if !inner.armed || inner.state != WriteState::Offered {
            return false;
        }
        inner.state = WriteState::Submitted;
        true
    }
    pub(crate) fn start(&self) -> bool {
        self.start_with(&[], || ()).is_some()
    }
    pub(crate) fn start_with<T>(
        &self,
        scopes: &[&Authority],
        handoff: impl FnOnce() -> T,
    ) -> Option<T> {
        let Ok(_gate) = CAPABILITY_GATE.lock() else {
            return None;
        };
        let Ok(mut inner) = self.inner.lock() else {
            return None;
        };
        if inner.state != WriteState::Submitted {
            return None;
        }
        let authorized = self.owner.is_current()
            && self.carrier.is_current()
            && self.generation.as_ref().is_none_or(Authority::is_current)
            && scopes.iter().all(|scope| scope.is_current());
        // Sample after the gate and metadata lock, never at queue/call time.
        let now = Instant::now();
        if !authorized || now.and_then(|now| self.expires.remaining_at(now)).is_err() {
            inner.state = WriteState::RevokedBeforeStart;
            return None;
        }
        inner.state = WriteState::Started;
        inner.started_at = now.ok();
        Some(handoff())
    }
    /// Revoke unsent work or return the already-started outcome unchanged.
    pub fn revoke_before_start(&self) -> WriteState {
        let Ok(mut inner) = self.inner.lock() else {
            return WriteState::Unknown;
        };
        if matches!(inner.state, WriteState::Offered | WriteState::Submitted) {
            inner.state = WriteState::RevokedBeforeStart;
        }
        inner.state
    }
    pub(crate) fn finish(&self, mut state: WriteState) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        if state == WriteState::Flushed && inner.started_at.is_some() && inner.flushed_at.is_none()
        {
            match Instant::now() {
                Ok(now) => inner.flushed_at = Some(now),
                Err(_) => state = WriteState::Unknown,
            }
        }
        if matches!(
            inner.state,
            WriteState::Started | WriteState::Flushed | WriteState::Unknown | WriteState::Refused
        ) {
            // A positive exact-event ACK dominates every late negative.
            if matches!(
                state,
                WriteState::Flushed
                    | WriteState::Accepted
                    | WriteState::Refused
                    | WriteState::Unknown
            ) {
                inner.state = state;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    fn permit() -> WritePermit {
        WritePermit::offer(
            Authority::adopted(),
            Authority::adopted(),
            [1; 32],
            [2; 32],
            WriteClass::NegotiationCarrier,
            NativeDeadline::after(Duration::from_secs(5)).unwrap(),
        )
    }
    #[test]
    fn no_write_before_durable_arm_or_after_revoke() {
        let p = permit();
        assert!(!p.submit());
        assert!(!p.start());
        assert!(p.arm());
        assert!(p.submit());
        p.owner.revoke();
        assert!(!p.start());
        assert_eq!(p.state(), WriteState::RevokedBeforeStart);
    }
    #[test]
    fn clones_do_not_authorize_two_writes_and_started_cannot_be_unsent() {
        let p = permit();
        assert!(p.arm());
        assert!(p.submit());
        assert!(p.clone().start());
        assert!(!p.start());
        p.carrier.revoke();
        assert_eq!(p.revoke_before_start(), WriteState::Started);
        p.finish(WriteState::Unknown);
        p.finish(WriteState::Accepted);
        p.finish(WriteState::Refused);
        assert_eq!(p.state(), WriteState::Accepted);
    }
    #[test]
    fn expiry_is_absolute_and_an_armed_expiry_stays_spent() {
        let mut p = permit();
        p.expires = NativeDeadline::expired();
        assert!(p.arm());
        assert!(p.submit());
        assert!(!p.start());
        assert!(!p.arm());
    }

    #[test]
    fn waiting_for_metadata_spends_the_original_write_offer() {
        let mut p = permit();
        p.expires = NativeDeadline::after(Duration::from_millis(50)).unwrap();
        assert!(p.arm());
        assert!(p.submit());
        let held = p.inner.lock().unwrap();
        let queued = p.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let writer = std::thread::spawn(move || {
            tx.send(()).unwrap();
            queued.start_with(&[], || panic!("expired write reached the codec"))
        });
        rx.recv().unwrap();
        std::thread::sleep(Duration::from_millis(75));
        drop(held);
        assert!(writer.join().unwrap().is_none());
        assert_eq!(p.state(), WriteState::RevokedBeforeStart);
        assert!(p.first_started_at().is_none());
    }
}
