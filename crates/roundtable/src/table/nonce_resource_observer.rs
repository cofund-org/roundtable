//! Bounded process-lifetime observation of actual Tally cosigner backend calls.
//! Public evidence only: never signing authority, persisted state, or a reset API.
use std::sync::Mutex;

type Id = [u8; 32];
/// Maximum retained calls; overflow makes the complete observation unavailable.
pub const MAX_CALLS: usize = 4096;

/// Attribution copied from the original validated component permit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Component {
    /// Zero-based member seat passed to the signing backend.
    pub author: u8,
    /// Digest of the original checked public signing manifest.
    pub manifest: Id,
    /// Identifier of the original immutable private signing plan.
    pub plan: Id,
    /// Zero-based component position within that plan.
    pub ordinal: u8,
    /// Signer group bitmask selected by the original component.
    pub group: u32,
    /// Zero-based transaction input selected by the original component.
    pub input: u8,
    /// Digest of the immutable window header bound to the component.
    pub header: Id,
    /// Zero-based nonce slot within the bound window.
    pub index: u8,
    /// Owner resource tag already checked against the derived nonce resource.
    pub tag: Id,
    /// Policy binding retained in the original private state.
    pub policy: Id,
    /// Owner binding retained in the original private state.
    pub owner: Id,
}

/// One actual backend call, retained even when it has no verified return.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Invocation {
    /// One-based process-lifetime call sequence; never reset or restored.
    pub call: u64,
    /// Public attribution copied from the original component permit.
    pub component: Component,
    /// The actual backend argument's public pair, not the advertised pair.
    pub nonce: [u8; 66],
    /// True only after the original partial-signature verifier succeeds.
    pub verified: bool,
}

/// A complete history cannot be certified after overflow, poison or invalid state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Unavailable;

/// Not cloneable and not constructible outside this module. Dropping a ticket
/// leaves an observed invocation without a verified return.
pub(crate) struct Ticket(usize);

struct State {
    invalid: bool,
    calls: Vec<Invocation>,
}

impl State {
    const fn new() -> Self {
        Self {
            invalid: false,
            calls: Vec::new(),
        }
    }

    fn entered(
        &mut self,
        seat: u8,
        component: Component,
        nonce: [u8; 66],
    ) -> Result<Ticket, Unavailable> {
        if self.invalid
            || self.calls.len() >= MAX_CALLS
            || component.author != seat
            || seat >= 20
            || component.ordinal >= 96
            || component.group >= 1 << 20
            || component.group.count_ones() < 2
            || component.group & (1 << seat) == 0
            || component.input >= 32
            || component.index >= 32
        {
            self.invalid = true;
            return Err(Unavailable);
        }
        let Some(call) = u64::try_from(self.calls.len())
            .ok()
            .and_then(|n| n.checked_add(1))
        else {
            self.invalid = true;
            return Err(Unavailable);
        };
        let ticket = Ticket(self.calls.len());
        self.calls.push(Invocation {
            call,
            component,
            nonce,
            verified: false,
        });
        Ok(ticket)
    }

    fn verified(&mut self, ticket: Ticket) {
        if self.invalid {
            return;
        }
        let Some(invocation) = self.calls.get_mut(ticket.0) else {
            self.invalid = true;
            return;
        };
        if invocation.verified {
            self.invalid = true;
            return;
        }
        invocation.verified = true;
    }

    fn snapshot(&self) -> Result<Vec<Invocation>, Unavailable> {
        if self.invalid {
            Err(Unavailable)
        } else {
            Ok(self.calls.clone())
        }
    }
}

struct Observer(Mutex<State>);
impl Observer {
    const fn new() -> Self {
        Self(Mutex::new(State::new()))
    }

    fn entered(&self, seat: u8, component: Component, nonce: [u8; 66]) -> Option<Ticket> {
        self.0.lock().ok()?.entered(seat, component, nonce).ok()
    }

    fn verified(&self, ticket: Ticket) {
        if let Ok(mut state) = self.0.lock() {
            state.verified(ticket);
        }
    }

    fn snapshot(&self) -> Result<Vec<Invocation>, Unavailable> {
        self.0.lock().map_err(|_| Unavailable)?.snapshot()
    }
}

static OBSERVER: Observer = Observer::new();

impl Component {
    /// Call immediately before the matched backend, inside the original permit.
    /// An observer failure cannot change signing authority or appear as zero use.
    pub(crate) fn entered(self, seat: u8, nonce: [u8; 66]) -> Option<Ticket> {
        OBSERVER.entered(seat, self, nonce)
    }
}

impl Ticket {
    pub(crate) fn verified(self) {
        OBSERVER.verified(self);
    }
}

/// Complete atomic snapshot, or refusal. Never an evicted or partial history.
pub fn snapshot() -> Result<Vec<Invocation>, Unavailable> {
    OBSERVER.snapshot()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn component() -> Component {
        Component {
            author: 1,
            manifest: [1; 32],
            plan: [2; 32],
            ordinal: 0,
            group: 3,
            input: 0,
            header: [3; 32],
            index: 0,
            tag: [4; 32],
            policy: [5; 32],
            owner: [6; 32],
        }
    }

    #[test]
    fn snapshot_retains_failed_calls_and_detaches_previous_observations() {
        let observer = Observer::new();
        let _failed = observer.entered(1, component(), [7; 66]).unwrap();
        let before = observer.snapshot().unwrap();
        assert_eq!(before.len(), 1);
        assert!(!before[0].verified);
        let mut second = component();
        second.index = 1;
        second.ordinal = 1;
        let ticket = observer.entered(1, second.clone(), [8; 66]).unwrap();
        observer.verified(ticket);
        let after = observer.snapshot().unwrap();
        assert_eq!(after.len(), 2);
        assert_eq!(after[0], before[0]);
        assert_eq!(
            after[1],
            Invocation {
                call: 2,
                component: second,
                nonce: [8; 66],
                verified: true
            }
        );
        assert_eq!(before.len(), 1);
    }

    #[test]
    fn overflowing_observation_refuses_instead_of_evicting_old_calls() {
        let observer = Observer::new();
        for _ in 0..MAX_CALLS {
            observer.entered(1, component(), [7; 66]).unwrap();
        }
        let before = observer.snapshot().unwrap();
        assert_eq!(before.len(), MAX_CALLS);
        assert_eq!(before.last().unwrap().call, MAX_CALLS as u64);
        assert!(observer.entered(1, component(), [8; 66]).is_none());
        assert_eq!(observer.snapshot(), Err(Unavailable));
        assert!(observer.entered(1, component(), [9; 66]).is_none());
        assert_eq!(observer.snapshot(), Err(Unavailable));
        assert_eq!(observer.0.lock().unwrap().calls, before);
    }

    #[test]
    fn malformed_attribution_makes_the_observation_sticky_unavailable() {
        let mut variants = Vec::new();
        for (field, value) in [(0, 20), (1, 96), (2, 32), (3, 32)] {
            let mut c = component();
            match field {
                0 => c.author = value,
                1 => c.ordinal = value,
                2 => c.input = value,
                _ => c.index = value,
            }
            variants.push(c);
        }
        for group in [0, 2, 5, 1 << 20, (1 << 20) | 3] {
            let mut c = component();
            c.group = group;
            variants.push(c);
        }
        for c in variants {
            let observer = Observer::new();
            assert!(observer.entered(c.author, c, [7; 66]).is_none());
            assert_eq!(observer.snapshot(), Err(Unavailable));
            assert!(observer.entered(1, component(), [7; 66]).is_none());
        }
        let observer = Observer::new();
        assert!(observer.entered(0, component(), [7; 66]).is_none());
        assert_eq!(observer.snapshot(), Err(Unavailable));
    }

    #[test]
    fn invalid_or_repeated_completion_cannot_certify_a_snapshot() {
        for repeat in [false, true] {
            let observer = Observer::new();
            if repeat {
                let ticket = observer.entered(1, component(), [7; 66]).unwrap();
                observer.verified(ticket);
            }
            observer.verified(Ticket(0));
            assert_eq!(observer.snapshot(), Err(Unavailable));
            assert!(observer.entered(1, component(), [8; 66]).is_none());
        }
    }

    #[test]
    fn poisoned_observer_never_reports_an_empty_complete_history() {
        let observer = std::sync::Arc::new(Observer::new());
        let other = observer.clone();
        assert!(std::thread::spawn(move || {
            let _lock = other.0.lock().unwrap();
            panic!("deliberate observer poison");
        })
        .join()
        .is_err());
        assert_eq!(observer.snapshot(), Err(Unavailable));
        assert!(observer.entered(1, component(), [7; 66]).is_none());
        assert_eq!(observer.snapshot(), Err(Unavailable));
    }
}
