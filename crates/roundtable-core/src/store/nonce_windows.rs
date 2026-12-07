//! Bounded exact-context claims for the fixed-window signing protocol.
//! Host-marker ordering lives in `table::nonce_windows`, not in this fold.
use crate::motion::nonce_window::{Descriptor, Id, WindowId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_LIVE_WINDOWS: usize = 256;
const MAX_PENDING_CLEANUP: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Retirement {
    Local,
    MarkerMissing,
    MarkerBehind,
    MarkerInvalid,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claim {
    pub mask: u32,
    pub owner: Id,
    pub transcript: Id,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Record {
    AllocationInitialized,
    Opened(Descriptor),
    Claimed {
        window: WindowId,
        claim: Claim,
    },
    Skipped {
        window: WindowId,
        mask: u32,
    },
    Retired {
        window: WindowId,
        reason: Retirement,
    },
    /// The host confirmed marker removal. Only now may the descriptor go.
    Cleaned {
        window: WindowId,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Window {
    pub descriptor: Descriptor,
    pub claims: Vec<Claim>,
    pub skipped: u32,
    pub retired: Option<Retirement>,
}

impl Window {
    pub fn used(&self) -> u32 {
        self.claims
            .iter()
            .fold(self.skipped, |used, c| used | c.mask)
    }
    pub fn claimed_by(&self, claim: Claim) -> bool {
        self.retired.is_none() && self.claims.contains(&claim)
    }
    fn accepts(&self, mask: u32) -> bool {
        self.retired.is_none()
            && mask != 0
            && mask & !self.descriptor.full_mask() == 0
            && mask & self.used() == 0
    }
    pub(crate) fn valid(&self) -> bool {
        if !self.descriptor.valid() || self.claims.len() > usize::from(self.descriptor.count) {
            return false;
        }
        let full = self.descriptor.full_mask();
        let mut used = self.skipped;
        if used & !full != 0 {
            return false;
        }
        for claim in &self.claims {
            if claim.mask == 0
                || claim.mask & !full != 0
                || claim.mask & used != 0
                || claim.owner == [0; 32]
                || claim.transcript == [0; 32]
            {
                return false;
            }
            used |= claim.mask;
        }
        true
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Index {
    pub allocation_initialized: bool,
    /// Established by the first opened window and retained after pruning.
    pub host_installation: Option<Id>,
    /// Never pruned: even forgetting every retired descriptor cannot reuse an
    /// allocation generation within this journal. The host also keeps its peak.
    pub last_generation: u64,
    #[serde(with = "crate::store::checkpoint_codec::map")]
    pub windows: BTreeMap<WindowId, Window>,
}

impl Index {
    /// Whether a plan's positions still stand for exactly this context. Every
    /// window this history holds must be live, hold the bits as used, and let
    /// no other context claim any of them. A window this history never held
    /// has nothing here that could conflict: a public approval recovered after
    /// a restore names windows of an earlier installation.
    pub fn stand_for(&self, claims: &[(WindowId, u32)], owner: Id, transcript: Id) -> bool {
        claims.iter().all(|(id, mask)| match self.windows.get(id) {
            None => true,
            Some(w) => {
                w.retired.is_none()
                    && mask & !w.used() == 0
                    && w.claims.iter().all(|c| {
                        c.mask & mask == 0 || (c.owner == owner && c.transcript == transcript)
                    })
            }
        })
    }

    pub fn live_count(&self) -> usize {
        self.windows
            .values()
            .filter(|w| w.retired.is_none())
            .count()
    }

    pub fn can_open(&self) -> bool {
        let live = self.live_count();
        live < MAX_LIVE_WINDOWS && self.windows.len() - live < MAX_PENDING_CLEANUP
    }

    pub fn valid(&self) -> bool {
        if self.host_installation == Some([0; 32])
            || (self.last_generation > 0) != self.host_installation.is_some()
        {
            return false;
        }
        if !self.allocation_initialized {
            return self.host_installation.is_none()
                && self.last_generation == 0
                && self.windows.is_empty();
        }
        if self.live_count() > MAX_LIVE_WINDOWS
            || self.windows.len() > MAX_LIVE_WINDOWS + MAX_PENDING_CLEANUP
        {
            return false;
        }
        let mut generations = BTreeSet::new();
        self.windows.iter().all(|(id, w)| {
            *id == w.descriptor.id()
                && self.host_installation == Some(w.descriptor.installation)
                && w.valid()
                && w.descriptor.generation <= self.last_generation
                && generations.insert(w.descriptor.generation)
        })
    }

    pub fn absorb(&mut self, record: &Record) -> Option<()> {
        match record {
            Record::AllocationInitialized => {
                if self.allocation_initialized || !self.valid() {
                    return None;
                }
                self.allocation_initialized = true;
            }
            Record::Opened(descriptor) => {
                let id = descriptor.id();
                if !self.allocation_initialized
                    || !descriptor.valid()
                    || self
                        .host_installation
                        .is_some_and(|old| old != descriptor.installation)
                    || descriptor.generation <= self.last_generation
                    || self.windows.contains_key(&id)
                    || !self.can_open()
                {
                    return None;
                }
                self.last_generation = descriptor.generation;
                self.host_installation = Some(descriptor.installation);
                self.windows.insert(
                    id,
                    Window {
                        descriptor: descriptor.clone(),
                        claims: vec![],
                        skipped: 0,
                        retired: None,
                    },
                );
            }
            Record::Claimed { window, claim } => {
                let w = self.windows.get_mut(window)?;
                if !w.accepts(claim.mask) || claim.owner == [0; 32] || claim.transcript == [0; 32] {
                    return None;
                }
                w.claims.push(*claim);
            }
            Record::Skipped { window, mask } => {
                let w = self.windows.get_mut(window)?;
                if !w.accepts(*mask) {
                    return None;
                }
                w.skipped |= mask;
            }
            Record::Retired { window, reason } => {
                let w = self.windows.get_mut(window)?;
                if w.retired.is_some() {
                    return None;
                }
                w.retired = Some(*reason);
            }
            Record::Cleaned { window } => {
                self.windows.get(window)?.retired?;
                self.windows.remove(window);
            }
        }
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn opened() -> (Index, WindowId) {
        let mut i = Index::default();
        i.absorb(&Record::AllocationInitialized).unwrap();
        let d = crate::motion::nonce_window::fixture();
        let id = d.id();
        i.absorb(&Record::Opened(d)).unwrap();
        (i, id)
    }
    fn claim(mask: u32) -> Claim {
        Claim {
            mask,
            owner: [6; 32],
            transcript: [7; 32],
        }
    }

    #[test]
    fn later_claims_preserve_earlier_exact_context_receipts() {
        let (mut i, id) = opened();
        for mask in [1 << 31, 3, 1 << 9] {
            i.absorb(&Record::Claimed {
                window: id,
                claim: claim(mask),
            })
            .unwrap();
        }
        let w = &i.windows[&id];
        for mask in [1 << 31, 3, 1 << 9] {
            assert!(w.claimed_by(claim(mask)));
        }
        assert!(!w.claimed_by(Claim {
            transcript: [8; 32],
            ..claim(3)
        }));
        assert!(!w.claimed_by(claim(1)), "subset is not the exact claim");
        assert!(
            !w.claimed_by(claim(3 | (1 << 9))),
            "claims cannot be spliced"
        );
        assert!(i.valid());
    }

    #[test]
    fn rejected_claims_do_not_change_state_and_unknown_uses_cannot_resume() {
        let (mut i, id) = opened();
        i.absorb(&Record::Skipped {
            window: id,
            mask: 5,
        })
        .unwrap();
        for c in [
            claim(0),
            claim(1),
            claim(5),
            Claim {
                owner: [0; 32],
                ..claim(2)
            },
        ] {
            let before = i.clone();
            assert!(i
                .absorb(&Record::Claimed {
                    window: id,
                    claim: c
                })
                .is_none());
            assert_eq!(i, before);
        }
        assert!(!i.windows[&id].claimed_by(claim(5)));
        i.absorb(&Record::Claimed {
            window: id,
            claim: claim(2),
        })
        .unwrap();
        assert!(i.valid());
    }

    #[test]
    fn retired_windows_are_bounded_without_reusing_generation_numbers() {
        let (mut i, id) = opened();
        i.absorb(&Record::Retired {
            window: id,
            reason: Retirement::Local,
        })
        .unwrap();
        i.absorb(&Record::Cleaned { window: id }).unwrap();
        for generation in 2..=300 {
            let d = Descriptor {
                generation,
                ..crate::motion::nonce_window::fixture()
            };
            let id = d.id();
            i.absorb(&Record::Opened(d)).unwrap();
            i.absorb(&Record::Retired {
                window: id,
                reason: Retirement::Local,
            })
            .unwrap();
            i.absorb(&Record::Cleaned { window: id }).unwrap();
        }
        assert!(!i.windows.contains_key(&id));
        assert!(i.windows.is_empty());
        assert!(i
            .absorb(&Record::Opened(crate::motion::nonce_window::fixture()))
            .is_none());
        assert!(i.valid());
    }

    #[test]
    fn failed_cleanup_is_retained_and_bounds_future_allocation() {
        let (mut i, id) = opened();
        assert!(
            i.absorb(&Record::Cleaned { window: id }).is_none(),
            "cannot discard a live window"
        );
        for generation in 1..=MAX_PENDING_CLEANUP as u64 {
            let d = Descriptor {
                generation,
                ..crate::motion::nonce_window::fixture()
            };
            let id = d.id();
            if generation > 1 {
                i.absorb(&Record::Opened(d)).unwrap();
            }
            i.absorb(&Record::Retired {
                window: id,
                reason: Retirement::Local,
            })
            .unwrap();
        }
        assert!(
            i.windows.contains_key(&id),
            "unconfirmed marker cleanup must not be forgotten"
        );
        assert!(!i.can_open());
        assert!(i
            .absorb(&Record::Opened(Descriptor {
                generation: 1000,
                ..crate::motion::nonce_window::fixture()
            }))
            .is_none());
        i.absorb(&Record::Cleaned { window: id }).unwrap();
        assert!(i.can_open());
        assert!(i.valid());
    }

    #[test]
    fn malformed_checkpoint_state_is_rejected() {
        let (i, id) = opened();
        let mut bad = i.clone();
        bad.windows.get_mut(&id).unwrap().claims = vec![claim(1), claim(1)];
        assert!(!bad.valid());
        let mut bad = i.clone();
        bad.windows.get_mut(&id).unwrap().descriptor.generation += 1;
        assert!(!bad.valid());
        let mut bad = i;
        bad.allocation_initialized = false;
        assert!(!bad.valid());
    }
}
