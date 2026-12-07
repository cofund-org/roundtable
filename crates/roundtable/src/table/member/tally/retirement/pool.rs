//! Bounded completion service, reserved before opening a member.
use super::{Member, SpendError, TallyRetirement, TallyRetirementStatus};
use std::{
    collections::BTreeMap,
    ops::{Deref, DerefMut},
    path::{Path, PathBuf},
    sync::{Arc, Condvar, Mutex},
};

/// Native session admission only; neither refusal alters durable history.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TallySessionRefusal {
    /// This home already has an opening/active owner or an unfinished write.
    Busy,
    /// All retention slots are reserved; retained public output is never evicted.
    Capacity,
}

/// One bounded completion service shared by the native host. Canonical homes
/// are lookup locators only: public recovery verifies immutable history/plan
/// affinity separately. Process death relies on existing durable recovery.
#[derive(Clone)]
pub struct TallySessionRegistry(Arc<Registry>);
struct Registry {
    slots: Mutex<BTreeMap<PathBuf, Slot>>,
    changed: Condvar,
    limit: usize,
}
enum Slot {
    Owned,
    Retired(Box<CompletionSlot>),
}

// Allocate this holder at session admission, before opening/signing. Its same
// allocation crosses active ownership, retirement and failed-constructor retry.
// B-tree nodes and permits must not carry the entire Member inline.
struct CompletionSlot {
    retirement: Option<TallyRetirement>,
}

impl TallySessionRegistry {
    /// Reserve the service before any member/private work. Failure to start its
    /// sole worker refuses construction; no worker is created after compute.
    pub fn new() -> std::io::Result<Self> {
        Self::with_limit(64)
    }

    pub(crate) fn with_limit(limit: usize) -> std::io::Result<Self> {
        let inner = Arc::new(Registry {
            slots: Mutex::new(BTreeMap::new()),
            changed: Condvar::new(),
            limit,
        });
        start_completion(&inner)?;
        Ok(Self(inner))
    }

    /// Finish the original writes of retired members. Natively the registry's
    /// worker does this whenever a member retires and every 100 ms; the browser
    /// has no threads, so its host calls this from its event loop. A claim of
    /// the same home finishes that home's write first in any case.
    pub fn finish_retired(&self) {
        self.0.finish_retired();
    }

    /// Reserve a slot before opening a fresh Member. The original lease must
    /// be released before a new owner is constructed. Pending returns Busy.
    pub fn claim(&self, home: &Path) -> Result<TallySessionPermit, TallySessionRefusal> {
        let mut permit = self.0.reserve(home)?;
        if !permit.poll() {
            return Err(TallySessionRefusal::Busy);
        }
        Ok(permit)
    }
}

/// The registry's worker: one thread for the registry's lifetime.
#[cfg(not(target_arch = "wasm32"))]
fn start_completion(inner: &Arc<Registry>) -> std::io::Result<()> {
    let weak = Arc::downgrade(inner);
    std::thread::Builder::new()
        .name("tally-session-completion".into())
        .spawn(move || {
            while let Some(inner) = weak.upgrade() {
                let slots = inner.slots.lock().unwrap_or_else(|p| p.into_inner());
                let (slots, _) = inner
                    .changed
                    .wait_timeout(slots, std::time::Duration::from_millis(100))
                    .unwrap_or_else(|p| p.into_inner());
                drop(slots);
                inner.finish_retired();
            }
        })?;
    Ok(())
}
/// The browser has no threads: the host calls `finish_retired` instead.
#[cfg(target_arch = "wasm32")]
fn start_completion(_: &Arc<Registry>) -> std::io::Result<()> {
    Ok(())
}

impl Registry {
    fn finish_retired(self: &Arc<Self>) {
        let keys = self
            .slots
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter_map(|(key, slot)| match slot {
                // Held public-only output needs an explicit same-history
                // open, not repeated polling or background reconciliation.
                Slot::Retired(slot)
                    if slot
                        .retirement
                        .as_ref()
                        .is_some_and(|r| !r.has_public_result()) =>
                {
                    Some(key.clone())
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        for key in keys {
            // Only original completion is polled, outside the map
            // lock. No signer, new worker or network work is admitted.
            if let Ok(mut permit) = self.reserve(&key) {
                permit.poll();
            }
        }
    }

    fn reserve(self: &Arc<Self>, home: &Path) -> Result<TallySessionPermit, TallySessionRefusal> {
        let mut slots = self.slots.lock().unwrap_or_else(|p| p.into_inner());
        let completion = match slots.get_mut(home) {
            Some(Slot::Owned) => return Err(TallySessionRefusal::Busy),
            Some(slot) => {
                let Slot::Retired(completion) = std::mem::replace(slot, Slot::Owned) else {
                    unreachable!("owned slot refused above")
                };
                completion
            }
            None => {
                if slots.len() >= self.limit {
                    return Err(TallySessionRefusal::Capacity);
                }
                let completion = Box::new(CompletionSlot { retirement: None });
                slots.insert(home.to_owned(), Slot::Owned);
                completion
            }
        };
        Ok(TallySessionPermit {
            registry: self.clone(),
            home: home.to_owned(),
            completion: Some(completion),
        })
    }
}

/// Exclusive opening/session claim. Failed construction restores any retained
/// public result. Hosts must use the same registry for the lifetime of a process.
#[must_use]
pub struct TallySessionPermit {
    registry: Arc<Registry>,
    home: PathBuf,
    completion: Option<Box<CompletionSlot>>,
}
impl TallySessionPermit {
    #[cfg(test)]
    pub(crate) fn test_completion_storage(&self) -> usize {
        std::ptr::from_ref(
            self.completion
                .as_deref()
                .expect("reserved completion storage"),
        ) as usize
    }

    fn poll(&mut self) -> bool {
        let completion = self
            .completion
            .as_mut()
            .expect("reserved completion storage");
        let Some(recovery) = &mut completion.retirement else {
            return true;
        };
        if recovery.poll() == TallyRetirementStatus::Pending {
            return false;
        }
        if !recovery.has_public_result() {
            completion.retirement = None;
        }
        true
    }

    /// Reconcile held public output before exposing the new member. Failure
    /// drops the candidate owner first and retains output for explicit recovery.
    pub fn attach(mut self, mut member: Member) -> Result<TallyOwnedMember, SpendError> {
        let completion = self
            .completion
            .as_mut()
            .expect("reserved completion storage");
        if let Some(recovery) = &completion.retirement {
            if let Err(error) = recovery.reconcile(&mut member) {
                drop(member);
                return Err(error);
            }
        }
        completion.retirement = None;
        Ok(TallyOwnedMember {
            member: Some(member),
            permit: self,
        })
    }
}
impl Drop for TallySessionPermit {
    fn drop(&mut self) {
        let mut slots = self
            .registry
            .slots
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let completion = self.completion.take().expect("reserved completion storage");
        if completion.retirement.is_some() {
            *slots.get_mut(&self.home).expect("reserved session slot") = Slot::Retired(completion);
        } else {
            slots.remove(&self.home);
        }
        self.registry.changed.notify_one();
    }
}

/// Normal Member access while alive. Drop ends private authority and transfers
/// only completion duty to the pre-reserved service, independent of UI lifetime.
pub struct TallyOwnedMember {
    member: Option<Member>,
    permit: TallySessionPermit,
}
#[cfg(test)]
impl TallyOwnedMember {
    pub(crate) fn test_completion_storage(&self) -> usize {
        self.permit.test_completion_storage()
    }
}
impl Deref for TallyOwnedMember {
    type Target = Member;
    fn deref(&self) -> &Member {
        self.member.as_ref().expect("owned member")
    }
}
impl DerefMut for TallyOwnedMember {
    fn deref_mut(&mut self) -> &mut Member {
        self.member.as_mut().expect("owned member")
    }
}
impl Drop for TallyOwnedMember {
    fn drop(&mut self) {
        self.permit
            .completion
            .as_mut()
            .expect("reserved completion storage")
            .retirement = self.member.take().and_then(Member::retire_tally_completion);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tally_retirement_registry_reserves_small_handles_before_opening() {
        assert!(std::mem::size_of::<Slot>() <= 2 * std::mem::size_of::<usize>());
        assert!(std::mem::size_of::<TallySessionPermit>() <= 8 * std::mem::size_of::<usize>());
        let registry = TallySessionRegistry::new().unwrap();
        let permits = (0..64)
            .map(|i| {
                registry
                    .claim(Path::new(&format!("/test/reserved-completion-{i}")))
                    .unwrap()
            })
            .collect::<Vec<_>>();
        assert!(permits
            .iter()
            .all(|p| p.completion.as_ref().unwrap().retirement.is_none()));
        assert!(matches!(
            registry.claim(Path::new("/test/excess")),
            Err(TallySessionRefusal::Capacity)
        ));
        eprintln!(
            "retirement registry: capacity=64, slot_bytes={}, permit_bytes={}, completion_bytes={}",
            std::mem::size_of::<Slot>(),
            std::mem::size_of::<TallySessionPermit>(),
            std::mem::size_of::<CompletionSlot>()
        );
        drop(permits);
        drop(registry.claim(Path::new("/test/released")).unwrap());
    }

    #[test]
    fn opening_claim_is_exclusive_and_constructor_failure_releases_capacity() {
        let registry = TallySessionRegistry::with_limit(1).unwrap();
        let a = Path::new("/test/a");
        let b = Path::new("/test/b");
        let opening = registry.claim(a).unwrap();
        assert!(matches!(registry.claim(a), Err(TallySessionRefusal::Busy)));
        assert!(matches!(
            registry.claim(b),
            Err(TallySessionRefusal::Capacity)
        ));
        drop(opening);
        drop(registry.claim(b).unwrap());
        assert!(registry.0.slots.lock().unwrap().is_empty());
    }
}
