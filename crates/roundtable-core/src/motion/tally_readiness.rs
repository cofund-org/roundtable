//! Read-only assessment of immutable signing dependencies. This module cannot
//! authorize private entry, mutate a plan, or turn nonce burns into signatures.
use std::collections::BTreeSet;

/// Why a required author action cannot currently be established or produced.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Reason {
    EvidenceMissing,
    UnattributedUse,
    ChainUnavailable,
    StorageUnavailable,
    Retired,
    Expired,
    CreationBlockChanged,
    OtherAssignment,
    HistoryConflict,
    ContinuityLost,
    PolicyChanged,
}

/// A resource observation, already scoped by the caller to this exact action.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Resource {
    /// Eligible for the exact action, subject to the real private-entry gates.
    Eligible,
    /// An explicit reservation for this action. Not a signature or fresh permit.
    ReservedHere,
    /// No positive current proof, or an inherited burn with no attribution.
    Unknown(Reason),
    /// Authenticated/local evidence prohibits new use of a required resource.
    Unavailable(Reason),
}

/// The entire immutable author vector, not one hand-picked surviving group.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Author {
    pub owner: u8,
    pub unavailable: bool,
    pub unknown: bool,
    pub reasons: Vec<Reason>,
}
impl Author {
    pub fn from_resources(owner: u8, resources: &[Resource]) -> Self {
        let mut reasons = BTreeSet::new();
        let mut unavailable = false;
        let mut unknown = resources.is_empty();
        if unknown {
            reasons.insert(Reason::EvidenceMissing);
        }
        for resource in resources {
            match resource {
                Resource::Eligible | Resource::ReservedHere => {}
                Resource::Unknown(reason) => {
                    unknown = true;
                    reasons.insert(*reason);
                }
                Resource::Unavailable(reason) => {
                    unavailable = true;
                    reasons.insert(*reason);
                }
            }
        }
        Self {
            owner,
            unavailable,
            unknown,
            reasons: reasons.into_iter().collect(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    /// Verified contribution vectors cover a group. The existing Bitcoin
    /// completion verifier still owns final transaction acceptance.
    ContributionsComplete,
    /// At least one route remains; its missing authors have potential work.
    Pending,
    /// A route might remain, but every surviving route has unknown evidence.
    Unknown,
    /// Every current route needs an unavailable missing contribution.
    Blocked,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Group {
    pub mask: u32,
    pub verified: u32,
    pub blocked: u32,
    pub unknown: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Assessment {
    pub state: State,
    pub groups: Vec<Group>,
    pub authors: Vec<Author>,
}
impl Assessment {
    /// Advice about usefulness only. Consent, ownership, freshness, local
    /// one-use history and the checkpoint barrier are still checked at entry.
    pub fn useful_for(&self, owner: u8) -> bool {
        if owner >= 20 || self.state == State::ContributionsComplete {
            return false;
        }
        if self
            .authors
            .iter()
            .any(|a| a.owner == owner && a.unavailable)
        {
            return false;
        }
        let bit = 1u32 << owner;
        self.groups
            .iter()
            .any(|g| g.mask & bit != 0 && g.verified & bit == 0 && g.blocked == 0)
    }

    /// Never union signers across incompatible groups to reach a threshold.
    pub fn signatures(&self) -> u32 {
        self.groups
            .iter()
            .map(|g| g.verified.count_ones())
            .max()
            .unwrap_or(0)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Bounds,
    Binding,
}

/// Reduce already verified public facts into advisory progress.
///
/// The caller must authenticate the manifest (including the proposer vector)
/// and each complete group/author contribution represented by `verified`.
/// This function checks layout/observation consistency, not signatures, wallet
/// facts or live nonce authority. Its result cannot grant private entry.
pub fn reduce(
    members: usize,
    threshold: u8,
    proposer: u8,
    masks: &[u32],
    verified: &[(u32, u8)],
    authors: &[Author],
) -> Result<Assessment, Error> {
    if !(2..=20).contains(&members)
        || threshold < 2
        || usize::from(threshold) > members
        || usize::from(proposer) >= members
        || masks.is_empty()
        || masks.len() > 6
        || authors.len() > members
    {
        return Err(Error::Bounds);
    }
    let roster = (1u32 << members) - 1;
    let proposer_bit = 1u32 << proposer;
    if masks.windows(2).any(|w| w[0] >= w[1])
        || masks.iter().any(|m| {
            m & !roster != 0 || m & proposer_bit == 0 || m.count_ones() != u32::from(threshold)
        })
    {
        return Err(Error::Binding);
    }
    let mut seen = 0u32;
    let mut blocked = 0u32;
    // An omitted observation is unknown, never usable by default.
    let mut unknown = roster & !proposer_bit;
    for author in authors {
        if usize::from(author.owner) >= members || seen & (1 << author.owner) != 0 {
            return Err(Error::Binding);
        }
        let bit = 1u32 << author.owner;
        seen |= bit;
        if author.unavailable {
            blocked |= bit;
        }
        if author.unknown {
            unknown |= bit;
        } else {
            unknown &= !bit;
        }
    }
    let mut groups = masks
        .iter()
        .map(|mask| Group {
            mask: *mask,
            // A checked public manifest already contains the proposer's
            // verified vector. Retirement of its unused pool cannot undo it.
            verified: proposer_bit,
            blocked: 0,
            unknown: 0,
        })
        .collect::<Vec<_>>();
    for (mask, owner) in verified {
        if usize::from(*owner) >= members || *owner == proposer {
            return Err(Error::Binding);
        }
        let group = groups
            .iter_mut()
            .find(|g| g.mask == *mask)
            .ok_or(Error::Binding)?;
        let bit = 1u32 << owner;
        if group.mask & bit == 0 {
            return Err(Error::Binding);
        }
        group.verified |= bit;
    }
    for group in &mut groups {
        let missing = group.mask & !group.verified;
        group.blocked = missing & blocked;
        group.unknown = missing & unknown;
    }
    let state = if groups.iter().any(|g| g.verified == g.mask) {
        State::ContributionsComplete
    } else if groups.iter().all(|g| g.blocked != 0) {
        State::Blocked
    } else if groups.iter().any(|g| g.blocked == 0 && g.unknown == 0) {
        State::Pending
    } else {
        State::Unknown
    };
    Ok(Assessment {
        state,
        groups,
        authors: authors.to_vec(),
    })
}

#[cfg(test)]
#[path = "tally_readiness_tests.rs"]
mod tests;
