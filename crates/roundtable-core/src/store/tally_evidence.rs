//! Bounded selection of public session evidence. Hosts authenticate every head,
//! capture protected proposal references, and retain exact storage ownership.
//! A selection is a projection candidate, never consent or signing permission.
use crate::motion::{
    tally_checkpoint::{MAX_DELTAS, MAX_WINDOWS},
    tally_codec::{tagged, Error, Id},
    tally_inventory::Head,
    tally_policy::Policy,
};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_HEADS: usize = 32;
/// Only references present in the bounded input can affect retention. Hosts
/// intersect admitted proposal references with these IDs while capturing them.
pub const MAX_REFERENCES: usize = (MAX_HEADS + 1) * (MAX_WINDOWS + MAX_DELTAS);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Intake {
    Added,
    Duplicate,
    Conflict,
    Full,
}
impl Intake {
    /// Independent projections may commit separately. Neither success nor a
    /// duplicate in one can hide incomplete/conflicting evidence in the other.
    pub fn combine(self, other: Self) -> Self {
        match (self, other) {
            (Self::Full, _) | (_, Self::Full) => Self::Full,
            (Self::Conflict, _) | (_, Self::Conflict) => Self::Conflict,
            (Self::Added, _) | (_, Self::Added) => Self::Added,
            _ => Self::Duplicate,
        }
    }
}
pub fn scope(policy: Id, owner: u8) -> Id {
    let mut bytes = policy.to_vec();
    bytes.push(owner);
    tagged(b"Roundtable/Tally/session-evidence-scope", &bytes)
}
pub fn identity(scope: Id, head: &Head) -> Result<Id, Error> {
    let mut bytes = scope.to_vec();
    bytes.extend(head.checkpoint().digest()?);
    Ok(tagged(b"Roundtable/Tally/session-evidence-head", &bytes))
}

pub enum Selection {
    Duplicate,
    Changed {
        incoming: Id,
        keep: BTreeSet<Id>,
        removed: Vec<Id>,
        conflict: bool,
    },
}

/// These are untrusted logical facts until their host-bound read is checked.
/// Selection preserves the existing deterministic SQL-ID ordering for ties.
pub fn select(
    policy: &Policy,
    owner: u8,
    old: &[Head],
    incoming: &Head,
    referenced: &BTreeSet<Id>,
) -> Result<Selection, Error> {
    select_with_inventory(policy, owner, old, incoming, referenced, &BTreeSet::new())
}

/// Cached offers also retain activation/omission evidence before a proposal is
/// bound. They do not pin every historical delta: attribution is retained only
/// for admitted proposal references. Both inputs remain bounded and advisory.
pub fn select_with_inventory(
    policy: &Policy,
    owner: u8,
    old: &[Head],
    incoming: &Head,
    referenced: &BTreeSet<Id>,
    inventory: &BTreeSet<Id>,
) -> Result<Selection, Error> {
    if old.len() > MAX_HEADS
        || referenced.len() > MAX_REFERENCES
        || inventory.len() > MAX_REFERENCES
    {
        return Err(Error::Bounds);
    }
    incoming.checkpoint().validate_for(policy, owner)?;
    let sid = scope(policy.id()?, owner);
    let id = identity(sid, incoming)?;
    let mut heads = BTreeMap::new();
    for head in old {
        head.checkpoint().validate_for(policy, owner)?;
        if heads.insert(identity(sid, head)?, head).is_some() {
            return Err(Error::Binding);
        }
    }
    if heads.contains_key(&id) {
        return Ok(Selection::Duplicate);
    }
    heads.insert(id, incoming);
    let mut keep = BTreeSet::new();
    if let Some((id, _)) = heads
        .iter()
        .max_by_key(|(id, h)| (h.checkpoint().sequence, **id))
    {
        keep.insert(*id);
    }
    let mut conflict = false;
    let values = heads.iter().collect::<Vec<_>>();
    for (i, (a, h)) in values.iter().enumerate() {
        if let Some((b, _)) = values[i + 1..]
            .iter()
            .find(|(_, other)| h.compatible(other) != Ok(true))
        {
            keep.extend([**a, **b]);
            conflict = true;
            break;
        }
    }
    for header in referenced.union(inventory) {
        if let Some((present, first)) = heads
            .iter()
            .filter(|(_, h)| h.checkpoint().windows.iter().any(|w| w.header == *header))
            .min_by_key(|(id, h)| (h.checkpoint().sequence, **id))
        {
            keep.insert(*present);
            if let Some((omitted, _)) = heads
                .iter()
                .filter(|(_, h)| {
                    h.checkpoint().sequence > first.checkpoint().sequence
                        && !h.checkpoint().windows.iter().any(|w| w.header == *header)
                })
                .min_by_key(|(id, h)| (h.checkpoint().sequence, **id))
            {
                keep.insert(*omitted);
            }
        }
        if referenced.contains(header) {
            keep.extend(
                heads
                    .iter()
                    .filter(|(_, h)| h.checkpoint().delta.iter().any(|d| d.header == *header))
                    .map(|(id, _)| *id),
            );
        }
    }
    let removed = heads
        .keys()
        .filter(|key| **key != id && !keep.contains(*key))
        .copied()
        .collect();
    Ok(Selection::Changed {
        incoming: id,
        keep,
        removed,
        conflict,
    })
}

#[cfg(test)]
mod tests;
