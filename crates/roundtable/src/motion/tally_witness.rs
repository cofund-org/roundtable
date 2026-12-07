//! Interpret retained, owner-authenticated checkpoint evidence for one exact
//! resource claim. This is public coordination evidence, never a live permit.
use super::{
    tally_codec::{Error, Id},
    tally_inventory::Head,
    tally_nonce::Header,
    tally_policy::Policy,
    tally_readiness::{Reason, Resource},
};

/// Bound on a public evidence query, separate from the authoritative slot read.
pub(crate) use roundtable_core::store::tally_evidence::MAX_HEADS;

pub(crate) fn resource(
    policy: &Policy,
    header: &Header,
    mask: u32,
    context: Id,
    plan: Id,
    heads: &[Head],
) -> Result<Resource, Error> {
    header.validate_for(policy)?;
    let full = super::tally_checkpoint::full_mask(header.count)?;
    if mask == 0 || mask & !full != 0 || context == [0; 32] || plan == [0; 32] {
        return Err(Error::Binding);
    }
    if heads.len() > MAX_HEADS {
        return Err(Error::Bounds);
    }
    let id = header.id()?;
    for (i, head) in heads.iter().enumerate() {
        head.checkpoint().validate_for(policy, header.owner)?;
        if head
            .checkpoint()
            .windows
            .iter()
            .any(|w| w.header == id && w.count != header.count)
        {
            return Ok(Resource::Unavailable(Reason::HistoryConflict));
        }
        if heads[i + 1..]
            .iter()
            .any(|other| head.compatible(other) != Ok(true))
        {
            return Ok(Resource::Unavailable(Reason::HistoryConflict));
        }
    }
    // Any retained ordered presence/omission pair proves retirement. Neither
    // arrival order nor a later reintroduction can reverse that fact.
    for present in heads
        .iter()
        .filter(|h| h.checkpoint().windows.iter().any(|w| w.header == id))
    {
        if heads.iter().any(|later| {
            later.checkpoint().sequence > present.checkpoint().sequence
                && !later.checkpoint().windows.iter().any(|w| w.header == id)
        }) {
            return Ok(Resource::Unavailable(Reason::Retired));
        }
    }
    let Some(latest) = heads.iter().max_by_key(|h| h.checkpoint().sequence) else {
        return Ok(Resource::Unknown(Reason::EvidenceMissing));
    };
    let Some(window) = latest.checkpoint().windows.iter().find(|w| w.header == id) else {
        // Missing from a snapshot is not proof of an earlier activation.
        return Ok(Resource::Unknown(Reason::EvidenceMissing));
    };
    let used = window.unavailable & mask;
    if used == 0 {
        return Ok(Resource::Eligible);
    }
    let mut here = 0u32;
    let mut elsewhere = 0u32;
    for head in heads {
        let h = head.checkpoint();
        for delta in h.delta.iter().filter(|d| d.header == id) {
            if h.context == context && h.plan == plan {
                here |= delta.mask;
            } else {
                elsewhere |= delta.mask;
            }
        }
    }
    if used & elsewhere != 0 {
        return Ok(Resource::Unavailable(Reason::OtherAssignment));
    }
    if used == mask && used & here == used {
        return Ok(Resource::ReservedHere);
    }
    Ok(Resource::Unknown(Reason::UnattributedUse))
}
