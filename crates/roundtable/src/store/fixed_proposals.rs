//! Immutable proposer plans and their one saved public signing result.
use super::{
    fixed_acts::Authority,
    signing_blobs::{BlobRef, Kind},
};
use crate::motion::{nonce_window::Id, sign_protocol};
use std::collections::{BTreeMap, BTreeSet};
const FRAME: usize = super::log::MAX_PAYLOAD_BYTES + 82;
pub(crate) const BUDGET: usize = 8 * FRAME;

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) enum Record {
    Prepared {
        id: Id,
        txid: Id,
        seat: u8,
        facts: Id,
        payment_facts: Id,
        host_binding: Id,
        authority: Authority,
        plan: BlobRef,
        allocations: Vec<(u8, [u8; 16], u32)>,
    },
    Produced {
        id: Id,
        manifest_id: Id,
        manifest: BlobRef,
    },
    Recovered {
        id: Id,
        manifest_id: Id,
        manifest: BlobRef,
        originals: BlobRef,
    },
    Publication {
        id: Id,
        originals: BlobRef,
    },
    Released {
        id: Id,
        generation: u64,
    },
}
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Proposal {
    pub id: Id,
    pub txid: Id,
    pub seat: u8,
    pub facts: Id,
    pub payment_facts: Id,
    pub host_binding: Id,
    pub authority: Authority,
    pub plan: BlobRef,
    pub manifest_id: Option<Id>,
    pub manifest: Option<BlobRef>,
    pub originals: Option<BlobRef>,
    pub released: Option<u64>,
    pub remaining: usize,
    pub allocations: Vec<(u8, [u8; 16], u32)>,
}
impl Proposal {
    pub fn refs(&self) -> impl Iterator<Item = &BlobRef> {
        std::iter::once(&self.plan)
            .chain(self.manifest.iter())
            .chain(self.originals.iter())
    }
}
#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Index {
    #[serde(with = "crate::store::checkpoint_codec::map")]
    pub entries: BTreeMap<Id, Proposal>,
    #[serde(with = "crate::store::checkpoint_codec::map")]
    pub bindings: BTreeMap<(Id, u8), Id>,
    #[serde(with = "crate::store::checkpoint_codec::map")]
    pub assigned: BTreeMap<(u8, [u8; 16]), u32>,
    pub reserved: usize,
}
fn reference(r: &BlobRef, id: Id, kind: Kind) -> bool {
    id != [0; 32]
        && r.execution == id
        && r.kind == kind
        && r.history != [0; 32]
        && r.digest != [0; 32]
        && r.length as usize > super::signing_blobs::HEADER
        && r.length as usize <= kind.limit()
}
impl Index {
    pub fn refs(&self) -> impl Iterator<Item = &BlobRef> {
        self.entries.values().flat_map(Proposal::refs)
    }
    pub fn owners(&self) -> BTreeSet<Id> {
        self.entries.values().map(|p| p.plan.execution).collect()
    }
    pub fn valid(&self, closed: &BTreeSet<Id>) -> bool {
        self.entries
            .values()
            .filter(|p| !closed.contains(&p.txid))
            .count()
            <= 32
            && self
                .assigned
                .iter()
                .all(|((seat, id), mask)| *seat < 20 && *id != [0; 16] && *mask != 0)
            && self.bindings.values().collect::<BTreeSet<_>>().len() == self.bindings.len()
            && self
                .bindings
                .iter()
                .all(|((txid, seat), id)| *txid != [0; 32] && *seat < 20 && *id != [0; 32])
            && self.entries.iter().all(|(id, p)| {
                p.id == *id
                    && *id != [0; 32]
                    && p.txid != [0; 32]
                    && p.seat < 20
                    && p.facts != [0; 32]
                    && p.payment_facts != [0; 32]
                    && p.host_binding != [0; 32]
                    && p.authority.baseline != [0; 32]
                    && p.authority.review == sign_protocol::payment_review(p.payment_facts)
                    && p.authority.incarnation > 0
                    && p.remaining <= BUDGET
                    && p.released != Some(0)
                    && (p.originals.is_none() || p.manifest.is_some())
                    && (p.released.is_none() || p.originals.is_some())
                    && (if p.released.is_some() || closed.contains(&p.txid) {
                        p.remaining == 0
                    } else {
                        p.remaining
                            >= FRAME
                                * (1 + usize::from(p.manifest.is_none())
                                    + usize::from(p.originals.is_none()))
                    })
                    && self.bindings.get(&(p.txid, p.seat)) == Some(id)
                    && allocations_valid(p.seat, &p.allocations)
                    && p.allocations.iter().all(|(seat, id, mask)| {
                        self.assigned
                            .get(&(*seat, *id))
                            .is_some_and(|used| used & mask == *mask)
                    })
                    && p.manifest_id.is_some() == p.manifest.is_some()
                    && p.manifest_id != Some([0; 32])
                    && reference(&p.plan, p.plan.execution, Kind::FixedProposerPlan)
                    && p.manifest
                        .as_ref()
                        .is_none_or(|r| reference(r, p.plan.execution, Kind::FixedProposedManifest))
                    && p.originals.as_ref().is_none_or(|r| {
                        reference(r, p.plan.execution, Kind::FixedProposerOriginals)
                    })
                    && p.refs().all(|r| r.history == p.plan.history)
            })
            && self
                .entries
                .values()
                .try_fold(0usize, |sum, p| sum.checked_add(p.remaining))
                == Some(self.reserved)
    }
    pub fn absorb(&mut self, record: &Record, bytes: usize, closed: &BTreeSet<Id>) -> Option<()> {
        match record {
            Record::Recovered {
                id,
                manifest_id,
                manifest,
                originals,
            } => {
                let p = self.entries.get_mut(id)?;
                if closed.contains(&p.txid)
                    || *manifest_id == [0; 32]
                    || p.released.is_some()
                    || p.originals.is_some()
                    || p.manifest_id.is_some_and(|old| old != *manifest_id)
                    || p.manifest.as_ref().is_some_and(|old| old != manifest)
                    || !reference(manifest, p.plan.execution, Kind::FixedProposedManifest)
                    || !reference(originals, p.plan.execution, Kind::FixedProposerOriginals)
                    || manifest.history != p.plan.history
                    || originals.history != p.plan.history
                {
                    return None;
                }
                let remaining = p.remaining.checked_sub(bytes)?;
                if remaining < FRAME {
                    return None;
                }
                p.manifest_id = Some(*manifest_id);
                p.manifest = Some(manifest.clone());
                p.originals = Some(originals.clone());
                p.remaining = remaining;
                self.reserved = self.reserved.checked_sub(bytes)?;
            }
            Record::Prepared {
                id,
                txid,
                seat,
                facts,
                payment_facts,
                host_binding,
                authority,
                plan,
                allocations,
            } => {
                if closed.contains(txid)
                    || self
                        .entries
                        .values()
                        .filter(|p| !closed.contains(&p.txid))
                        .count()
                        >= 32
                    || self.entries.contains_key(id)
                    || self.bindings.contains_key(&(*txid, *seat))
                    || *id == [0; 32]
                    || *txid == [0; 32]
                    || *seat >= 20
                    || *facts == [0; 32]
                    || authority.baseline == [0; 32]
                    || *payment_facts == [0; 32]
                    || *host_binding == [0; 32]
                    || authority.review != sign_protocol::payment_review(*payment_facts)
                    || authority.incarnation == 0
                    || !reference(plan, plan.execution, Kind::FixedProposerPlan)
                    || !allocations_valid(*seat, allocations)
                    || allocations.iter().any(|(s, w, m)| {
                        self.assigned
                            .get(&(*s, *w))
                            .is_some_and(|used| used & m != 0)
                    })
                {
                    return None;
                }
                self.reserved = self.reserved.checked_add(BUDGET)?;
                self.entries.insert(
                    *id,
                    Proposal {
                        id: *id,
                        txid: *txid,
                        seat: *seat,
                        facts: *facts,
                        payment_facts: *payment_facts,
                        host_binding: *host_binding,
                        authority: authority.clone(),
                        plan: plan.clone(),
                        manifest_id: None,
                        manifest: None,
                        originals: None,
                        released: None,
                        remaining: BUDGET,
                        allocations: allocations.clone(),
                    },
                );
                self.bindings.insert((*txid, *seat), *id);
                for (seat, id, mask) in allocations {
                    *self.assigned.entry((*seat, *id)).or_default() |= *mask;
                }
            }
            Record::Produced {
                id,
                manifest_id,
                manifest,
            } => {
                let p = self.entries.get_mut(id)?;
                if closed.contains(&p.txid)
                    || p.manifest.is_some()
                    || *manifest_id == [0; 32]
                    || !reference(manifest, p.plan.execution, Kind::FixedProposedManifest)
                    || manifest.history != p.plan.history
                {
                    return None;
                }
                let remaining = p.remaining.checked_sub(bytes)?;
                if remaining < 2 * FRAME {
                    return None;
                }
                p.manifest_id = Some(*manifest_id);
                p.manifest = Some(manifest.clone());
                p.remaining = remaining;
                self.reserved -= bytes;
            }
            Record::Publication { id, originals } => {
                let p = self.entries.get_mut(id)?;
                if closed.contains(&p.txid)
                    || p.manifest.is_none()
                    || p.originals.is_some()
                    || !reference(originals, p.plan.execution, Kind::FixedProposerOriginals)
                    || originals.history != p.plan.history
                {
                    return None;
                }
                let remaining = p.remaining.checked_sub(bytes)?;
                if remaining < FRAME {
                    return None;
                }
                p.originals = Some(originals.clone());
                p.remaining = remaining;
                self.reserved -= bytes;
            }
            Record::Released { id, generation } => {
                let p = self.entries.get_mut(id)?;
                if closed.contains(&p.txid)
                    || p.originals.is_none()
                    || p.released.is_some()
                    || *generation == 0
                    || p.remaining < bytes
                {
                    return None;
                }
                p.released = Some(*generation);
                self.reserved -= p.remaining;
                p.remaining = 0;
            }
        }
        Some(())
    }
    pub fn retire(&mut self, txid: Id) -> Option<()> {
        let ids = self
            .entries
            .iter()
            .filter(|(_, p)| p.txid == txid)
            .map(|(id, _)| *id)
            .collect::<Vec<_>>();
        for id in ids {
            let p = self.entries.remove(&id)?;
            self.reserved = self.reserved.checked_sub(p.remaining)?;
        }
        Some(())
    }
}
fn allocations_valid(proposer: u8, allocations: &[(u8, [u8; 16], u32)]) -> bool {
    !allocations.is_empty()
        && allocations.len() <= 76
        && allocations
            .windows(2)
            .all(|w| (w[0].0, w[0].1) < (w[1].0, w[1].1))
        && allocations
            .iter()
            .all(|(seat, id, mask)| *seat < 20 && *seat != proposer && *id != [0; 16] && *mask != 0)
}

/// Compact journal form for the largest allocation plan. JSON's decimal byte
/// arrays cannot fit 76 window references plus exact consent in one 4-KiB frame.
pub(crate) fn encode_prepared(record: &Record) -> Option<Vec<u8>> {
    let Record::Prepared {
        id,
        txid,
        seat,
        facts,
        payment_facts,
        host_binding,
        authority,
        plan,
        allocations,
    } = record
    else {
        return None;
    };
    if !allocations_valid(*seat, allocations) || plan.kind != Kind::FixedProposerPlan {
        return None;
    }
    let mut bytes = Vec::with_capacity(303 + 21 * allocations.len());
    bytes.extend(id);
    bytes.extend(txid);
    bytes.push(*seat);
    bytes.extend(facts);
    bytes.extend(payment_facts);
    bytes.extend(host_binding);
    bytes.extend(authority.baseline);
    bytes.extend(authority.review);
    bytes.extend(authority.incarnation.to_be_bytes());
    bytes.extend(plan.history);
    bytes.extend(plan.execution);
    bytes.push(plan.kind as u8);
    bytes.extend(plan.length.to_be_bytes());
    bytes.extend(plan.digest);
    bytes.push(allocations.len() as u8);
    for (author, window, mask) in allocations {
        bytes.push(*author);
        bytes.extend(window);
        bytes.extend(mask.to_be_bytes());
    }
    Some(bytes)
}
pub(crate) fn decode_prepared(bytes: &[u8]) -> Option<Record> {
    fn take<const N: usize>(bytes: &[u8], at: &mut usize) -> Option<[u8; N]> {
        let value = bytes.get(*at..at.checked_add(N)?)?.try_into().ok()?;
        *at += N;
        Some(value)
    }
    let mut at = 0;
    let id = take(bytes, &mut at)?;
    let txid = take(bytes, &mut at)?;
    let seat = take::<1>(bytes, &mut at)?[0];
    let facts = take(bytes, &mut at)?;
    let payment_facts = take(bytes, &mut at)?;
    let host_binding = take(bytes, &mut at)?;
    let authority = Authority {
        baseline: take(bytes, &mut at)?,
        review: take(bytes, &mut at)?,
        incarnation: u64::from_be_bytes(take(bytes, &mut at)?),
    };
    let history = take(bytes, &mut at)?;
    let execution = take(bytes, &mut at)?;
    if take::<1>(bytes, &mut at)?[0] != Kind::FixedProposerPlan as u8 {
        return None;
    }
    let plan = BlobRef {
        history,
        execution,
        kind: Kind::FixedProposerPlan,
        length: u32::from_be_bytes(take(bytes, &mut at)?),
        digest: take(bytes, &mut at)?,
    };
    let count = usize::from(take::<1>(bytes, &mut at)?[0]);
    if count == 0 || count > 76 || bytes.len() != at + count * 21 {
        return None;
    }
    let mut allocations = Vec::with_capacity(count);
    for _ in 0..count {
        allocations.push((
            take::<1>(bytes, &mut at)?[0],
            take(bytes, &mut at)?,
            u32::from_be_bytes(take(bytes, &mut at)?),
        ));
    }
    let record = Record::Prepared {
        id,
        txid,
        seat,
        facts,
        payment_facts,
        host_binding,
        authority,
        plan,
        allocations,
    };
    (encode_prepared(&record)?.as_slice() == bytes).then_some(record)
}
