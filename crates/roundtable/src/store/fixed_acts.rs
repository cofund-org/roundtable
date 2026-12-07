//! Durable ownership and completion reservations for fixed signing acts.
use super::signing_blobs::{BlobRef, Kind};
use crate::motion::nonce_window::Id;
use crate::motion::sign_protocol::Plan;
use std::collections::{BTreeMap, BTreeSet};

const FRAME: usize = super::log::MAX_PAYLOAD_BYTES + 82;
pub(crate) const BUDGET: usize = 24 * FRAME;
const FINISH_FLOOR: usize = 4 * FRAME;
fn is_false(value: &bool) -> bool {
    !*value
}

pub(crate) use roundtable_core::store::fixed_acts::{Act, Authority};

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) enum Record {
    Proposer(super::fixed_proposals::Record),
    Payment(super::fixed_payments::Record),
    ClosedFilesRetired {
        txid: Id,
    },
    Capacity {
        txid: Id,
        members: u8,
    },
    Root {
        txid: Id,
        proposer: u8,
        root: super::fixed_capacity::Root,
    },
    Prepared {
        #[serde(default, skip_serializing_if = "is_false")]
        tally_profile: bool,
        txid: Id,
        proposer: u8,
        participants: u32,
        payment_facts: Id,
        plan: Plan,
        authority: Authority,
        manifest: BlobRef,
        evidence: BlobRef,
    },
    Dependencies {
        act: Id,
        bundle: BlobRef,
    },
    Signed {
        act: Id,
        result: BlobRef,
    },
    /// Positive authenticated own-publication evidence, never a nonce claim.
    /// An optional preparation recovers the public context absent from a prefix.
    Recovered {
        act: Id,
        prepared: Option<Box<Record>>,
        result: BlobRef,
        artifact: BlobRef,
    },
    Publication {
        act: Id,
        artifact: BlobRef,
    },
    Released {
        act: Id,
        generation: u64,
    },
}

impl Record {
    /// The payment a fixed record names directly. Act- and proposal-keyed
    /// records return `None`: settlement removes what they name.
    pub(crate) fn txid(&self) -> Option<Id> {
        match self {
            Self::Payment(record) => Some(record.txid()),
            Self::ClosedFilesRetired { txid }
            | Self::Capacity { txid, .. }
            | Self::Root { txid, .. }
            | Self::Prepared { txid, .. } => Some(*txid),
            Self::Proposer(super::fixed_proposals::Record::Prepared { txid, .. }) => Some(*txid),
            Self::Recovered {
                prepared: Some(prepared),
                ..
            } => prepared.txid(),
            Self::Dependencies { .. } => None,
            Self::Proposer(_)
            | Self::Recovered { prepared: None, .. }
            | Self::Signed { .. }
            | Self::Publication { .. }
            | Self::Released { .. } => None,
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Index {
    pub proposers: super::fixed_proposals::Index,
    pub payments: super::fixed_payments::Index,
    #[serde(with = "crate::store::checkpoint_codec::map")]
    pub acts: BTreeMap<Id, Act>,
    /// Small permanent bindings prevent another manifest or group selection
    /// inheriting the same local approval after public work is retired.
    #[serde(with = "crate::store::checkpoint_codec::map")]
    pub bindings: BTreeMap<(Id, u8, u8), Id>,
    #[serde(with = "crate::store::checkpoint_codec::map")]
    pub capacity: BTreeMap<Id, super::fixed_capacity::Capacity>,
    pub reserved: usize,
    pub consumed_txids: BTreeSet<Id>,
    pub closed: BTreeSet<Id>,
    pub closed_cleanup: BTreeSet<Id>,
    /// Work cursor index; historical closed/completed payments are never
    /// scanned to choose the next active signing obligation.
    pub active: BTreeSet<Id>,
}

fn reference(r: &BlobRef, act: Id, kind: Kind) -> bool {
    r.execution == act
        && r.kind == kind
        && r.history != [0; 32]
        && r.digest != [0; 32]
        && r.length as usize > super::signing_blobs::HEADER
        && r.length as usize <= kind.limit()
}

impl Index {
    /// Called only as an effect of a protected verified-decline closure or a
    /// protected local stop (D9). Saved public results and permanent nonce
    /// ownership are not discarded.
    pub fn close(&mut self, txid: Id) -> Option<()> {
        if self.closed.contains(&txid) || !self.payments.payments.contains_key(&txid) {
            return Some(());
        }
        let mut returned = self.capacity.get(&txid).map_or(0, |c| c.reserved());
        for a in self.acts.values_mut().filter(|a| a.txid == txid) {
            returned = returned.checked_add(a.remaining)?;
            a.remaining = 0;
        }
        for p in self
            .proposers
            .entries
            .values_mut()
            .filter(|p| p.txid == txid)
        {
            returned = returned.checked_add(p.remaining)?;
            self.proposers.reserved = self.proposers.reserved.checked_sub(p.remaining)?;
            p.remaining = 0;
        }
        let payment = self.payments.payments.get_mut(&txid)?;
        if payment.completion.is_none() {
            let refund = payment.remaining.checked_sub(2 * FRAME)?;
            self.payments.reserved = self.payments.reserved.checked_sub(refund)?;
            returned = returned.checked_add(refund)?;
            payment.remaining = 2 * FRAME;
        }
        self.reserved = self.reserved.checked_sub(returned)?;
        self.closed.insert(txid);
        self.active.remove(&txid);
        if !payment.private_work_retired {
            self.closed_cleanup.insert(txid);
        }
        Some(())
    }
    /// S17: drop the payment, its capacity, every act and proposer plan of it,
    /// and its place in `active`, `closed` and `closed_cleanup`, returning all
    /// of their reservation. Act bindings, consumed txids, proposer bindings
    /// and assigned positions stay. Capacity counts only while its payment is
    /// open, so it is refunded before `closed` forgets the payment.
    pub fn settle(&mut self, txid: Id) -> Option<()> {
        let mut next = self.clone();
        let acts = next
            .acts
            .iter()
            .filter(|(_, a)| a.txid == txid)
            .map(|(id, _)| *id)
            .collect::<Vec<_>>();
        for id in acts {
            let act = next.acts.remove(&id)?;
            next.reserved = next.reserved.checked_sub(act.remaining)?;
        }
        let before = next.proposers.reserved;
        next.proposers.retire(txid)?;
        next.reserved = next
            .reserved
            .checked_sub(before)?
            .checked_add(next.proposers.reserved)?;
        if let Some(capacity) = next.capacity.remove(&txid) {
            if !next.closed.contains(&txid) {
                next.reserved = next.reserved.checked_sub(capacity.reserved())?;
            }
        }
        if let Some(payment) = next.payments.payments.remove(&txid) {
            next.payments.reserved = next.payments.reserved.checked_sub(payment.remaining)?;
            next.reserved = next.reserved.checked_sub(payment.remaining)?;
        }
        next.closed.remove(&txid);
        next.closed_cleanup.remove(&txid);
        next.active.remove(&txid);
        if !next.valid() {
            return None;
        }
        *self = next;
        Some(())
    }
    /// A private draft may own capacity before consent. Release it only while
    /// no plan, public root or nonce consumption has ever been bound to it.
    pub fn discard_unapproved(&mut self, txid: Id) -> Option<()> {
        if self.consumed_txids.contains(&txid)
            || self.acts.values().any(|a| a.txid == txid)
            || self.proposers.entries.values().any(|p| p.txid == txid)
            || self.bindings.keys().any(|(t, _, _)| *t == txid)
            || self.proposers.bindings.keys().any(|(t, _)| *t == txid)
            || self
                .capacity
                .get(&txid)
                .is_some_and(|c| !c.assigned.is_empty() || !c.roots.is_empty())
        {
            return None;
        }
        let payment = self.payments.payments.get(&txid)?;
        if payment.completion.is_some() || payment.private_work_retired {
            return None;
        }
        let budget = payment.remaining;
        let unassigned = self.capacity.get(&txid).map_or(0, |c| c.reserved());
        let remaining = self.reserved.checked_sub(budget.checked_add(unassigned)?)?;
        let payment_remaining = self.payments.reserved.checked_sub(budget)?;
        self.payments.payments.remove(&txid);
        self.capacity.remove(&txid);
        self.active.remove(&txid);
        self.reserved = remaining;
        self.payments.reserved = payment_remaining;
        Some(())
    }

    pub fn live_refs(&self) -> Vec<&BlobRef> {
        self.acts
            .values()
            .flat_map(Act::refs)
            .chain(self.payments.refs())
            .chain(self.proposers.refs())
            .chain(
                self.capacity
                    .values()
                    .flat_map(|c| c.roots.values().flat_map(|r| [&r.manifest, &r.evidence])),
            )
            .collect()
    }
    pub fn owners(&self) -> BTreeSet<Id> {
        self.acts
            .values()
            .flat_map(|a| a.refs().map(|r| r.execution))
            .chain(
                self.capacity
                    .values()
                    .flat_map(|c| (0..c.members).map(|s| c.owner(s))),
            )
            .chain(self.payments.owners())
            .chain(self.proposers.owners())
            .collect()
    }
    pub fn valid(&self) -> bool {
        let expected_active = self
            .payments
            .payments
            .values()
            .filter(|p| !p.private_work_retired && !self.closed.contains(&p.txid))
            .map(|p| p.txid)
            .collect::<BTreeSet<_>>();
        if self.active != expected_active {
            return false;
        }
        let Some(mut reserved) = self.payments.reserved.checked_add(self.proposers.reserved) else {
            return false;
        };
        for (txid, c) in &self.capacity {
            if *txid != c.txid
                || !c.valid()
                || self.payments.payments.get(txid).is_none_or(|p| {
                    p.wallet != c.wallet
                        || p.configuration != c.configuration
                        || p.seat != c.author
                        || p.private_work_retired
                })
            {
                return false;
            }
            let Some(next) = reserved.checked_add(if self.closed.contains(txid) {
                0
            } else {
                c.reserved()
            }) else {
                return false;
            };
            reserved = next;
            for (seat, id) in &c.assigned {
                if *seat == c.author {
                    if self
                        .proposers
                        .entries
                        .get(id)
                        .is_none_or(|p| p.txid != *txid || p.seat != *seat)
                    {
                        return false;
                    }
                } else if self.acts.get(id).is_none_or(|a| {
                    a.txid != *txid || a.proposer != *seat || a.plan.author != c.author
                }) {
                    return false;
                }
            }
        }
        if self
            .capacity
            .keys()
            .filter(|id| !self.closed.contains(*id))
            .count()
            > super::fixed_capacity::MAX_PAYMENTS
            || !self.closed_cleanup.is_subset(&self.closed)
            || self
                .closed
                .iter()
                .any(|id| !self.payments.payments.contains_key(id))
            || !self.payments.valid(&self.closed)
            || !self.proposers.valid(&self.closed)
            || self.proposers.entries.values().any(|p| {
                self.payments.payments.get(&p.txid).is_none_or(|w| {
                    w.baseline != p.authority.baseline
                        || w.private_work_retired
                        || w.proposer_host != Some(p.host_binding)
                }) || self.capacity.get(&p.txid).is_none_or(|c| {
                    c.author != p.seat
                        || c.assigned.get(&p.seat) != Some(&p.id)
                        || c.owner(p.seat) != p.plan.execution
                })
            })
        {
            return false;
        }
        for (id, a) in &self.acts {
            let Some(capacity) = self.capacity.get(&a.txid) else {
                return false;
            };
            let owner = capacity.owner(a.proposer);
            if capacity.roots.get(&a.proposer).is_some_and(|r| {
                r.id != a.plan.manifest || r.manifest != a.manifest || r.evidence != a.evidence
            }) {
                return false;
            }
            if a.tally.as_ref().is_some_and(|s| {
                !a.tally_profile || !s.valid(&a.plan) || (a.result.is_some() && !s.complete())
            }) {
                return false;
            }
            if a.dependencies.as_ref().is_some_and(|r| {
                !a.tally_profile
                    || !reference(
                        r,
                        crate::table::tally_delivery::scope(*id),
                        Kind::TallyDependencies,
                    )
                    || r.history != a.manifest.history
            }) {
                return false;
            }
            if capacity.author != a.plan.author
                || capacity.assigned.get(&a.proposer) != Some(id)
                || a.participants >> capacity.members != 0
                || a.plan.id().ok() != Some(*id)
                || a.txid == [0; 32]
                || a.proposer >= 20
                || a.participants >> 20 != 0
                || a.participants & (1 << a.proposer) == 0
                || a.plan
                    .groups
                    .iter()
                    .any(|mask| mask & a.participants != *mask)
                || a.proposer == a.plan.author
                || a.payment_facts == [0; 32]
                || a.authority.baseline == [0; 32]
                || a.authority.review == [0; 32]
                || a.authority.incarnation == 0
                || self
                    .payments
                    .payments
                    .get(&a.txid)
                    .is_none_or(|p| p.baseline != a.authority.baseline || p.private_work_retired)
                || a.remaining > BUDGET
                || a.released.is_some() && a.remaining != 0
                || a.released == Some(0)
                || a.publication.is_some() && a.result.is_none()
                || a.released.is_some() && a.publication.is_none()
                || a.result.is_some() && !a.consumed
                || a.consumed && !self.consumed_txids.contains(&a.txid)
                || self.closed.contains(&a.txid) && a.remaining != 0
                || !self.closed.contains(&a.txid)
                    && a.released.is_none()
                    && a.remaining
                        < if a.result.is_none() {
                            FINISH_FLOOR
                        } else if a.publication.is_none() {
                            2 * FRAME
                        } else {
                            FRAME
                        }
                || a.authority.review
                    != crate::motion::sign_protocol::payment_review(a.payment_facts)
                || self.bindings.get(&(a.txid, a.proposer, a.plan.author)) != Some(id)
                || !reference(&a.manifest, owner, Kind::FixedManifest)
                || !reference(&a.evidence, owner, Kind::FixedEvidence)
                || a.result
                    .as_ref()
                    .is_some_and(|r| !reference(r, owner, Kind::FixedApproval))
                || a.publication
                    .as_ref()
                    .is_some_and(|r| !reference(r, owner, Kind::FixedPublication))
                || a.refs().any(|r| r.history != a.manifest.history)
            {
                return false;
            }
            let Some(next) = reserved.checked_add(a.remaining) else {
                return false;
            };
            reserved = next;
        }
        let unique_bindings = self.bindings.values().copied().collect::<BTreeSet<_>>();
        reserved == self.reserved
            && unique_bindings.len() == self.bindings.len()
            && !self.consumed_txids.contains(&[0; 32])
            && self.bindings.iter().all(|((txid, proposer, author), id)| {
                *txid != [0; 32]
                    && *proposer < 20
                    && *author < 20
                    && proposer != author
                    && *id != [0; 32]
            })
    }

    /// Scoped nonce records may spend the reservation, but cannot consume the
    /// final result/publication/release allowance. All checks precede mutation.
    pub fn effect_allowed(
        &self,
        id: Id,
        record: &super::nonce_windows::Record,
        bytes: usize,
    ) -> bool {
        use super::nonce_windows::Record as W;
        let Some(a) = self.acts.get(&id) else {
            return false;
        };
        if self.closed.contains(&a.txid)
            || a.result.is_some()
            || a.released.is_some()
            || a.remaining
                .checked_sub(bytes)
                .is_none_or(|left| left < FINISH_FLOOR)
        {
            return false;
        }
        let Some(claims) = a.native_claims() else {
            return false;
        };
        match record {
            W::Claimed { window, claim } => {
                claim.owner == a.plan.manifest
                    && claim.transcript == id
                    && claims.contains(&(*window, claim.mask))
            }
            W::Skipped { window, .. } | W::Retired { window, .. } => {
                claims.iter().any(|(w, _)| w == window)
            }
            _ => false,
        }
    }

    /// Called only immediately after effect_allowed under the same exclusive
    /// journal fold, with no intervening mutation of this index.
    pub fn charge_effect(&mut self, id: Id, bytes: usize, record: &super::nonce_windows::Record) {
        use super::nonce_windows::Record as W;
        let act = self.acts.get_mut(&id).expect("effect checked");
        let consumed = match record {
            W::Claimed { .. } | W::Retired { .. } => true,
            W::Skipped { window, mask } => act.native_claims().is_some_and(|claims| {
                claims
                    .iter()
                    .any(|(w, used)| w == window && used & mask != 0)
            }),
            _ => false,
        };
        if consumed {
            act.consumed = true;
            self.consumed_txids.insert(act.txid);
        }
        act.remaining -= bytes;
        self.reserved -= bytes;
    }

    pub(crate) fn tally_effect(
        &mut self,
        id: Id,
        state: super::tally_private::State,
        bytes: usize,
    ) -> Option<()> {
        let act = self.acts.get_mut(&id)?;
        let remaining = act.remaining.checked_sub(bytes)?;
        // Maximum binary component frames plus native reconciliation/claims
        // and the existing result/publication/release floor fit the act budget.
        let required = if act.tally.is_none() {
            state.components.len() * (36 + 68 + 2 * 82) + 9 * FRAME + FINISH_FLOOR
        } else {
            FINISH_FLOOR
        };
        if !act.tally_profile || !state.valid(&act.plan) || remaining < required {
            return None;
        }
        let reserved = self.reserved.checked_sub(bytes)?;
        act.tally = Some(state);
        act.remaining = remaining;
        self.reserved = reserved;
        Some(())
    }
    pub fn absorb(&mut self, record: &Record, bytes: usize) -> Option<()> {
        if let Record::Recovered {
            act,
            prepared,
            result,
            artifact,
        } = record
        {
            let mut next = self.clone();
            if let Some(prepared) = prepared {
                let Record::Prepared { plan, .. } = prepared.as_ref() else {
                    return None;
                };
                if plan.id().ok() != Some(*act) || next.acts.contains_key(act) {
                    return None;
                }
                next.absorb(prepared, 0)?;
            }
            let a = next.acts.get_mut(act)?;
            if next.closed.contains(&a.txid)
                || a.released.is_some()
                || a.result.as_ref().is_some_and(|old| old != result)
                || a.publication.as_ref().is_some_and(|old| old != artifact)
                || !reference(result, a.manifest.execution, Kind::FixedApproval)
                || !reference(artifact, a.manifest.execution, Kind::FixedPublication)
                || result.history != a.manifest.history
                || artifact.history != a.manifest.history
            {
                return None;
            }
            let remaining = a.remaining.checked_sub(bytes)?;
            if remaining < FRAME {
                return None;
            }
            if a.tally_profile {
                a.tally = None;
            }
            a.result = Some(result.clone());
            a.publication = Some(artifact.clone());
            a.consumed = true;
            a.remaining = remaining;
            next.reserved = next.reserved.checked_sub(bytes)?;
            next.consumed_txids.insert(a.txid);
            *self = next;
            return Some(());
        }
        match record {
            Record::Recovered { .. } => unreachable!("handled above"),
            Record::ClosedFilesRetired { txid } => {
                if !self.closed_cleanup.contains(txid) {
                    return None;
                }
                let p = self.payments.payments.get_mut(txid)?;
                let remaining = if p.completion.is_none() {
                    FRAME
                } else {
                    p.remaining.checked_sub(bytes)?
                };
                self.payments.reserved = self
                    .payments
                    .reserved
                    .checked_sub(p.remaining - remaining)?;
                self.reserved = self.reserved.checked_sub(p.remaining - remaining)?;
                p.remaining = remaining;
                self.closed_cleanup.remove(txid);
            }
            Record::Capacity { txid, members } => {
                let p = self.payments.payments.get(txid)?;
                let c = super::fixed_capacity::Capacity {
                    wallet: p.wallet,
                    configuration: p.configuration,
                    txid: *txid,
                    author: p.seat,
                    members: *members,
                    assigned: BTreeMap::new(),
                    roots: BTreeMap::new(),
                };
                if !c.valid()
                    || self.closed.contains(txid)
                    || p.completion.is_some()
                    || p.private_work_retired
                    || self.capacity.contains_key(txid)
                    || self
                        .capacity
                        .keys()
                        .filter(|id| !self.closed.contains(*id))
                        .count()
                        >= super::fixed_capacity::MAX_PAYMENTS
                {
                    return None;
                }
                self.reserved = self.reserved.checked_add(c.reserved())?;
                self.capacity.insert(*txid, c);
            }
            Record::Root {
                txid,
                proposer,
                root,
            } => {
                let c = self.capacity.get_mut(txid)?;
                if self.closed.contains(txid)
                    || c.assigned.contains_key(proposer)
                    || c.roots.contains_key(proposer)
                {
                    return None;
                }
                let mut next = c.clone();
                next.roots.insert(*proposer, root.clone());
                if !next.valid() {
                    return None;
                }
                self.reserved = self
                    .reserved
                    .checked_sub(c.reserved().checked_sub(next.reserved())?)?;
                *c = next;
            }
            Record::Proposer(record) => {
                let transfer = if let super::fixed_proposals::Record::Prepared {
                    id,
                    txid,
                    seat,
                    plan,
                    ..
                } = record
                {
                    let c = self.capacity.get(txid)?;
                    if *seat != c.author
                        || plan.execution != c.owner(*seat)
                        || c.assigned.contains_key(seat)
                    {
                        return None;
                    }
                    Some((*txid, *seat, *id, c.child_journal(*seat)))
                } else {
                    None
                };
                let before = self.proposers.reserved;
                self.proposers.absorb(record, bytes, &self.closed)?;
                if let Some((txid, seat, id, budget)) = transfer {
                    self.capacity.get_mut(&txid)?.assign(seat, id)?;
                    self.reserved = self.reserved.checked_sub(budget)?;
                }
                self.reserved = self
                    .reserved
                    .checked_sub(before)?
                    .checked_add(self.proposers.reserved)?;
                if let super::fixed_proposals::Record::Produced { id, .. }
                | super::fixed_proposals::Record::Recovered { id, .. } = record
                {
                    self.consumed_txids
                        .insert(self.proposers.entries.get(id)?.txid);
                }
            }
            Record::Payment(record) => {
                let before = self.payments.reserved;
                self.payments.absorb(record, bytes, &self.closed)?;
                if let super::fixed_payments::Record::Reserved { txid, .. } = record {
                    self.active.insert(*txid);
                }
                self.reserved = self
                    .reserved
                    .checked_sub(before)?
                    .checked_add(self.payments.reserved)?;
                if let super::fixed_payments::Record::PrivateWorkRetired { txid } = record {
                    self.active.remove(txid);
                    self.closed_cleanup.remove(txid);
                    if let Some(c) = self.capacity.remove(txid) {
                        if !self.closed.contains(txid) {
                            self.reserved = self.reserved.checked_sub(c.reserved())?;
                        }
                    }
                    let before = self.proposers.reserved;
                    self.proposers.retire(*txid)?;
                    self.reserved = self
                        .reserved
                        .checked_sub(before)?
                        .checked_add(self.proposers.reserved)?;
                    let ids = self
                        .acts
                        .iter()
                        .filter(|(_, a)| a.txid == *txid)
                        .map(|(id, _)| *id)
                        .collect::<Vec<_>>();
                    for id in ids {
                        let a = self.acts.remove(&id)?;
                        self.reserved = self.reserved.checked_sub(a.remaining)?;
                    }
                }
            }
            Record::Prepared {
                tally_profile,
                txid,
                proposer,
                participants,
                payment_facts,
                plan,
                authority,
                manifest,
                evidence,
            } => {
                let id = plan.id().ok()?;
                let capacity = self.capacity.get(txid)?;
                let owner = capacity.owner(*proposer);
                if capacity.roots.get(proposer).is_some_and(|r| {
                    r.id != plan.manifest || &r.manifest != manifest || &r.evidence != evidence
                }) {
                    return None;
                }
                if self.closed.contains(txid)
                    || capacity.author != plan.author
                    || *proposer >= capacity.members
                    || *participants >> capacity.members != 0
                    || capacity.assigned.contains_key(proposer)
                    || self.acts.contains_key(&id)
                    || self.bindings.contains_key(&(*txid, *proposer, plan.author))
                    || *txid == [0; 32]
                    || *proposer >= 20
                    || *payment_facts == [0; 32]
                    || authority.review
                        != crate::motion::sign_protocol::payment_review(*payment_facts)
                    || *participants >> 20 != 0
                    || *participants & (1 << proposer) == 0
                    || plan.groups.iter().any(|mask| mask & participants != *mask)
                    || *proposer == plan.author
                    || authority.baseline == [0; 32]
                    || authority.review == [0; 32]
                    || authority.incarnation == 0
                    || !reference(manifest, owner, Kind::FixedManifest)
                    || !reference(evidence, owner, Kind::FixedEvidence)
                    || evidence.history != manifest.history
                {
                    return None;
                }
                let reserved = self
                    .reserved
                    .checked_sub(capacity.child_journal(*proposer))?
                    .checked_add(BUDGET)?;
                self.capacity.get_mut(txid)?.assign(*proposer, id)?;
                self.acts.insert(
                    id,
                    Act {
                        tally_profile: *tally_profile,
                        tally: None,
                        dependencies: None,
                        txid: *txid,
                        proposer: *proposer,
                        participants: *participants,
                        payment_facts: *payment_facts,
                        plan: plan.clone(),
                        authority: authority.clone(),
                        manifest: manifest.clone(),
                        evidence: evidence.clone(),
                        result: None,
                        publication: None,
                        released: None,
                        remaining: BUDGET,
                        consumed: false,
                    },
                );
                self.bindings.insert((*txid, *proposer, plan.author), id);
                self.reserved = reserved;
            }
            Record::Dependencies { act, bundle } => {
                let a = self.acts.get_mut(act)?;
                if !a.tally_profile
                    || self.closed.contains(&a.txid)
                    || a.released.is_some()
                    || a.dependencies.is_some()
                    || a.tally.is_some()
                    || !reference(
                        bundle,
                        crate::table::tally_delivery::scope(*act),
                        Kind::TallyDependencies,
                    )
                    || bundle.history != a.manifest.history
                {
                    return None;
                }
                let remaining = a.remaining.checked_sub(bytes)?;
                if remaining < FINISH_FLOOR {
                    return None;
                }
                a.dependencies = Some(bundle.clone());
                a.remaining = remaining;
                self.reserved = self.reserved.checked_sub(bytes)?;
            }
            Record::Signed { act, result } => {
                let a = self.acts.get_mut(act)?;
                if self.closed.contains(&a.txid)
                    || !a.consumed
                    || a.result.is_some()
                    || a.released.is_some()
                    || !reference(result, a.manifest.execution, Kind::FixedApproval)
                    || result.history != a.manifest.history
                {
                    return None;
                }
                let remaining = a.remaining.checked_sub(bytes)?;
                if remaining < 2 * FRAME {
                    return None;
                }
                a.result = Some(result.clone());
                a.remaining = remaining;
                self.reserved -= bytes;
            }
            Record::Publication { act, artifact } => {
                let a = self.acts.get_mut(act)?;
                if self.closed.contains(&a.txid)
                    || a.result.is_none()
                    || a.publication.is_some()
                    || a.released.is_some()
                    || !reference(artifact, a.manifest.execution, Kind::FixedPublication)
                    || artifact.history != a.manifest.history
                {
                    return None;
                }
                let remaining = a.remaining.checked_sub(bytes)?;
                if remaining < FRAME {
                    return None;
                }
                a.publication = Some(artifact.clone());
                a.remaining = remaining;
                self.reserved -= bytes;
            }
            Record::Released { act, generation } => {
                let a = self.acts.get_mut(act)?;
                if self.closed.contains(&a.txid)
                    || *generation == 0
                    || a.result.is_none()
                    || a.publication.is_none()
                    || a.released.is_some()
                    || a.remaining < bytes
                {
                    return None;
                }
                a.released = Some(*generation);
                self.reserved -= a.remaining;
                a.remaining = 0;
            }
        }
        Some(())
    }
}

#[cfg(test)]
mod settle_tests {
    use super::*;
    use crate::store::fixed_payments::{Display, Record as P};

    fn reserved(txid: Id) -> Record {
        Record::Payment(P::Reserved {
            txid,
            wallet: [1; 32],
            configuration: [2; 32],
            baseline: [3; 32],
            seat: 0,
            display: Display {
                proposer: 0,
                memo: String::new(),
                replaces: None,
            },
        })
    }

    /// S17: settlement removes the payment and its capacity and returns their
    /// reservation, but keeps the permanent nonce and binding facts.
    #[test]
    fn settlement_removes_payment_capacity_and_reservation_but_keeps_permanent_facts() {
        let mut index = Index::default();
        index.absorb(&reserved([9; 32]), 0).unwrap();
        index
            .absorb(
                &Record::Capacity {
                    txid: [9; 32],
                    members: 2,
                },
                256,
            )
            .unwrap();
        index.absorb(&reserved([8; 32]), 0).unwrap();
        index.bindings.insert(([9; 32], 1, 0), [7; 32]);
        index.consumed_txids.insert([9; 32]);
        index.proposers.bindings.insert(([9; 32], 0), [6; 32]);
        index.proposers.assigned.insert((1, [5; 16]), 1);
        assert!(index.valid());
        let other = index.payments.payments[&[8; 32]].remaining;
        index.settle([9; 32]).unwrap();
        assert!(index.valid());
        assert!(!index.payments.payments.contains_key(&[9; 32]));
        assert!(!index.capacity.contains_key(&[9; 32]));
        assert!(!index.active.contains(&[9; 32]));
        assert_eq!(
            index.reserved, other,
            "only the live payment is still reserved"
        );
        assert_eq!(index.bindings.get(&([9; 32], 1, 0)), Some(&[7; 32]));
        assert!(index.consumed_txids.contains(&[9; 32]));
        assert_eq!(index.proposers.bindings.get(&([9; 32], 0)), Some(&[6; 32]));
        assert_eq!(index.proposers.assigned.get(&(1, [5; 16])), Some(&1));
    }

    /// S17: a closed payment's capacity was already returned; settling it
    /// does not return it twice.
    #[test]
    fn settling_a_closed_payment_does_not_refund_capacity_twice() {
        let mut index = Index::default();
        index.absorb(&reserved([9; 32]), 0).unwrap();
        index
            .absorb(
                &Record::Capacity {
                    txid: [9; 32],
                    members: 2,
                },
                256,
            )
            .unwrap();
        index.close([9; 32]).unwrap();
        index.settle([9; 32]).unwrap();
        assert_eq!(index.reserved, 0);
        assert!(index.closed.is_empty() && index.closed_cleanup.is_empty());
        assert!(index.valid());
    }
}
