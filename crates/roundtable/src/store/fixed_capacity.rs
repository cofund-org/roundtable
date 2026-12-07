//! A payment's future children are reserved before consent, not on arrival.
//! Resource owners are stable; cryptographic Plan IDs remain transcript-bound.
use super::signing_blobs::{BlobRef, Kind};
use crate::motion::{nonce_window::Id, sign_protocol};
use std::collections::BTreeMap;

pub(crate) const MAX_PAYMENTS: usize = 32;
pub(crate) const FRAME: usize = super::log::MAX_PAYLOAD_BYTES + 82;
pub(crate) const APPROVER_KINDS: [Kind; 4] = [
    Kind::FixedManifest,
    Kind::FixedEvidence,
    Kind::FixedApproval,
    Kind::FixedPublication,
];
pub(crate) const PROPOSER_KINDS: [Kind; 3] = [
    Kind::FixedProposerPlan,
    Kind::FixedProposedManifest,
    Kind::FixedProposerOriginals,
];
pub(crate) const ROOT_SQL: u64 = sign_protocol::MAX_OBJECT_BYTES as u64
    + sign_protocol::MAX_FRAGMENTS as u64
        * (crate::socket::event::MAX_EVENT_BYTES as u64 + 2048 + 40);
pub(crate) const PROPOSER_SQL: u64 =
    sign_protocol::MAX_FRAGMENTS as u64 * (2 * crate::socket::event::MAX_EVENT_BYTES as u64 + 8192);
pub(crate) const APPROVER_SQL: u64 = 3 * 65_536 + 16_384 + 65_536 + 8_192;

pub(crate) fn owner(wallet: Id, configuration: Id, txid: Id, author: u8, proposer: u8) -> Id {
    let mut bytes = wallet.to_vec();
    bytes.extend(configuration);
    bytes.extend(txid);
    bytes.extend([author, proposer]);
    sign_protocol::digest(b"payment-child-capacity", &bytes)
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Capacity {
    pub wallet: Id,
    pub configuration: Id,
    pub txid: Id,
    pub author: u8,
    pub members: u8,
    /// Assignment is permanent, even after the corresponding work completes.
    #[serde(with = "crate::store::checkpoint_codec::map")]
    pub assigned: BTreeMap<u8, Id>,
    #[serde(with = "crate::store::checkpoint_codec::map")]
    pub roots: BTreeMap<u8, Root>,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Root {
    pub id: Id,
    /// Union of participants in the independently verified manifest groups.
    pub participants: u32,
    pub manifest: BlobRef,
    pub evidence: BlobRef,
}

impl Capacity {
    pub fn valid(&self) -> bool {
        self.wallet != [0; 32]
            && self.configuration != [0; 32]
            && self.txid != [0; 32]
            && (2..=20).contains(&self.members)
            && self.author < self.members
            && self
                .assigned
                .iter()
                .all(|(seat, id)| *seat < self.members && *id != [0; 32])
            && self.roots.iter().all(|(seat, r)| {
                *seat < self.members
                    && *seat != self.author
                    && r.id != [0; 32]
                    && r.participants & (1u32 << *seat) != 0
                    && r.participants & !((1u32 << self.members) - 1) == 0
                    && r.manifest.execution == self.owner(*seat)
                    && r.evidence.execution == self.owner(*seat)
                    && r.manifest.kind == Kind::FixedManifest
                    && r.evidence.kind == Kind::FixedEvidence
                    && r.manifest.history == r.evidence.history
                    && [&r.manifest, &r.evidence].iter().all(|b| {
                        b.history != [0; 32]
                            && b.digest != [0; 32]
                            && b.length as usize > super::signing_blobs::HEADER
                            && b.length as usize <= b.kind.limit()
                    })
            })
    }
    pub fn owner(&self, proposer: u8) -> Id {
        owner(
            self.wallet,
            self.configuration,
            self.txid,
            self.author,
            proposer,
        )
    }
    pub fn kinds(&self, proposer: u8) -> &'static [Kind] {
        if proposer == self.author {
            &PROPOSER_KINDS
        } else {
            &APPROVER_KINDS
        }
    }
    pub fn unfilled_kinds(&self, proposer: u8) -> &'static [Kind] {
        if self.roots.contains_key(&proposer) {
            &APPROVER_KINDS[2..]
        } else {
            self.kinds(proposer)
        }
    }
    pub fn output_sql(&self, proposer: u8) -> u64 {
        if proposer == self.author {
            PROPOSER_SQL
        } else {
            APPROVER_SQL
        }
    }
    pub fn child_journal(&self, proposer: u8) -> usize {
        FRAME * (1 + usize::from(proposer != self.author && !self.roots.contains_key(&proposer)))
            + if proposer == self.author {
                super::fixed_proposals::BUDGET
            } else {
                super::fixed_acts::BUDGET
            }
    }
    pub fn reserved(&self) -> usize {
        (0..self.members)
            .filter(|s| !self.assigned.contains_key(s))
            .map(|s| self.child_journal(s))
            .sum()
    }
    pub fn assign(&mut self, proposer: u8, plan: Id) -> Option<()> {
        if proposer >= self.members || plan == [0; 32] || self.assigned.contains_key(&proposer) {
            return None;
        }
        self.assigned.insert(proposer, plan);
        Some(())
    }
}
