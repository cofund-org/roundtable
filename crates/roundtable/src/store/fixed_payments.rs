//! One protected completion obligation per transaction, shared by its acts.
use super::signing_blobs::{BlobRef, Kind};
use crate::motion::{nonce_window::Id, sign_protocol};
use std::collections::{BTreeMap, BTreeSet};

const FRAME: usize = super::log::MAX_PAYLOAD_BYTES + 82;
pub(crate) const BUDGET: usize = 8 * FRAME;
const MAX_PENDING: usize = 32;

pub(crate) fn owner(wallet: Id, configuration: Id, txid: Id) -> Id {
    let mut bytes = wallet.to_vec();
    bytes.extend(configuration);
    bytes.extend(txid);
    sign_protocol::digest(b"payment-completion", &bytes)
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) enum Record {
    Reserved {
        txid: Id,
        wallet: Id,
        configuration: Id,
        baseline: Id,
        seat: u8,
        display: Display,
    },
    Completed {
        txid: Id,
        witness: BlobRef,
    },
    Projected {
        txid: Id,
    },
    Publication {
        txid: Id,
        witness: Id,
        artifact: BlobRef,
    },
    Released {
        txid: Id,
        witness: Id,
        generation: u64,
    },
    PrivateWorkRetired {
        txid: Id,
    },
    PublicWorkSettled {
        txid: Id,
    },
    ClosedPublicSettled {
        txid: Id,
    },
    RepairCapacity {
        txid: Id,
    },
    CompletionRecovered {
        txid: Id,
        previous: Id,
        witness: BlobRef,
    },
    PublicationRecovered {
        txid: Id,
        witness: Id,
        previous: Id,
        artifact: BlobRef,
    },
}

impl Record {
    pub(crate) fn txid(&self) -> Id {
        match self {
            Self::Reserved { txid, .. }
            | Self::Completed { txid, .. }
            | Self::Projected { txid }
            | Self::Publication { txid, .. }
            | Self::Released { txid, .. }
            | Self::PrivateWorkRetired { txid }
            | Self::PublicWorkSettled { txid }
            | Self::ClosedPublicSettled { txid }
            | Self::RepairCapacity { txid }
            | Self::CompletionRecovered { txid, .. }
            | Self::PublicationRecovered { txid, .. } => *txid,
        }
    }
}

/// Existing local presentation, retained for repair; never signing authority.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Display {
    pub proposer: u8,
    pub memo: String,
    pub replaces: Option<Id>,
}
impl Display {
    fn valid(&self) -> bool {
        self.proposer < 20 && self.memo.len() <= crate::envelope::payload::MAX_MEMO_BYTES
    }
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Payment {
    pub txid: Id,
    pub wallet: Id,
    pub configuration: Id,
    pub baseline: Id,
    pub seat: u8,
    /// The host that accepted real payment consent, before any proposer plan.
    /// Public completion and recovered signature evidence do not populate it.
    pub proposer_host: Option<Id>,
    pub display: Display,
    pub owner: Id,
    pub completion: Option<BlobRef>,
    pub projected: bool,
    pub publication: Option<BlobRef>,
    pub released: Option<u64>,
    pub private_work_retired: bool,
    pub remaining: usize,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Index {
    #[serde(with = "crate::store::checkpoint_codec::map")]
    pub payments: BTreeMap<Id, Payment>,
    pub reserved: usize,
}

impl Index {
    pub fn refs(&self) -> impl Iterator<Item = &BlobRef> {
        self.payments
            .values()
            .flat_map(|p| p.completion.iter().chain(p.publication.iter()))
    }
    pub fn owners(&self) -> BTreeSet<Id> {
        self.payments.values().map(|p| p.owner).collect()
    }
    pub fn valid(&self, closed: &BTreeSet<Id>) -> bool {
        self.payments
            .values()
            .filter(|p| p.completion.is_none() && !closed.contains(&p.txid))
            .count()
            <= MAX_PENDING
            && self.payments.iter().all(|(txid, p)| {
                *txid == p.txid
                    && *txid != [0; 32]
                    && p.wallet != [0; 32]
                    && p.configuration != [0; 32]
                    && p.baseline != [0; 32]
                    && p.seat < 20
                    && p.proposer_host != Some([0; 32])
                    && p.display.valid()
                    && p.owner == owner(p.wallet, p.configuration, p.txid)
                    && p.remaining <= BUDGET
                    && (if closed.contains(txid) {
                        p.remaining >= FRAME
                    } else {
                        p.remaining
                            >= FRAME
                                * (1 + usize::from(!p.projected)
                                    + usize::from(p.publication.is_none())
                                    + usize::from(p.released.is_none())
                                    + usize::from(!p.private_work_retired))
                    })
                    && (p.completion.is_some() || p.remaining == BUDGET || closed.contains(txid))
                    && (!p.projected || p.completion.is_some())
                    && (p.publication.is_none() || p.completion.is_some())
                    && (p.released.is_none() || (p.projected && p.publication.is_some()))
                    && p.released != Some(0)
                    && (!p.private_work_retired || p.completion.is_some())
                    && p.completion.as_ref().is_none_or(|r| {
                        r.execution == p.owner
                            && r.kind == Kind::FixedCompletion
                            && r.history != [0; 32]
                            && r.digest != [0; 32]
                            && r.length as usize > super::signing_blobs::HEADER
                            && r.length as usize <= Kind::FixedCompletion.limit()
                    })
                    && p.publication.as_ref().is_none_or(|r| {
                        r.execution == p.owner
                            && r.kind == Kind::FixedCompletionPublication
                            && r.history == p.completion.as_ref().map_or([0; 32], |w| w.history)
                            && r.digest != [0; 32]
                            && r.length as usize > super::signing_blobs::HEADER
                            && r.length as usize <= Kind::FixedCompletionPublication.limit()
                    })
            })
            && self
                .payments
                .values()
                .try_fold(0usize, |sum, p| sum.checked_add(p.remaining))
                == Some(self.reserved)
    }
    pub fn absorb(&mut self, record: &Record, bytes: usize, closed: &BTreeSet<Id>) -> Option<()> {
        match record {
            Record::ClosedPublicSettled { txid } => {
                let p = self.payments.get_mut(txid)?;
                if !closed.contains(txid)
                    || p.completion.is_none()
                    || !p.projected
                    || p.remaining <= FRAME
                {
                    return None;
                }
                self.reserved = self.reserved.checked_sub(p.remaining - FRAME)?;
                p.remaining = FRAME;
            }
            Record::Reserved {
                txid,
                wallet,
                configuration,
                baseline,
                seat,
                display,
            } => {
                if *txid == [0; 32]
                    || *wallet == [0; 32]
                    || *configuration == [0; 32]
                    || *baseline == [0; 32]
                    || *seat >= 20
                    || !display.valid()
                    || self.payments.contains_key(txid)
                    || self
                        .payments
                        .values()
                        .filter(|p| p.completion.is_none() && !closed.contains(&p.txid))
                        .count()
                        >= MAX_PENDING
                {
                    return None;
                }
                let reserved = self.reserved.checked_add(BUDGET)?;
                self.payments.insert(
                    *txid,
                    Payment {
                        txid: *txid,
                        wallet: *wallet,
                        configuration: *configuration,
                        baseline: *baseline,
                        seat: *seat,
                        proposer_host: None,
                        display: display.clone(),
                        owner: owner(*wallet, *configuration, *txid),
                        completion: None,
                        projected: false,
                        publication: None,
                        released: None,
                        private_work_retired: false,
                        remaining: BUDGET,
                    },
                );
                self.reserved = reserved;
            }
            Record::Completed { txid, witness } => {
                let p = self.payments.get_mut(txid)?;
                if p.completion.is_some()
                    || witness.kind != Kind::FixedCompletion
                    || witness.execution != p.owner
                    || witness.history == [0; 32]
                    || witness.digest == [0; 32]
                    || witness.length as usize <= super::signing_blobs::HEADER
                    || witness.length as usize > Kind::FixedCompletion.limit()
                {
                    return None;
                }
                let remaining = p.remaining.checked_sub(bytes)?;
                if remaining < 5 * FRAME {
                    return None;
                }
                p.remaining = remaining;
                p.completion = Some(witness.clone());
                self.reserved -= bytes;
            }
            Record::Projected { txid } => {
                let p = self.payments.get_mut(txid)?;
                if p.completion.is_none() || p.projected {
                    return None;
                }
                let remaining = p.remaining.checked_sub(bytes)?;
                if remaining
                    < FRAME
                        * (2 + usize::from(p.publication.is_none())
                            + usize::from(p.released.is_none()))
                {
                    return None;
                }
                p.remaining = remaining;
                p.projected = true;
                self.reserved -= bytes;
            }
            Record::Publication {
                txid,
                witness,
                artifact,
            } => {
                let p = self.payments.get_mut(txid)?;
                let completion = p.completion.as_ref()?;
                if completion.digest != *witness
                    || p.publication.is_some()
                    || artifact.execution != p.owner
                    || artifact.kind != Kind::FixedCompletionPublication
                    || artifact.history != completion.history
                    || artifact.digest == [0; 32]
                    || artifact.length as usize <= super::signing_blobs::HEADER
                    || artifact.length as usize > Kind::FixedCompletionPublication.limit()
                {
                    return None;
                }
                let remaining = p.remaining.checked_sub(bytes)?;
                if remaining < FRAME * (3 + usize::from(!p.projected)) {
                    return None;
                }
                p.remaining = remaining;
                p.publication = Some(artifact.clone());
                self.reserved -= bytes;
            }
            Record::Released {
                txid,
                witness,
                generation,
            } => {
                let p = self.payments.get_mut(txid)?;
                if p.completion.as_ref()?.digest != *witness
                    || !p.projected
                    || p.publication.is_none()
                    || p.released.is_some()
                    || *generation == 0
                {
                    return None;
                }
                let remaining = p.remaining.checked_sub(bytes)?;
                if remaining < 2 * FRAME {
                    return None;
                }
                p.remaining = remaining;
                p.released = Some(*generation);
                self.reserved -= bytes;
            }
            Record::PrivateWorkRetired { txid } => {
                let p = self.payments.get_mut(txid)?;
                if p.released.is_none() || p.private_work_retired {
                    return None;
                }
                let remaining = p.remaining.checked_sub(bytes)?;
                if remaining < FRAME {
                    return None;
                }
                p.remaining = remaining;
                p.private_work_retired = true;
                self.reserved -= bytes;
            }
            Record::PublicWorkSettled { txid } => {
                let p = self.payments.get_mut(txid)?;
                if !p.private_work_retired
                    || !p.projected
                    || p.publication.is_none()
                    || p.released.is_none()
                    || p.remaining <= FRAME
                    || p.remaining < bytes + FRAME
                {
                    return None;
                }
                self.reserved = self.reserved.checked_sub(p.remaining - FRAME)?;
                p.remaining = FRAME;
            }
            Record::RepairCapacity { txid } => {
                let p = self.payments.get_mut(txid)?;
                if (p.completion.is_none() && !closed.contains(txid)) || p.remaining == BUDGET {
                    return None;
                }
                self.reserved = self
                    .reserved
                    .checked_add(BUDGET.checked_sub(p.remaining)?)?;
                p.remaining = BUDGET;
            }
            Record::CompletionRecovered {
                txid,
                previous,
                witness,
            } => {
                let p = self.payments.get_mut(txid)?;
                let old = p.completion.as_ref()?;
                if old.digest != *previous
                    || witness.execution != p.owner
                    || witness.kind != Kind::FixedCompletion
                    || witness.history != old.history
                    || witness.digest == [0; 32]
                    || witness.length as usize <= super::signing_blobs::HEADER
                    || witness.length as usize > Kind::FixedCompletion.limit()
                {
                    return None;
                }
                let remaining = p.remaining.checked_sub(bytes)?;
                if remaining < 5 * FRAME {
                    return None;
                }
                if old != witness {
                    p.projected = false;
                    p.publication = None;
                    p.released = None;
                }
                p.completion = Some(witness.clone());
                p.remaining = remaining;
                self.reserved -= bytes;
            }
            Record::PublicationRecovered {
                txid,
                witness,
                previous,
                artifact,
            } => {
                let p = self.payments.get_mut(txid)?;
                let old = p.publication.as_ref()?;
                if p.completion.as_ref()?.digest != *witness
                    || old.digest != *previous
                    || artifact.execution != p.owner
                    || artifact.kind != Kind::FixedCompletionPublication
                    || artifact.history != old.history
                    || artifact.digest == [0; 32]
                    || artifact.length as usize <= super::signing_blobs::HEADER
                    || artifact.length as usize > Kind::FixedCompletionPublication.limit()
                {
                    return None;
                }
                let remaining = p.remaining.checked_sub(bytes)?;
                if remaining < 3 * FRAME {
                    return None;
                }
                if old != artifact {
                    p.released = None;
                }
                p.publication = Some(artifact.clone());
                p.remaining = remaining;
                self.reserved -= bytes;
            }
        }
        Some(())
    }
}
