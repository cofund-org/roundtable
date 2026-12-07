//! Public Tally offers tied to the existing host-marker allocation journal.
use super::{nonce_windows, tally_checkpoints};
use crate::motion::{
    nonce_window::{Descriptor, Scope as LegacyScope, WindowId},
    tally_codec::{Error, Id, Reader},
    tally_nonce::{Header, Offer},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[path = "tally_supply_heights.rs"]
mod heights;
pub use heights::CreationHeightCache;

pub const MAX_WINDOWS: usize = 76;
pub const MAX_OBLIGATIONS: usize = MAX_WINDOWS * 2;
pub const NOTICE_SQL: u64 = 2 * (2 * crate::limits::MAX_EVENT_BYTES as u64 + 8192);
pub const NOTICE_JOURNAL: usize = 4 * (crate::limits::MAX_JOURNAL_PAYLOAD_BYTES + 82);

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Notice {
    pub activation: tally_checkpoints::Head,
    pub retirement: tally_checkpoints::Head,
}
impl Notice {
    pub fn valid(&self, header: Id) -> bool {
        let (Ok(a), Ok(r)) = (self.activation.checkpoint(), self.retirement.checkpoint()) else {
            return false;
        };
        self.activation.validate().is_ok()
            && self.retirement.validate().is_ok()
            && self.activation.compatible(&self.retirement) == Ok(true)
            && a.sequence < r.sequence
            && a.windows.iter().any(|w| w.header == header)
            && !r.windows.iter().any(|w| w.header == header)
    }
}

pub fn scope(header: &Header) -> LegacyScope {
    LegacyScope {
        wallet: header.wallet,
        configuration: header.configuration,
        owner: header.owner_seal,
        proposer: header.proposer,
        scheme: header.scheme,
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Window {
    pub offer: Vec<u8>,
    pub allocation: WindowId,
    pub installation: Id,
    pub runtime: Id,
    pub activated: Option<Id>,
    pub retired: bool,
    pub activation: Option<tally_checkpoints::Head>,
    pub notified: bool,
}
impl Window {
    pub fn decoded(&self) -> Result<Offer, Error> {
        Offer::decode(&self.offer)
    }
    pub fn descriptor(&self) -> Result<Descriptor, Error> {
        Ok(self.descriptor_for(&self.decoded()?.header))
    }
    fn descriptor_for(&self, h: &Header) -> Descriptor {
        Descriptor {
            scope: scope(h),
            installation: self.installation,
            generation: h.generation,
            salt: h.salt,
            count: h.count,
        }
    }
    fn valid(&self, id: Id) -> bool {
        // Validate the complete window against its map key.
        let Ok(offer) = self.decoded() else {
            return false;
        };
        let descriptor = self.descriptor_for(&offer.header);
        self.activation.as_ref().map(|h| h.event()) == self.activated
            && self.activation.as_ref().is_none_or(|proof| {
                proof.validate().is_ok()
                    && proof.scope() == Ok((offer.header.policy, offer.header.owner_seal))
                    && proof.checkpoint().is_ok_and(|c| {
                        c.windows.iter().any(|w| {
                            w.header == id && w.count == offer.header.count && w.unavailable == 0
                        })
                    })
            })
            && (!self.notified || self.retired && self.activated.is_some())
            && self.runtime != [0; 32]
            && self.activated != Some([0; 32])
            && offer.header.id() == Ok(id)
            && descriptor.valid()
            && descriptor.id() == self.allocation
    }
}
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Index {
    #[serde(with = "crate::store::checkpoint_codec::map")]
    pub windows: BTreeMap<Id, Window>,
    #[serde(with = "crate::store::checkpoint_codec::map")]
    pub notices: BTreeMap<Id, Notice>,
}
/// Successful public window checks within a replay. No serialized cache,
/// chain observations, local nonce-use permissions or negative results are retained.
#[derive(Default)]
pub struct VerifiedWindows(BTreeMap<Id, Window>);

impl VerifiedWindows {
    pub fn valid(&mut self, index: &Index) -> bool {
        self.0.retain(|id, _| index.windows.contains_key(id));
        index.valid_windows(|id, window| {
            if self.0.get(&id).is_some_and(|prior| prior == window) {
                return true;
            }
            if !window.valid(id) {
                return false;
            }
            self.0.insert(id, window.clone());
            true
        })
    }
}

impl Index {
    pub fn valid(&self) -> bool {
        self.valid_windows(|id, window| window.valid(id))
    }
    fn valid_windows(&self, mut check: impl FnMut(Id, &Window) -> bool) -> bool {
        let mut allocations = BTreeSet::new();
        self.windows.len() <= MAX_OBLIGATIONS
            && self.promises().len() <= MAX_OBLIGATIONS
            && self.notices.iter().all(|(id, n)| {
                n.valid(*id)
                    && self.windows.get(id).is_none_or(|w| {
                        w.retired && !w.notified && w.activation.as_ref() == Some(&n.activation)
                    })
            })
            && self
                .windows
                .iter()
                .all(|(id, w)| check(*id, w) && allocations.insert(w.allocation))
            && self.windows.values().filter(|w| !w.retired).count() <= MAX_WINDOWS
    }
    pub fn can_create(&self, h: &Header) -> bool {
        self.valid() && self.can_create_validated(h)
    }
    // Only after validating this unchanged index in the same call.
    fn can_create_validated(&self, h: &Header) -> bool {
        self.windows.len() < MAX_OBLIGATIONS
            && self.promises().len() < MAX_OBLIGATIONS
            && self.windows.values().filter(|w| !w.retired).count() < MAX_WINDOWS
            && self
                .windows
                .values()
                .filter(|w| !w.retired && w.decoded().is_ok_and(|o| scope(&o.header) == scope(h)))
                .count()
                < crate::motion::tally_nonce::proposer_window_limit(h.scheme)
    }
    pub fn absorb(
        &mut self,
        record: &Record,
        allocations: &nonce_windows::Index,
        checkpoints: &tally_checkpoints::Index,
    ) -> Option<()> {
        self.absorb_with(
            record,
            allocations,
            checkpoints,
            &mut VerifiedWindows::default(),
        )
    }

    pub fn absorb_with(
        &mut self,
        record: &Record,
        allocations: &nonce_windows::Index,
        checkpoints: &tally_checkpoints::Index,
        verified: &mut VerifiedWindows,
    ) -> Option<()> {
        if !verified.valid(self) {
            return None;
        }
        match record {
            Record::Generated {
                offer,
                allocation,
                runtime,
            } => {
                let o = Offer::decode(offer).ok()?;
                let h = &o.header;
                let id = h.id().ok()?;
                let a = allocations.windows.get(allocation)?;
                if self.windows.contains_key(&id)
                    || !self.can_create_validated(h)
                    || a.retired.is_some()
                    || a.used() != 0
                    || self.windows.values().any(|w| w.allocation == *allocation)
                {
                    return None;
                }
                let value = Window {
                    offer: offer.clone(),
                    allocation: *allocation,
                    installation: a.descriptor.installation,
                    runtime: *runtime,
                    activated: None,
                    retired: false,
                    activation: None,
                    notified: false,
                };
                if !value.valid(id) || value.descriptor().ok()? != a.descriptor {
                    return None;
                }
                self.windows.insert(id, value);
            }
            Record::Activated { header, checkpoint } => {
                let w = self.windows.get_mut(header)?;
                let h = w.decoded().ok()?.header;
                let slot = checkpoints.slots.get(&(h.policy, h.owner_seal))?;
                if w.retired
                    || w.activated.is_some()
                    || checkpoints.holds_owner(h.owner_seal)
                    || slot.confirmed.as_ref()?.event() != *checkpoint
                    || slot.latest().ok()??.event() != *checkpoint
                {
                    return None;
                }
                let c = slot.confirmed.as_ref()?.checkpoint().ok()?;
                if !c.windows.iter().any(|entry| {
                    entry.header == *header && entry.count == h.count && entry.unavailable == 0
                }) {
                    return None;
                }
                let a = allocations.windows.get(&w.allocation)?;
                if a.retired.is_some() || a.used() != 0 {
                    return None;
                }
                w.activated = Some(*checkpoint);
                w.activation = slot.confirmed.clone();
            }
            Record::Retired { header } => {
                let w = self.windows.get_mut(header)?;
                if w.retired {
                    return None;
                }
                w.retired = true;
            }
            Record::NoticeAccepted { header, retirement } => {
                let notice = self.notices.get(header)?;
                if notice.retirement.event() != *retirement {
                    return None;
                }
                if let Some(w) = self.windows.get_mut(header) {
                    w.notified = true;
                }
                self.notices.remove(header);
            }
            Record::Cleaned { header } => {
                let w = self.windows.get(header)?;
                let h = w.decoded().ok()?.header;
                if !w.retired
                    || allocations.windows.contains_key(&w.allocation)
                    || w.activated.is_some() && !w.notified && !self.notices.contains_key(header)
                {
                    return None;
                }
                let slot = checkpoints.slots.get(&(h.policy, h.owner_seal))?;
                let confirmed = slot.confirmed.as_ref()?;
                if slot.latest().ok()??.event() != confirmed.event()
                    || confirmed
                        .checkpoint()
                        .ok()?
                        .windows
                        .iter()
                        .any(|v| v.header == *header)
                {
                    return None;
                }
                self.windows.remove(header);
            }
        }
        // observe_confirmed validates the complete resulting index, including
        // any newly retained notice, before returning success.
        self.observe_confirmed_with(checkpoints, verified)
    }
    pub fn promises(&self) -> BTreeSet<Id> {
        self.windows
            .iter()
            .filter(|(_, w)| !w.retired || w.activated.is_some() && !w.notified)
            .map(|(id, _)| *id)
            .chain(self.notices.keys().copied())
            .collect()
    }
    pub fn reserved(&self) -> usize {
        self.promises().len() * NOTICE_JOURNAL
    }
    pub fn references(&self) -> impl Iterator<Item = &super::blob_format::BlobRef> {
        self.windows
            .values()
            .filter_map(|w| w.activation.as_ref())
            .chain(
                self.notices
                    .values()
                    .flat_map(|n| [&n.activation, &n.retirement]),
            )
            .map(|h| h.original())
    }
    /// Confirmation durably creates the notice in the same journal reduction.
    /// This also handles a local fence written after an already confirmed omission.
    pub fn observe_confirmed(&mut self, checkpoints: &tally_checkpoints::Index) -> Option<()> {
        self.observe_confirmed_with(checkpoints, &mut VerifiedWindows::default())
    }

    pub fn observe_confirmed_with(
        &mut self,
        checkpoints: &tally_checkpoints::Index,
        verified: &mut VerifiedWindows,
    ) -> Option<()> {
        for (id, w) in &self.windows {
            if !w.retired || w.notified || self.notices.contains_key(id) {
                continue;
            }
            let Some(activation) = &w.activation else {
                continue;
            };
            let Some(retirement) = checkpoints
                .slots
                .get(&activation.scope().ok()?)
                .and_then(|s| s.confirmed.as_ref())
            else {
                continue;
            };
            let notice = Notice {
                activation: activation.clone(),
                retirement: retirement.clone(),
            };
            if notice.valid(*id) {
                self.notices.insert(*id, notice);
            }
        }
        verified.valid(self).then_some(())
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Record {
    Generated {
        offer: Vec<u8>,
        allocation: WindowId,
        runtime: Id,
    },
    Activated {
        header: Id,
        checkpoint: Id,
    },
    Retired {
        header: Id,
    },
    Cleaned {
        header: Id,
    },
    NoticeAccepted {
        header: Id,
        retirement: Id,
    },
}
impl Record {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = vec![31, 2];
        match self {
            Self::Generated {
                offer,
                allocation,
                runtime,
            } => {
                Offer::decode(offer)?;
                if *runtime == [0; 32] {
                    return Err(Error::Binding);
                }
                out.push(0);
                out.extend(allocation);
                out.extend(runtime);
                out.extend((offer.len() as u16).to_be_bytes());
                out.extend(offer);
            }
            Self::Activated { header, checkpoint } => {
                out.push(1);
                out.extend(header);
                out.extend(checkpoint);
            }
            Self::Retired { header } => {
                out.push(2);
                out.extend(header);
            }
            Self::Cleaned { header } => {
                out.push(3);
                out.extend(header);
            }
            Self::NoticeAccepted { header, retirement } => {
                if *header == [0; 32] || *retirement == [0; 32] {
                    return Err(Error::Binding);
                }
                out.push(4);
                out.extend(header);
                out.extend(retirement);
            }
        }
        if out.len() > crate::limits::MAX_JOURNAL_PAYLOAD_BYTES {
            return Err(Error::Bounds);
        }
        Ok(out)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(bytes, crate::limits::MAX_JOURNAL_PAYLOAD_BYTES)?;
        if r.take(2)? != [31, 2] {
            return Err(Error::Unsupported);
        }
        let value = match r.u8()? {
            0 => {
                let allocation = r.fixed()?;
                let runtime = r.fixed()?;
                let len = r.u16()? as usize;
                if len > crate::motion::tally_nonce::MAX_OFFER_BYTES {
                    return Err(Error::Bounds);
                }
                Self::Generated {
                    offer: r.take(len)?.to_vec(),
                    allocation,
                    runtime,
                }
            }
            1 => Self::Activated {
                header: r.fixed()?,
                checkpoint: r.fixed()?,
            },
            2 => Self::Retired { header: r.fixed()? },
            3 => Self::Cleaned { header: r.fixed()? },
            4 => Self::NoticeAccepted {
                header: r.fixed()?,
                retirement: r.fixed()?,
            },
            _ => return Err(Error::Unsupported),
        };
        r.end()?;
        if value.encode()? != bytes {
            return Err(Error::Encoding);
        }
        Ok(value)
    }
}
