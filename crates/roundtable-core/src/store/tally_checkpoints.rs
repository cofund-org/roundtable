//! Bounded durable checkpoint evidence. No record is a restored signing permit.
use super::blob_format::{BlobRef, Kind};
use crate::motion::{
    tally_checkpoint::Checkpoint,
    tally_codec::{tagged, Error, Id, Reader},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Local member policy histories. Peer inventory has its own non-authoritative cache.
pub const MAX_SCOPES: usize = 8;
pub type Scope = (Id, Id);

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Head {
    event: Id,
    state: Vec<u8>,
    original: BlobRef,
}
impl Head {
    /// Build a logical reference from caller-supplied public metadata.
    /// Shape checks do not authenticate an original event or authorize signing.
    pub fn from_parts(
        event: Id,
        checkpoint: &Checkpoint,
        reference: BlobRef,
    ) -> Result<Self, Error> {
        let value = Self {
            event,
            state: checkpoint.encode()?,
            original: reference,
        };
        value.validate()?;
        Ok(value)
    }
    pub fn execution(event: Id) -> Id {
        tagged(b"Roundtable/Tally/checkpoint-blob", &event)
    }
    pub fn event(&self) -> Id {
        self.event
    }
    pub fn original(&self) -> &BlobRef {
        &self.original
    }
    pub fn checkpoint(&self) -> Result<Checkpoint, Error> {
        Checkpoint::decode(&self.state)
    }
    pub fn scope(&self) -> Result<Scope, Error> {
        let c = self.checkpoint()?;
        Ok((c.policy, c.owner))
    }
    pub fn validate(&self) -> Result<(), Error> {
        self.checkpoint()?;
        if self.event == [0; 32]
            || self.original.kind != Kind::TallyCheckpoint
            || self.original.execution != Self::execution(self.event)
            || self.original.history == [0; 32]
            || self.original.digest == [0; 32]
            || self.original.length as usize <= super::blob_format::HEADER
            || self.original.length as usize > Kind::TallyCheckpoint.limit()
        {
            return Err(Error::Binding);
        }
        Ok(())
    }
    fn same_event(&self, other: &Self) -> bool {
        self.event == other.event && self.state == other.state
    }
    /// Check all ancestry actually observed. A sequence gap proves no undisclosed history.
    pub fn compatible(&self, other: &Self) -> Result<bool, Error> {
        let (a, b) = (self.checkpoint()?, other.checkpoint()?);
        if self.scope()? != other.scope()? {
            return Ok(false);
        }
        if a.sequence == b.sequence {
            return Ok(self.same_event(other));
        }
        let (old, new) = if a.sequence < b.sequence {
            (a, b)
        } else {
            (b, a)
        };
        if old.timestamp >= new.timestamp {
            return Ok(false);
        }
        if old.sequence.checked_add(1) == Some(new.sequence) && new.previous != old.digest()? {
            return Ok(false);
        }
        Ok(old.windows.iter().all(|o| {
            new.windows
                .iter()
                .find(|w| w.header == o.header)
                .is_none_or(|n| {
                    n.count == o.count && n.unavailable & o.unavailable == o.unavailable
                })
        }))
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Slot {
    pub prepared: Option<Head>,
    pub observed: Option<Head>,
    pub confirmed: Option<Head>,
    /// Authenticated contradictory evidence; never automatically cleared.
    pub conflict: Option<Head>,
}
impl Slot {
    pub fn known(&self) -> impl Iterator<Item = &Head> {
        self.prepared
            .iter()
            .chain(&self.observed)
            .chain(&self.confirmed)
    }
    pub fn references(&self) -> impl Iterator<Item = &BlobRef> {
        self.known().chain(&self.conflict).map(Head::original)
    }
    pub fn latest(&self) -> Result<Option<&Head>, Error> {
        let mut result: Option<(u64, &Head)> = None;
        for head in self.known() {
            head.validate()?;
            let sequence = head.checkpoint()?.sequence;
            if result.is_none_or(|(old, _)| sequence > old) {
                result = Some((sequence, head));
            }
        }
        Ok(result.map(|(_, head)| head))
    }

    pub fn conflicts(&self, head: &Head) -> Result<bool, Error> {
        for old in self.known() {
            if !head.compatible(old)? {
                return Ok(true);
            }
        }
        Ok(false)
    }
    fn valid(&self, scope: Scope) -> bool {
        let heads = self.known().collect::<Vec<_>>();
        if heads.is_empty() {
            return false;
        }
        if heads
            .iter()
            .copied()
            .chain(self.conflict.iter())
            .any(|h| h.validate().is_err() || h.scope().ok() != Some(scope))
        {
            return false;
        }
        for (i, a) in heads.iter().enumerate() {
            if heads[i + 1..].iter().any(|b| a.compatible(b) != Ok(true)) {
                return false;
            }
        }
        if let Some(confirmed) = &self.confirmed {
            let Some(prepared) = &self.prepared else {
                return false;
            };
            if confirmed.checkpoint().unwrap().sequence > prepared.checkpoint().unwrap().sequence {
                return false;
            }
        }
        self.conflict
            .as_ref()
            .is_none_or(|c| self.conflicts(c) == Ok(true))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Record {
    Prepared(Head),
    Observed(Head),
    Confirmed { scope: Scope, event: Id },
    Conflict(Head),
}
impl Record {
    /// Binary journal encoding keeps even a maximum 3,291-byte state inside
    /// the existing 4,096-byte frame. Snapshot JSON is a separate bounded format.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = vec![30, 1];
        let head = match self {
            Self::Prepared(h) => {
                out.push(0);
                h
            }
            Self::Observed(h) => {
                out.push(1);
                h
            }
            Self::Conflict(h) => {
                out.push(3);
                h
            }
            Self::Confirmed { scope, event } => {
                if scope.0 == [0; 32] || scope.1 == [0; 32] || *event == [0; 32] {
                    return Err(Error::Binding);
                }
                out.push(2);
                out.extend(scope.0);
                out.extend(scope.1);
                out.extend(event);
                return Ok(out);
            }
        };
        head.validate()?;
        out.extend(head.event);
        out.extend((head.state.len() as u16).to_be_bytes());
        out.extend(&head.state);
        out.extend(head.original.history);
        out.extend(head.original.length.to_be_bytes());
        out.extend(head.original.digest);
        if out.len() > crate::limits::MAX_JOURNAL_PAYLOAD_BYTES {
            return Err(Error::Bounds);
        }
        Ok(out)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(bytes, crate::limits::MAX_JOURNAL_PAYLOAD_BYTES)?;
        if r.take(2)? != [30, 1] {
            return Err(Error::Unsupported);
        }
        let kind = r.u8()?;
        let value = if kind == 2 {
            Self::Confirmed {
                scope: (r.fixed()?, r.fixed()?),
                event: r.fixed()?,
            }
        } else {
            let event = r.fixed()?;
            let len = r.u16()? as usize;
            if len > crate::motion::tally_checkpoint::MAX_BYTES {
                return Err(Error::Bounds);
            }
            let state = r.take(len)?.to_vec();
            let h = Head {
                event,
                state,
                original: BlobRef {
                    history: r.fixed()?,
                    execution: Head::execution(event),
                    kind: Kind::TallyCheckpoint,
                    length: r.u32()?,
                    digest: r.fixed()?,
                },
            };
            match kind {
                0 => Self::Prepared(h),
                1 => Self::Observed(h),
                3 => Self::Conflict(h),
                _ => return Err(Error::Unsupported),
            }
        };
        r.end()?;
        if value.encode()? != bytes {
            return Err(Error::Encoding);
        }
        Ok(value)
    }
    fn scope(&self) -> Result<Scope, Error> {
        match self {
            Self::Prepared(h) | Self::Observed(h) | Self::Conflict(h) => h.scope(),
            Self::Confirmed { scope, .. } => Ok(*scope),
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Index {
    #[serde(with = "crate::store::checkpoint_codec::map")]
    pub slots: BTreeMap<Scope, Slot>,
}
impl Index {
    pub fn holds_owner(&self, owner: Id) -> bool {
        self.slots
            .iter()
            .any(|((_, member), slot)| *member == owner && slot.conflict.is_some())
    }
    pub fn valid(&self) -> bool {
        self.slots.len() <= MAX_SCOPES && self.slots.iter().all(|(scope, slot)| slot.valid(*scope))
    }
    pub fn references(&self) -> impl Iterator<Item = &BlobRef> {
        self.slots.values().flat_map(Slot::references)
    }
    pub fn absorb(&mut self, record: &Record) -> Option<()> {
        if !self.valid() {
            return None;
        }
        let scope = record.scope().ok()?;
        if matches!(record, Record::Prepared(_) | Record::Confirmed { .. })
            && self.holds_owner(scope.1)
        {
            return None;
        }
        if !self.slots.contains_key(&scope) && self.slots.len() >= MAX_SCOPES {
            return None;
        }
        let mut slot = self.slots.get(&scope).cloned().unwrap_or_default();
        if slot.conflict.is_some() {
            return None;
        }
        match record {
            Record::Conflict(h) => {
                h.validate().ok()?;
                if !slot.conflicts(h).ok()? {
                    return None;
                }
                slot.conflict = Some(h.clone());
            }
            Record::Observed(h) => {
                h.validate().ok()?;
                if slot.conflicts(h).ok()? {
                    return None;
                }
                if slot.observed.as_ref().is_none_or(|old| {
                    old.checkpoint().unwrap().sequence < h.checkpoint().unwrap().sequence
                }) {
                    slot.observed = Some(h.clone());
                }
            }
            Record::Prepared(h) => {
                h.validate().ok()?;
                if slot.conflicts(h).ok()? {
                    return None;
                }
                if slot.prepared.as_ref() == Some(h) {
                    return (slot.latest().ok()??.event == h.event).then_some(());
                }
                let c = h.checkpoint().ok()?;
                match slot.latest().ok()? {
                    Some(old)
                        if old.checkpoint().ok()?.sequence.checked_add(1) == Some(c.sequence)
                            && c.previous == old.checkpoint().ok()?.digest().ok()? => {}
                    None if c.sequence == 1 => {}
                    _ => return None,
                }
                slot.prepared = Some(h.clone());
            }
            Record::Confirmed { event, .. } => {
                let prepared = slot.prepared.as_ref()?;
                if prepared.event != *event || slot.latest().ok()??.event != *event {
                    return None;
                }
                slot.confirmed = Some(prepared.clone());
            }
        }
        if !slot.valid(scope) {
            return None;
        }
        self.slots.insert(scope, slot);
        Some(())
    }
}
