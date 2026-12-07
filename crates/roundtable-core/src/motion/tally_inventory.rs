//! Bounded advisory inventory and its existing canonical codec. The host
//! authenticates checkpoint seals; these values never authorize private work.
use super::{
    tally_checkpoint::Checkpoint,
    tally_codec::{Error, Id, Reader},
    tally_nonce::Offer,
    tally_policy::Policy,
};
use crate::limits::MAX_EVENT_BYTES;
use std::collections::BTreeMap;

pub const MAX_OFFERS: usize = 8;
pub const MAX_STATE: usize =
    32 + 2 * MAX_EVENT_BYTES + (MAX_OFFERS + 1) * (4 + super::tally_nonce::MAX_OFFER_BYTES + 1);
#[derive(Clone)]
pub struct Head {
    checkpoint: Checkpoint,
    seal: Vec<u8>,
}
impl Head {
    /// The host must authenticate the owner seal and bind it to this exact
    /// checkpoint before construction. Structural validation is not proof of
    /// authenticity; this value never carries private signing authority.
    pub fn from_authenticated(checkpoint: Checkpoint, seal: Vec<u8>) -> Result<Self, Error> {
        checkpoint.validate()?;
        if seal.is_empty() || seal.len() > MAX_EVENT_BYTES {
            return Err(Error::Bounds);
        }
        Ok(Self { checkpoint, seal })
    }
    pub fn seal(&self) -> &[u8] {
        &self.seal
    }
    pub fn checkpoint(&self) -> &Checkpoint {
        &self.checkpoint
    }
    pub fn compatible(&self, other: &Self) -> Result<bool, Error> {
        let (a, b) = (&self.checkpoint, &other.checkpoint);
        if a.policy != b.policy || a.owner != b.owner {
            return Ok(false);
        }
        if a.sequence == b.sequence {
            return Ok(a == b);
        }
        let (old, new) = if a.sequence < b.sequence {
            (a, b)
        } else {
            (b, a)
        };
        Ok(old.timestamp < new.timestamp
            && (old.sequence.checked_add(1) != Some(new.sequence)
                || new.previous == old.digest()?)
            && old.windows.iter().all(|o| {
                new.windows
                    .iter()
                    .find(|n| n.header == o.header)
                    .is_none_or(|n| {
                        n.count == o.count && n.unavailable & o.unavailable == o.unavailable
                    })
            }))
    }
}
#[derive(Clone)]
struct Kept {
    offer: Offer,
    retired: bool,
}
#[derive(Clone, Default)]
pub struct Inventory {
    head: Option<Head>,
    conflict: Option<Head>,
    offer_conflict: Option<Offer>,
    offers: BTreeMap<Id, Kept>,
}
impl Inventory {
    pub fn head_digest(&self) -> Result<Option<Id>, Error> {
        if self.conflicted() {
            return Ok(None);
        }
        self.head
            .as_ref()
            .map(|h| h.checkpoint.digest())
            .transpose()
    }
    pub fn conflicted(&self) -> bool {
        self.conflict.is_some() || self.offer_conflict.is_some()
    }
    /// Bounded cached references whose retirement evidence must survive repair,
    /// even before a proposal names them or an activated offer arrives. This
    /// does not assert availability; the original inventory may still lag repair.
    pub fn retained_headers(&self) -> impl Iterator<Item = Id> + '_ {
        self.offers.keys().copied().chain(
            self.head
                .iter()
                .flat_map(|h| h.checkpoint.windows.iter().map(|w| w.header)),
        )
    }
    /// Intersect existing supply with separately retained authenticated heads.
    /// Rebuild in sequence order so an older presence/omission pair still
    /// retires a later reintroduction. This detached view can only remove
    /// candidates; it is never persisted or used as a private permit.
    pub fn restricted_by(&self, heads: &[Head]) -> Result<Self, Error> {
        if heads.len() > crate::store::tally_evidence::MAX_HEADS {
            return Err(Error::Bounds);
        }
        if self.conflicted() {
            return Ok(self.clone());
        }
        let mut result = Self::default();
        for (offer, _) in self.available()? {
            result.offers.insert(
                offer.header.id()?,
                Kept {
                    offer,
                    retired: false,
                },
            );
        }
        let mut evidence = heads.iter().chain(self.head.iter()).collect::<Vec<_>>();
        for (i, head) in evidence.iter().enumerate() {
            if let Some(other) = evidence[i + 1..]
                .iter()
                .find(|other| head.compatible(other) != Ok(true))
            {
                result.head = Some((*head).clone());
                result.conflict = Some((**other).clone());
                return Ok(result);
            }
        }
        evidence.sort_by_key(|h| h.checkpoint.sequence);
        for head in evidence {
            result.observe_head(head.clone())?;
        }
        Ok(result)
    }
    pub fn observe_offer(
        &mut self,
        offer: Offer,
        policy: &Policy,
        owner: u8,
        proposer: u8,
    ) -> Result<bool, Error> {
        offer.header.validate_for(policy)?;
        offer.verify()?;
        if offer.header.owner != owner || offer.header.proposer != proposer || owner == proposer {
            return Err(Error::Binding);
        }
        let id = offer.header.id()?;
        if let Some(old) = self.offers.get(&id) {
            if old.offer.unsigned()? != offer.unsigned()? {
                if self.offer_conflict.is_none() {
                    self.offer_conflict = Some(offer);
                    return Ok(true);
                }
                return Ok(false);
            }
            return Ok(false);
        }
        if self.conflicted() {
            return Ok(false);
        }
        self.offers.insert(
            id,
            Kept {
                offer,
                retired: false,
            },
        );
        if self.offers.len() > MAX_OFFERS {
            // A replay cannot evict a current active window. Pending offers use
            // immutable signed creation/generation facts, never arrival time.
            let worst = self
                .offers
                .iter()
                .min_by_key(|(id, v)| {
                    let active = !v.retired
                        && self.head.as_ref().is_some_and(|h| {
                            h.checkpoint
                                .windows
                                .iter()
                                .any(|w| w.header == **id && w.count == v.offer.header.count)
                        });
                    (
                        active,
                        v.offer.header.created_height,
                        v.offer.header.generation,
                        **id,
                    )
                })
                .map(|(id, _)| *id)
                .ok_or(Error::Bounds)?;
            self.offers.remove(&worst);
            return Ok(worst != id);
        }
        Ok(true)
    }
    pub fn observe_head(&mut self, head: Head) -> Result<bool, Error> {
        if self.conflicted() {
            return Ok(false);
        }
        if let Some(old) = &self.head {
            if !old.compatible(&head)? {
                self.conflict = Some(head);
                return Ok(true);
            }
            if head.checkpoint.sequence <= old.checkpoint.sequence {
                return Ok(false);
            }
            for (id, offer) in &mut self.offers {
                if old.checkpoint.windows.iter().any(|w| w.header == *id)
                    && !head.checkpoint.windows.iter().any(|w| w.header == *id)
                {
                    offer.retired = true;
                }
            }
        }
        self.head = Some(head);
        Ok(true)
    }
    /// Fresh reads can improve this advisory answer; the signer still applies
    /// its own live all-relay barrier and local allocation checks.
    pub fn available(&self) -> Result<Vec<(Offer, u32)>, Error> {
        if self.conflicted() {
            return Ok(vec![]);
        }
        let Some(head) = &self.head else {
            return Ok(vec![]);
        };
        let mut result = Vec::new();
        for (id, kept) in &self.offers {
            if kept.retired {
                continue;
            }
            let Some(window) = head
                .checkpoint
                .windows
                .iter()
                .find(|w| w.header == *id && w.count == kept.offer.header.count)
            else {
                continue;
            };
            let free = super::tally_checkpoint::full_mask(window.count)? & !window.unavailable;
            if free != 0 {
                result.push((kept.offer.clone(), free));
            }
        }
        // Keep both FROST generations during refill. Plan selection still
        // names at most four offers after fresh naming eligibility is applied.
        let limit = result.first().map_or(4, |(o, _)| {
            crate::motion::tally_nonce::proposer_window_limit(o.header.scheme)
        });
        if result.len() > limit {
            // One owner's invalid active set cannot suppress another owner's
            // valid supply or an otherwise ready threshold group.
            return Ok(vec![]);
        }
        result.sort_by_key(|(o, _)| {
            (
                o.header.created_height,
                o.header.generation,
                o.header.id().unwrap_or([0; 32]),
            )
        });
        Ok(result)
    }
    /// Only this attempt's explicit, known delta may be associated with its
    /// context. Even this is a reservation, not a completed signature.
    pub fn current_reservations(&self) -> Vec<(Id, Id, Id, u32)> {
        let Some(h) = &self.head else { return vec![] };
        if self.conflicted() {
            return vec![];
        }
        h.checkpoint
            .delta
            .iter()
            .filter_map(|d| {
                let offer = self.offers.get(&d.header)?;
                h.checkpoint
                    .windows
                    .iter()
                    .any(|w| w.header == d.header && w.count == offer.offer.header.count)
                    .then_some((h.checkpoint.context, h.checkpoint.plan, d.header, d.mask))
            })
            .collect()
    }
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        fn blob(out: &mut Vec<u8>, data: &[u8]) {
            out.extend((data.len() as u32).to_be_bytes());
            out.extend(data);
        }
        if self.offers.len() > MAX_OFFERS {
            return Err(Error::Bounds);
        }
        let mut out = vec![1];
        for h in [&self.head, &self.conflict] {
            blob(&mut out, h.as_ref().map_or(&[], |h| h.seal.as_slice()));
        }
        blob(
            &mut out,
            &self
                .offer_conflict
                .as_ref()
                .map(Offer::encode)
                .transpose()?
                .unwrap_or_default(),
        );
        out.push(self.offers.len() as u8);
        for v in self.offers.values() {
            blob(&mut out, &v.offer.encode()?);
            out.push(u8::from(v.retired));
        }
        if out.len() > MAX_STATE {
            return Err(Error::Bounds);
        }
        Ok(out)
    }
    pub fn decode(
        bytes: &[u8],
        policy: &Policy,
        owner: u8,
        proposer: u8,
        mut authenticate: impl FnMut(&[u8]) -> Result<Head, Error>,
    ) -> Result<Self, Error> {
        fn blob(r: &mut Reader<'_>, max: usize) -> Result<Vec<u8>, Error> {
            let n = r.u32()? as usize;
            if n > max {
                return Err(Error::Bounds);
            }
            Ok(r.take(n)?.to_vec())
        }
        let mut r = Reader::new(bytes, MAX_STATE)?;
        if r.u8()? != 1 {
            return Err(Error::Unsupported);
        }
        let mut value = Self::default();
        let raw = blob(&mut r, MAX_EVENT_BYTES)?;
        if !raw.is_empty() {
            let head = authenticate(&raw)?;
            head.checkpoint.validate_for(policy, owner)?;
            if head.seal != raw {
                return Err(Error::Binding);
            }
            value.head = Some(head);
        }
        let raw = blob(&mut r, MAX_EVENT_BYTES)?;
        if !raw.is_empty() {
            let head = authenticate(&raw)?;
            head.checkpoint.validate_for(policy, owner)?;
            if head.seal != raw {
                return Err(Error::Binding);
            }
            value.conflict = Some(head);
        }
        let raw = blob(&mut r, super::tally_nonce::MAX_OFFER_BYTES)?;
        if !raw.is_empty() {
            value.offer_conflict = Some(Offer::decode(&raw)?);
        }
        let n = r.u8()? as usize;
        if n > MAX_OFFERS {
            return Err(Error::Bounds);
        }
        for _ in 0..n {
            let offer = Offer::decode(&blob(&mut r, super::tally_nonce::MAX_OFFER_BYTES)?)?;
            offer.header.validate_for(policy)?;
            if offer.header.owner != owner || offer.header.proposer != proposer {
                return Err(Error::Binding);
            }
            let retired = match r.u8()? {
                0 => false,
                1 => true,
                _ => return Err(Error::Encoding),
            };
            if value
                .offers
                .insert(offer.header.id()?, Kept { offer, retired })
                .is_some()
            {
                return Err(Error::Binding);
            }
        }
        r.end()?;
        if let Some(conflict) = &value.conflict {
            if value
                .head
                .as_ref()
                .is_none_or(|h| h.compatible(conflict) != Ok(false))
            {
                return Err(Error::Binding);
            }
        }
        if let Some(conflict) = &value.offer_conflict {
            conflict.header.validate_for(policy)?;
            let old = value
                .offers
                .get(&conflict.header.id()?)
                .ok_or(Error::Binding)?;
            if conflict.header.owner != owner
                || conflict.header.proposer != proposer
                || old.offer.unsigned()? == conflict.unsigned()?
            {
                return Err(Error::Binding);
            }
        }
        if value.encode()? != bytes {
            return Err(Error::Encoding);
        }
        Ok(value)
    }
}
