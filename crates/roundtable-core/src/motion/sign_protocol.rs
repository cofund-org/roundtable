//! Immutable proposer-fixed signing objects and byte-only transport fragments.
//!
//! Decode is not admission. The receiver also authenticates the carrier, holds
//! the payment against its own wallet, verifies owner offers and the proposer's
//! partials, and pins the complete object before claiming any local nonce.
use super::nonce_window::{Descriptor, Id, Offer, Scheme, Scope, WindowId};
use super::signing_layout::{self, Claims, Group as LayoutGroup, NonceRef, Profile};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::{Psbt, Txid};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[path = "manifest_offer.rs"]
mod manifest_offer;
pub use manifest_offer::ManifestOffer;

pub const VERSION: u8 = 1;
pub const MAX_OBJECT_BYTES: usize = 256 * 1024;
pub const FRAGMENT_BYTES: usize = 16 * 1024;
pub const MAX_FRAGMENTS: usize = MAX_OBJECT_BYTES / FRAGMENT_BYTES;
pub const MAX_OFFER_BYTES: usize = 4096;
pub const MAX_APPROVAL_BYTES: usize = 8192;
pub const MAX_PSBT_BYTES: usize = 16_384;
const MAX_GROUPS: usize = 6;
const MAX_OFFERS: usize = 4 * 19;
pub(super) const MAX_INPUTS: usize = 32;

/// Checkpoint bodies have a distinct version/type and zero transport payment ID.
#[cfg(feature = "experimental-tally")]
pub fn encode_checkpoint(
    checkpoint: &super::tally_checkpoint::Checkpoint,
) -> Result<Vec<u8>, Error> {
    let mut body = vec![3, 7];
    body.extend(checkpoint.encode().map_err(|_| Error::Encoding)?);
    Ok(body)
}
#[cfg(feature = "experimental-tally")]
pub fn decode_checkpoint(body: &[u8]) -> Result<super::tally_checkpoint::Checkpoint, Error> {
    if body.get(..2) != Some(&[3, 7]) {
        return Err(Error::Encoding);
    }
    super::tally_checkpoint::Checkpoint::decode(&body[2..]).map_err(|_| Error::Encoding)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Encoding,
    Capacity,
    Binding,
    Layout,
    Proof,
    Incomplete,
    Conflict,
}

pub fn digest(domain: &[u8], bytes: &[u8]) -> Id {
    let mut tag = b"Roundtable/FixedSigning/v1/".to_vec();
    tag.extend(domain);
    let tag = sha256::Hash::hash(&tag).to_byte_array();
    let mut preimage = tag.to_vec();
    preimage.extend(tag);
    preimage.extend(bytes);
    sha256::Hash::hash(&preimage).to_byte_array()
}

/// Human consent covers the independently reconstructed payment/key facts.
/// Each child's Plan still binds its exact manifest, groups and nonce claims.
pub fn payment_review(facts: Id) -> Id {
    digest(b"payment-review", &facts)
}

pub fn encode_offer(offer: &Offer) -> Result<Vec<u8>, Error> {
    offer.commitment().ok_or(Error::Proof)?;
    let mut writer = Writer(vec![VERSION, 3]);
    writer.offer(offer)?;
    writer.finish(MAX_OFFER_BYTES)
}
pub fn decode_offer(bytes: &[u8]) -> Result<Offer, Error> {
    let mut reader = Reader::new(bytes, 3, MAX_OFFER_BYTES)?;
    let offer = reader.offer()?;
    reader.end()?;
    if encode_offer(&offer)?.as_slice() != bytes {
        return Err(Error::Encoding);
    }
    Ok(offer)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Proposal {
    pub proposer: u8,
    pub psbt: Vec<u8>,
    /// Retained common lifecycle attestation; not proof of original creation.
    pub origin_stamp: Vec<u8>,
    /// The authenticated proposer's note, not a forwarded approver's note.
    pub memo: String,
    pub replaces: Option<Txid>,
}

impl Proposal {
    pub fn txid(&self) -> Result<Txid, Error> {
        if self.proposer >= 20
            || self.psbt.len() > MAX_PSBT_BYTES
            || self.psbt.is_empty()
            || self.memo.len() > crate::limits::MAX_MEMO_BYTES
            || self.origin_stamp.is_empty()
            || self.origin_stamp.len() > crate::limits::MAX_ORIGIN_STAMP_BYTES
        {
            return Err(Error::Capacity);
        }
        let psbt = Psbt::deserialize(&self.psbt).map_err(|_| Error::Encoding)?;
        if !(1..=MAX_INPUTS).contains(&psbt.inputs.len())
            || psbt.inputs.len() != psbt.unsigned_tx.input.len()
            || psbt.outputs.is_empty()
            || psbt.outputs.len() > 32
        {
            return Err(Error::Binding);
        }
        Ok(psbt.unsigned_tx.compute_txid())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Input {
    /// Ascending group seats, excluding the proposer. Input position is implicit.
    pub others: Vec<NonceRef>,
    pub proposer_nonce: [u8; 66],
    pub proposer_partial: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Group {
    pub mask: u32,
    pub inputs: Vec<Input>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Manifest {
    pub proposal: Proposal,
    pub offers: Vec<ManifestOffer>,
    pub groups: Vec<Group>,
}

impl Manifest {
    pub fn version(&self) -> Result<u8, Error> {
        let version = self.offers.first().ok_or(Error::Binding)?.version();
        if self.offers.iter().any(|o| o.version() != version) {
            return Err(Error::Binding);
        }
        Ok(version)
    }
    fn shape(&self) -> Result<(), Error> {
        self.proposal.txid()?;
        self.version()?;
        if self.offers.is_empty()
            || self.offers.len() > MAX_OFFERS
            || self.groups.is_empty()
            || self.groups.len() > MAX_GROUPS
        {
            return Err(Error::Capacity);
        }
        if self.groups.windows(2).any(|w| w[0].mask >= w[1].mask) {
            return Err(Error::Layout);
        }
        for offer in &self.offers {
            if offer.commitment().is_none() {
                return Err(Error::Proof);
            }
        }
        for group in &self.groups {
            if group.mask >= 1 << 20
                || group.mask.count_ones() < 2
                || group.mask & (1 << self.proposal.proposer) == 0
                || !(1..=MAX_INPUTS).contains(&group.inputs.len())
            {
                return Err(Error::Layout);
            }
            for input in &group.inputs {
                if input.others.len() + 1 != group.mask.count_ones() as usize {
                    return Err(Error::Layout);
                }
                for reference in &input.others {
                    let offer = self
                        .offers
                        .get(usize::from(reference.offer))
                        .ok_or(Error::Layout)?;
                    if reference.index >= offer.count() {
                        return Err(Error::Layout);
                    }
                }
            }
        }
        Ok(())
    }

    pub fn layout(&self) -> Vec<LayoutGroup> {
        self.groups
            .iter()
            .map(|g| LayoutGroup {
                mask: g.mask,
                inputs: g.inputs.iter().map(|i| i.others.clone()).collect(),
            })
            .collect()
    }

    /// Cheap complete-layout checks precede signature verification and all state
    /// changes. Carrier author and expected counts are local authenticated facts.
    pub fn validate_layout(&self, profile: &Profile, author: u8) -> Result<Claims, Error> {
        if author != profile.proposer || self.proposal.proposer != author {
            return Err(Error::Binding);
        }
        self.shape()?;
        let psbt = Psbt::deserialize(&self.proposal.psbt).map_err(|_| Error::Encoding)?;
        if psbt.inputs.len() != usize::from(profile.inputs) {
            return Err(Error::Binding);
        }
        let descriptors = self
            .offers
            .iter()
            .map(ManifestOffer::layout)
            .collect::<Result<Vec<_>, _>>()?;
        signing_layout::claims_windows(profile, &self.layout(), &descriptors)
            .map_err(|_| Error::Layout)
    }

    /// Authenticate all public pairs and reject aliasing of actual nonce values,
    /// including aliases under distinct descriptors/indices. This still does not
    /// verify payment ownership, proposer partials, or local nonce availability.
    pub fn verify_offers(&self, profile: &Profile, author: u8) -> Result<Claims, Error> {
        let (claims, scopes) = self.offer_layout(profile, author)?;
        for (offer, scope) in self.offers.iter().zip(&scopes) {
            offer.verify_for_profile(profile, scope)?;
        }
        let mut used = BTreeSet::new();
        for group in &self.groups {
            for input in 0..group.inputs.len() {
                self.unique_nonce_map(group.mask, input as u8, profile.proposer, &mut used)?;
            }
        }
        Ok(claims)
    }

    /// Validate the complete layout and derive the owner scope of each offer.
    /// Callers checking in turns must retain this exact manifest and profile.
    pub fn offer_layout(
        &self,
        profile: &Profile,
        author: u8,
    ) -> Result<(Claims, Vec<Scope>), Error> {
        let claims = self.validate_layout(profile, author)?;
        let scopes = signing_layout::scopes(profile, &self.layout(), self.offers.len())
            .map_err(|_| Error::Layout)?;
        Ok((claims, scopes))
    }

    /// Check the actual nonce pairs for this component against all preceding
    /// components of the same manifest. The set changes only on success.
    pub fn unique_nonce_map(
        &self,
        mask: u32,
        input: u8,
        proposer: u8,
        used: &mut BTreeSet<(u8, [u8; 66])>,
    ) -> Result<Vec<(u8, [u8; 66])>, Error> {
        let map = self.nonce_map(mask, input, proposer)?;
        for (seat, nonce) in &map {
            if crate::spend_verification::script::musig2::parse_pubnonce(nonce).is_err()
                || used.contains(&(*seat, *nonce))
            {
                return Err(Error::Proof);
            }
        }
        used.extend(map.iter().map(|(seat, nonce)| (*seat, *nonce)));
        Ok(map)
    }

    pub fn nonce_map(
        &self,
        mask: u32,
        input: u8,
        proposer: u8,
    ) -> Result<Vec<(u8, [u8; 66])>, Error> {
        if proposer != self.proposal.proposer
            || proposer >= 20
            || mask >= 1 << 20
            || mask & (1 << proposer) == 0
        {
            return Err(Error::Binding);
        }
        let group = self
            .groups
            .iter()
            .find(|g| g.mask == mask)
            .ok_or(Error::Layout)?;
        let input = group.inputs.get(usize::from(input)).ok_or(Error::Layout)?;
        let mut others = input.others.iter();
        let mut map = Vec::new();
        for seat in 0..20u8 {
            if mask & (1 << seat) == 0 {
                continue;
            }
            let nonce = if seat == proposer {
                input.proposer_nonce
            } else {
                let reference = others.next().ok_or(Error::Layout)?;
                *self
                    .offers
                    .get(usize::from(reference.offer))
                    .ok_or(Error::Layout)?
                    .nonces()
                    .get(usize::from(reference.index))
                    .ok_or(Error::Layout)?
            };
            map.push((seat, nonce));
        }
        if others.next().is_some() {
            return Err(Error::Layout);
        }
        Ok(map)
    }

    /// Exact blob identity includes all canonical bytes, with no self-reference.
    pub fn id(&self) -> Result<Id, Error> {
        self.encode_with_id().map(|(_, id)| id)
    }

    /// The canonical bytes and the object identity committed to those bytes.
    pub fn encode_with_id(&self) -> Result<(Vec<u8>, Id), Error> {
        let bytes = self.encode()?;
        let id = digest(b"object", &bytes);
        Ok((bytes, id))
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.shape()?;
        let mut w = Writer(vec![self.version()?, 0]);
        w.proposal(&self.proposal)?;
        w.u8(self.offers.len() as u8);
        for offer in &self.offers {
            match offer {
                ManifestOffer::Legacy(o) => w.offer(o)?,
                #[cfg(feature = "experimental-tally")]
                ManifestOffer::Tally(o) => {
                    w.blob(&o.encode().map_err(|_| Error::Encoding)?, MAX_OFFER_BYTES)?
                }
            }
        }
        w.u8(self.groups.len() as u8);
        for group in &self.groups {
            w.u32(group.mask);
            w.u8(group.inputs.len() as u8);
            for input in &group.inputs {
                w.u8(input.others.len() as u8);
                for reference in &input.others {
                    w.u8(reference.offer);
                    w.u8(reference.index);
                }
                w.fixed(&input.proposer_nonce);
                w.fixed(&input.proposer_partial);
            }
        }
        w.finish(MAX_OBJECT_BYTES)
    }

    /// Read the bounded proposal first so the caller can resolve it locally
    /// before spending work on the rest of the manifest. This does not admit it.
    pub fn proposal(bytes: &[u8]) -> Result<Proposal, Error> {
        let mut r = Reader::manifest(bytes)?;
        r.proposal()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::manifest(bytes)?;
        let proposal = r.proposal()?;
        let offer_count = r.count(MAX_OFFERS)?;
        let offers = (0..offer_count)
            .map(|_| match bytes[0] {
                1 => r.offer().map(ManifestOffer::Legacy),
                #[cfg(feature = "experimental-tally")]
                2 => crate::motion::tally_nonce::Offer::decode(&r.blob(MAX_OFFER_BYTES)?)
                    .map(ManifestOffer::Tally)
                    .map_err(|_| Error::Encoding),
                _ => Err(Error::Encoding),
            })
            .collect::<Result<Vec<_>, _>>()?;
        let group_count = r.count(MAX_GROUPS)?;
        let mut groups = Vec::with_capacity(group_count);
        for _ in 0..group_count {
            let mask = r.u32()?;
            let count = r.count(MAX_INPUTS)?;
            let mut inputs = Vec::with_capacity(count);
            for _ in 0..count {
                let others = r.count(19)?;
                let others = (0..others)
                    .map(|_| {
                        Ok(NonceRef {
                            offer: r.u8()?,
                            index: r.u8()?,
                        })
                    })
                    .collect::<Result<Vec<_>, Error>>()?;
                inputs.push(Input {
                    others,
                    proposer_nonce: r.fixed()?,
                    proposer_partial: r.fixed()?,
                });
            }
            groups.push(Group { mask, inputs });
        }
        r.end()?;
        let manifest = Self {
            proposal,
            offers,
            groups,
        };
        if manifest.encode()?.as_slice() != bytes {
            return Err(Error::Encoding);
        }
        Ok(manifest)
    }

    pub fn own_claims(
        &self,
        author: u8,
        selected: &[u32],
    ) -> Result<BTreeMap<WindowId, u32>, Error> {
        if author >= 20
            || author == self.proposal.proposer
            || selected.is_empty()
            || selected.windows(2).any(|w| w[0] >= w[1])
        {
            return Err(Error::Binding);
        }
        let mut claims = BTreeMap::new();
        // Header identities are immutable during this borrow. Reuse only within
        // this call; each reference still checks its slot and duplicate claim.
        let mut window_ids = BTreeMap::new();
        for mask in selected {
            let group = self
                .groups
                .iter()
                .find(|g| g.mask == *mask)
                .ok_or(Error::Binding)?;
            if mask & (1 << author) == 0 {
                return Err(Error::Binding);
            }
            let position = (0..author)
                .filter(|s| *s != self.proposal.proposer && mask & (1 << s) != 0)
                .count();
            for input in &group.inputs {
                let reference = input.others.get(position).ok_or(Error::Layout)?;
                let offer = self
                    .offers
                    .get(usize::from(reference.offer))
                    .ok_or(Error::Layout)?;
                if reference.index >= offer.count() {
                    return Err(Error::Layout);
                }
                let bit = 1u32
                    .checked_shl(u32::from(reference.index))
                    .ok_or(Error::Layout)?;
                let id = if let Some(id) = window_ids.get(&reference.offer) {
                    *id
                } else {
                    let id = offer.id()?;
                    window_ids.insert(reference.offer, id);
                    id
                };
                let mask = claims.entry(id).or_insert(0);
                if *mask & bit != 0 {
                    return Err(Error::Layout);
                }
                *mask |= bit;
            }
        }
        Ok(claims)
    }

    /// The full locally verified payment/key context is a mandatory input.
    /// The approval's result signatures are excluded to avoid circularity.
    pub fn act_id(&self, facts: Id, author: u8, selected: &[u32]) -> Result<Id, Error> {
        self.plan(facts, author, selected)?.id()
    }

    pub fn plan(&self, facts: Id, author: u8, selected: &[u32]) -> Result<Plan, Error> {
        let claims = self.own_claims(author, selected)?.into_iter().collect();
        let plan = Plan {
            manifest: self.id()?,
            facts,
            author,
            groups: selected.to_vec(),
            claims,
        };
        plan.id()?;
        Ok(plan)
    }
}

/// Public, durable description of exactly one approval act. The store must
/// recompute this against the pinned manifest, and the signer must also require
/// locally verified facts and matching host/journal claim receipts.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub manifest: Id,
    pub facts: Id,
    pub author: u8,
    pub groups: Vec<u32>,
    pub claims: Vec<(WindowId, u32)>,
}
impl Plan {
    pub fn id(&self) -> Result<Id, Error> {
        if self.manifest == [0; 32]
            || self.facts == [0; 32]
            || self.author >= 20
            || self.groups.is_empty()
            || self.groups.len() > MAX_GROUPS
            || self.claims.is_empty()
            || self.claims.len() > 4
            || self.groups.windows(2).any(|w| w[0] >= w[1])
            || self
                .groups
                .iter()
                .any(|g| *g >= 1 << 20 || g.count_ones() < 2 || g & (1 << self.author) == 0)
            || self.claims.windows(2).any(|w| w[0].0 >= w[1].0)
            || self.claims.iter().any(|(_, mask)| *mask == 0)
        {
            return Err(Error::Binding);
        }
        let mut bytes = self.manifest.to_vec();
        bytes.extend(self.facts);
        bytes.push(self.author);
        bytes.push(self.groups.len() as u8);
        for group in &self.groups {
            bytes.extend(group.to_be_bytes());
        }
        bytes.push(self.claims.len() as u8);
        for (window, mask) in &self.claims {
            bytes.extend(window);
            bytes.extend(mask.to_be_bytes());
        }
        Ok(digest(b"act", &bytes))
    }

    /// No mutable slot lookups: the caller reads the full immutable blob whose
    /// object ID is recorded here, then recomputes every claimed nonce location.
    pub fn matches_manifest(&self, manifest: &Manifest) -> bool {
        manifest
            .plan(self.facts, self.author, &self.groups)
            .is_ok_and(|expected| expected == *self)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Contribution {
    pub group: u32,
    pub partials: Vec<[u8; 32]>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Approval {
    pub manifest: Id,
    pub author: u8,
    pub contributions: Vec<Contribution>,
}

impl Approval {
    fn shape(&self) -> Result<(), Error> {
        if self.author >= 20
            || self.manifest == [0; 32]
            || self.contributions.is_empty()
            || self.contributions.len() > MAX_GROUPS
        {
            return Err(Error::Capacity);
        }
        if self
            .contributions
            .windows(2)
            .any(|w| w[0].group >= w[1].group)
            || self.contributions.iter().any(|c| {
                c.group >= 1 << 20
                    || c.group & (1 << self.author) == 0
                    || c.group.count_ones() < 2
                    || !(1..=MAX_INPUTS).contains(&c.partials.len())
            })
        {
            return Err(Error::Layout);
        }
        Ok(())
    }
    pub fn selected(&self) -> Vec<u32> {
        self.contributions.iter().map(|c| c.group).collect()
    }
    pub fn validate_for(
        &self,
        manifest: &Manifest,
        profile: &Profile,
        author: u8,
    ) -> Result<(), Error> {
        self.shape()?;
        if self.author != author
            || self.author == profile.proposer
            || usize::from(author) >= profile.owners.len()
            || self.manifest != manifest.id()?
        {
            return Err(Error::Binding);
        }
        manifest.validate_layout(profile, profile.proposer)?;
        manifest.own_claims(author, &self.selected())?;
        if self
            .contributions
            .iter()
            .any(|c| c.partials.len() != usize::from(profile.inputs))
        {
            return Err(Error::Binding);
        }
        Ok(())
    }
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.shape()?;
        let mut w = Writer(vec![VERSION, 1]);
        w.fixed(&self.manifest);
        w.u8(self.author);
        w.u8(self.contributions.len() as u8);
        for contribution in &self.contributions {
            w.u32(contribution.group);
            w.u8(contribution.partials.len() as u8);
            for partial in &contribution.partials {
                w.fixed(partial);
            }
        }
        w.finish(MAX_APPROVAL_BYTES)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(bytes, 1, MAX_APPROVAL_BYTES)?;
        let manifest = r.fixed()?;
        let author = r.u8()?;
        let count = r.count(MAX_GROUPS)?;
        let mut contributions = Vec::with_capacity(count);
        for _ in 0..count {
            let group = r.u32()?;
            let count = r.count(MAX_INPUTS)?;
            let partials = (0..count)
                .map(|_| r.fixed())
                .collect::<Result<Vec<_>, _>>()?;
            contributions.push(Contribution { group, partials });
        }
        r.end()?;
        let approval = Self {
            manifest,
            author,
            contributions,
        };
        if approval.encode()?.as_slice() != bytes {
            return Err(Error::Encoding);
        }
        Ok(approval)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Fragment {
    pub author: u8,
    pub object: Id,
    pub length: u32,
    pub index: u8,
    pub bytes: Vec<u8>,
}
impl Fragment {
    fn shape(&self) -> Result<(), Error> {
        let length = self.length as usize;
        let offset = usize::from(self.index) * FRAGMENT_BYTES;
        if self.author >= 20
            || length == 0
            || length > MAX_OBJECT_BYTES
            || offset >= length
            || self.bytes.len() != (length - offset).min(FRAGMENT_BYTES)
        {
            return Err(Error::Capacity);
        }
        Ok(())
    }
    pub fn split(author: u8, bytes: &[u8]) -> Result<Vec<Self>, Error> {
        if author >= 20 || bytes.is_empty() || bytes.len() > MAX_OBJECT_BYTES {
            return Err(Error::Capacity);
        }
        let object = digest(b"object", bytes);
        Ok(bytes
            .chunks(FRAGMENT_BYTES)
            .enumerate()
            .map(|(index, chunk)| Self {
                author,
                object,
                length: bytes.len() as u32,
                index: index as u8,
                bytes: chunk.to_vec(),
            })
            .collect())
    }
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.shape()?;
        let mut w = Writer(vec![VERSION, 2]);
        w.u8(self.author);
        w.fixed(&self.object);
        w.u32(self.length);
        w.u8(self.index);
        w.fixed(&self.bytes);
        w.finish(FRAGMENT_BYTES + 40)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(bytes, 2, FRAGMENT_BYTES + 40)?;
        let author = r.u8()?;
        let object = r.fixed()?;
        let length = r.u32()?;
        let index = r.u8()?;
        let bytes = r.rest().to_vec();
        let fragment = Self {
            author,
            object,
            length,
            index,
            bytes,
        };
        fragment.shape()?;
        Ok(fragment)
    }
    /// `author` is from authenticated envelopes, checked before reserving slots.
    /// An incomplete body never yields a partial signing layout.
    pub fn assemble(author: u8, fragments: &[Self]) -> Result<Vec<u8>, Error> {
        if fragments.len() > MAX_FRAGMENTS {
            return Err(Error::Capacity);
        }
        let first = fragments.first().ok_or(Error::Incomplete)?;
        first.shape()?;
        if first.author != author {
            return Err(Error::Binding);
        }
        let count = (first.length as usize).div_ceil(FRAGMENT_BYTES);
        let mut slots = BTreeMap::new();
        for fragment in fragments {
            fragment.shape()?;
            if fragment.author != author
                || fragment.object != first.object
                || fragment.length != first.length
            {
                return Err(Error::Binding);
            }
            if let Some(old) = slots.insert(fragment.index, &fragment.bytes) {
                if old != &fragment.bytes {
                    return Err(Error::Conflict);
                }
            }
        }
        if slots.len() != count {
            return Err(Error::Incomplete);
        }
        let mut bytes = Vec::with_capacity(first.length as usize);
        for index in 0..count {
            bytes.extend(
                slots
                    .get(&(index as u8))
                    .ok_or(Error::Incomplete)?
                    .as_slice(),
            );
        }
        if digest(b"object", &bytes) != first.object {
            return Err(Error::Binding);
        }
        Ok(bytes)
    }
}

struct Writer(Vec<u8>);
impl Writer {
    fn u8(&mut self, value: u8) {
        self.0.push(value);
    }
    fn u32(&mut self, value: u32) {
        self.fixed(&value.to_be_bytes());
    }
    fn fixed(&mut self, bytes: &[u8]) {
        self.0.extend(bytes);
    }
    fn blob(&mut self, bytes: &[u8], max: usize) -> Result<(), Error> {
        if bytes.len() > max {
            return Err(Error::Capacity);
        }
        self.u32(bytes.len() as u32);
        self.fixed(bytes);
        Ok(())
    }
    fn proposal(&mut self, p: &Proposal) -> Result<(), Error> {
        self.u8(p.proposer);
        self.blob(&p.psbt, MAX_PSBT_BYTES)?;
        self.blob(&p.origin_stamp, crate::limits::MAX_ORIGIN_STAMP_BYTES)?;
        self.blob(p.memo.as_bytes(), crate::limits::MAX_MEMO_BYTES)?;
        self.u8(u8::from(p.replaces.is_some()));
        if let Some(txid) = p.replaces {
            self.fixed(&txid.to_byte_array());
        }
        Ok(())
    }
    fn offer(&mut self, o: &Offer) -> Result<(), Error> {
        let d = &o.descriptor;
        self.fixed(&d.scope.wallet);
        self.fixed(&d.scope.configuration);
        self.fixed(&d.scope.owner);
        self.u8(d.scope.proposer);
        self.u8(match d.scope.scheme {
            Scheme::Musig2 => 1,
            Scheme::Frost => 2,
        });
        self.fixed(&d.installation);
        self.fixed(&d.generation.to_be_bytes());
        self.fixed(&d.salt);
        self.u8(d.count);
        for nonce in &o.nonces {
            self.fixed(nonce);
        }
        self.fixed(&o.signature);
        Ok(())
    }
    fn finish(self, max: usize) -> Result<Vec<u8>, Error> {
        if self.0.len() > max {
            Err(Error::Capacity)
        } else {
            Ok(self.0)
        }
    }
}
struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}
impl<'a> Reader<'a> {
    fn manifest(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_OBJECT_BYTES {
            return Err(Error::Capacity);
        }
        match bytes.get(..2) {
            Some([1, 0]) => Ok(Self { bytes, position: 2 }),
            #[cfg(feature = "experimental-tally")]
            Some([2, 0]) => Ok(Self { bytes, position: 2 }),
            _ => Err(Error::Encoding),
        }
    }

    fn new(bytes: &'a [u8], kind: u8, max: usize) -> Result<Self, Error> {
        if bytes.len() > max {
            return Err(Error::Capacity);
        }
        if bytes.get(..2) != Some(&[VERSION, kind]) {
            return Err(Error::Encoding);
        }
        Ok(Self { bytes, position: 2 })
    }
    fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let end = self.position.checked_add(len).ok_or(Error::Capacity)?;
        let value = self.bytes.get(self.position..end).ok_or(Error::Encoding)?;
        self.position = end;
        Ok(value)
    }
    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        self.take(N)?.try_into().map_err(|_| Error::Encoding)
    }
    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.fixed::<1>()?[0])
    }
    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(self.fixed()?))
    }
    fn count(&mut self, max: usize) -> Result<usize, Error> {
        let count = usize::from(self.u8()?);
        if count == 0 || count > max {
            return Err(Error::Capacity);
        }
        Ok(count)
    }
    fn blob(&mut self, max: usize) -> Result<Vec<u8>, Error> {
        let n = self.u32()? as usize;
        if n > max {
            return Err(Error::Capacity);
        }
        Ok(self.take(n)?.to_vec())
    }
    fn end(&self) -> Result<(), Error> {
        if self.position != self.bytes.len() {
            Err(Error::Encoding)
        } else {
            Ok(())
        }
    }
    fn rest(&self) -> &'a [u8] {
        &self.bytes[self.position..]
    }
    fn proposal(&mut self) -> Result<Proposal, Error> {
        let proposer = self.u8()?;
        let psbt = self.blob(MAX_PSBT_BYTES)?;
        let origin_stamp = self.blob(crate::limits::MAX_ORIGIN_STAMP_BYTES)?;
        let memo = String::from_utf8(self.blob(crate::limits::MAX_MEMO_BYTES)?)
            .map_err(|_| Error::Encoding)?;
        let replaces = match self.u8()? {
            0 => None,
            1 => Some(Txid::from_byte_array(self.fixed()?)),
            _ => return Err(Error::Encoding),
        };
        let proposal = Proposal {
            proposer,
            psbt,
            origin_stamp,
            memo,
            replaces,
        };
        proposal.txid()?;
        Ok(proposal)
    }
    fn offer(&mut self) -> Result<Offer, Error> {
        let wallet = self.fixed()?;
        let configuration = self.fixed()?;
        let owner = self.fixed()?;
        let proposer = self.u8()?;
        let scheme = match self.u8()? {
            1 => Scheme::Musig2,
            2 => Scheme::Frost,
            _ => return Err(Error::Encoding),
        };
        let installation = self.fixed()?;
        let generation = u64::from_be_bytes(self.fixed()?);
        let salt = self.fixed()?;
        let count = self.count(32)? as u8;
        let descriptor = Descriptor {
            scope: Scope {
                wallet,
                configuration,
                owner,
                proposer,
                scheme,
            },
            installation,
            generation,
            salt,
            count,
        };
        let nonces = (0..count)
            .map(|_| self.fixed())
            .collect::<Result<Vec<_>, _>>()?;
        let signature = self.fixed()?;
        Ok(Offer {
            descriptor,
            nonces,
            signature,
        })
    }
}
