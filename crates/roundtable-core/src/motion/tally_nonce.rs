//! Public nonce-v2 headers/offers. Private domain persistence belongs to P1.
use super::{
    nonce_window::Scheme,
    tally_codec::{tagged, Error, Id, Reader},
    tally_policy::Policy,
};
use bitcoin::secp256k1::{schnorr::Signature, Message, XOnlyPublicKey};
use std::collections::BTreeSet;

pub const HEADER_BYTES: usize = 345;
pub const MAX_OFFER_BYTES: usize = 2 + HEADER_BYTES + 32 * (66 + 32) + 64;

/// FROST may need 96 pairs per approval. Two four-window generations
/// overlap through the naming margin; the global 76-window cap still applies.
pub fn proposer_window_limit(scheme: crate::motion::nonce_window::Scheme) -> usize {
    match scheme {
        crate::motion::nonce_window::Scheme::Musig2 => 4,
        crate::motion::nonce_window::Scheme::Frost => 8,
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Header {
    pub scheme: Scheme,
    pub owner: u8,
    pub proposer: u8,
    pub count: u8,
    pub network: Id,
    pub wallet: Id,
    pub configuration: Id,
    pub owner_seal: Id,
    pub publisher: Id,
    pub history: Id,
    pub domain: Id,
    pub policy: Id,
    pub salt: Id,
    pub generation: u64,
    pub anchor: u32,
    pub created_height: u32,
    pub created_block: Id,
    pub expires_height: u32,
}
impl Header {
    pub fn validate(&self) -> Result<(), Error> {
        if self.owner > 19
            || self.proposer > 19
            || self.owner == self.proposer
            || !(1..=32).contains(&self.count)
            || self.generation == 0
            || self.anchor < 3601
            || self.created_height >= self.expires_height
        {
            return Err(Error::Bounds);
        }
        if [
            self.network,
            self.wallet,
            self.configuration,
            self.history,
            self.domain,
            self.policy,
            self.salt,
            self.created_block,
        ]
        .contains(&[0; 32])
        {
            return Err(Error::Binding);
        }
        for key in [self.owner_seal, self.publisher] {
            XOnlyPublicKey::from_slice(&key).map_err(|_| Error::Encoding)?;
        }
        Ok(())
    }
    pub fn validate_for(&self, policy: &Policy) -> Result<(), Error> {
        self.validate()?;
        let pair = policy
            .roster
            .get(self.owner as usize)
            .ok_or(Error::Binding)?;
        if self.proposer as usize >= policy.roster.len()
            || *pair != (self.owner_seal, self.publisher)
            || self.network != policy.network
            || self.wallet != policy.wallet
            || self.configuration != policy.configuration
            || self.history != policy.history
            || self.policy != policy.id()?
            || policy.timing.expiry(self.created_height)? != self.expires_height
        {
            return Err(Error::Binding);
        }
        Ok(())
    }
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        // Legacy nonce-v1 uses MuSig2=1/FROST=2. Never cast enum values.
        let scheme = match self.scheme {
            Scheme::Frost => 1,
            Scheme::Musig2 => 2,
        };
        let mut out = vec![2, scheme, self.owner, self.proposer, self.count];
        for id in [
            self.network,
            self.wallet,
            self.configuration,
            self.owner_seal,
            self.publisher,
            self.history,
            self.domain,
            self.policy,
            self.salt,
        ] {
            out.extend(id);
        }
        out.extend(self.generation.to_be_bytes());
        out.extend(self.anchor.to_be_bytes());
        out.extend(self.created_height.to_be_bytes());
        out.extend(self.created_block);
        out.extend(self.expires_height.to_be_bytes());
        Ok(out)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(bytes, HEADER_BYTES)?;
        if r.u8()? != 2 {
            return Err(Error::Unsupported);
        }
        let scheme = match r.u8()? {
            1 => Scheme::Frost,
            2 => Scheme::Musig2,
            _ => return Err(Error::Unsupported),
        };
        let value = Self {
            scheme,
            owner: r.u8()?,
            proposer: r.u8()?,
            count: r.u8()?,
            network: r.fixed()?,
            wallet: r.fixed()?,
            configuration: r.fixed()?,
            owner_seal: r.fixed()?,
            publisher: r.fixed()?,
            history: r.fixed()?,
            domain: r.fixed()?,
            policy: r.fixed()?,
            salt: r.fixed()?,
            generation: r.u64()?,
            anchor: r.u32()?,
            created_height: r.u32()?,
            created_block: r.fixed()?,
            expires_height: r.u32()?,
        };
        r.end()?;
        if value.encode()? != bytes {
            return Err(Error::Encoding);
        }
        Ok(value)
    }
    pub fn id(&self) -> Result<Id, Error> {
        Ok(tagged(b"Roundtable/Tally/v2/header", &self.encode()?))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Offer {
    pub header: Header,
    pub pairs: Vec<[u8; 66]>,
    pub tags: Vec<Id>,
    pub signature: [u8; 64],
}
impl Offer {
    pub fn unsigned(&self) -> Result<Vec<u8>, Error> {
        if self.pairs.len() != self.header.count as usize || self.tags.len() != self.pairs.len() {
            return Err(Error::Bounds);
        }
        let mut bytes = vec![2, 3];
        bytes.extend(self.header.encode()?);
        let mut pairs = BTreeSet::new();
        let mut tags = BTreeSet::new();
        for (pair, tag) in self.pairs.iter().zip(&self.tags) {
            if !pairs.insert(*pair) || !tags.insert(*tag) {
                return Err(Error::Binding);
            }
            match self.header.scheme {
                Scheme::Musig2 => {
                    crate::spend_verification::script::musig2::parse_pubnonce(pair)
                        .map_err(|_| Error::Encoding)?;
                }
                Scheme::Frost => {
                    #[cfg(feature = "experimental-frost")]
                    crate::spend_verification::frost::PublicNonce::from_bytes(*pair)
                        .map_err(|_| Error::Encoding)?;
                    #[cfg(not(feature = "experimental-frost"))]
                    return Err(Error::Unsupported);
                }
            }
            bytes.extend(pair);
            bytes.extend(tag);
        }
        Ok(bytes)
    }
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut bytes = self.unsigned()?;
        bytes.extend(self.signature);
        Ok(bytes)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(bytes, MAX_OFFER_BYTES)?;
        if r.take(2)? != [2, 3] {
            return Err(Error::Unsupported);
        }
        let header = Header::decode(r.take(HEADER_BYTES)?)?;
        let mut pairs = Vec::with_capacity(header.count as usize);
        let mut tags = Vec::with_capacity(header.count as usize);
        for _ in 0..header.count {
            pairs.push(r.fixed()?);
            tags.push(r.fixed()?);
        }
        let value = Self {
            header,
            pairs,
            tags,
            signature: r.fixed()?,
        };
        r.end()?;
        // The signed prefix is also the canonical encoding of the public nonce pairs.
        // Use it for both checks rather than validating every point twice.
        let unsigned = value.unsigned()?;
        if unsigned.as_slice() != &bytes[..bytes.len() - value.signature.len()] {
            return Err(Error::Encoding);
        }
        value.verify_signature(&unsigned)?;
        Ok(value)
    }
    pub fn verify(&self) -> Result<(), Error> {
        self.verify_signature(&self.unsigned()?)
    }
    fn verify_signature(&self, unsigned: &[u8]) -> Result<(), Error> {
        let key =
            XOnlyPublicKey::from_slice(&self.header.owner_seal).map_err(|_| Error::Encoding)?;
        let signature = Signature::from_slice(&self.signature).map_err(|_| Error::Encoding)?;
        let id = tagged(b"Roundtable/Tally/v2/offer", unsigned);
        crate::crypto::verifier()
            .verify_schnorr(&signature, &Message::from_digest(id), &key)
            .map_err(|_| Error::Proof)
    }
}
