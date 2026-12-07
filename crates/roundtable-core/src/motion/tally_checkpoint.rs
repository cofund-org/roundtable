//! A cumulative availability record. A burn is neither consent nor a signature.
use super::{
    tally_codec::{tagged, Error, Id, Reader},
    tally_policy::Policy,
};
use bitcoin::secp256k1::XOnlyPublicKey;

pub const MAX_WINDOWS: usize = 76;
pub const MAX_DELTAS: usize = 4;
pub const MAX_BYTES: usize = 335 + 37 * MAX_WINDOWS + 36 * MAX_DELTAS;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Window {
    pub header: Id,
    pub count: u8,
    pub unavailable: u32,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Delta {
    pub header: Id,
    pub mask: u32,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Checkpoint {
    pub network: Id,
    pub wallet: Id,
    pub configuration: Id,
    pub policy: Id,
    pub owner: Id,
    pub sequence: u64,
    pub timestamp: u32,
    pub previous: Id,
    pub runtime: Id,
    pub attempt: Id,
    pub context: Id,
    pub plan: Id,
    pub windows: Vec<Window>,
    pub delta: Vec<Delta>,
}
impl Checkpoint {
    pub fn validate(&self) -> Result<(), Error> {
        if self.windows.len() > MAX_WINDOWS || self.delta.len() > MAX_DELTAS {
            return Err(Error::Bounds);
        }
        if self.sequence == 0
            || (self.sequence == 1) != (self.previous == [0; 32])
            || [
                self.network,
                self.wallet,
                self.configuration,
                self.policy,
                self.runtime,
                self.attempt,
            ]
            .contains(&[0; 32])
            || (self.context == [0; 32]) != self.delta.is_empty()
            || (self.plan == [0; 32]) != self.delta.is_empty()
        {
            return Err(Error::Binding);
        }
        XOnlyPublicKey::from_slice(&self.owner).map_err(|_| Error::Encoding)?;
        let mut prior = None;
        for window in &self.windows {
            if window.header == [0; 32]
                || prior.is_some_and(|id| id >= window.header)
                || window.unavailable & !full_mask(window.count)? != 0
            {
                return Err(Error::Encoding);
            }
            prior = Some(window.header);
        }
        let mut prior = None;
        for delta in &self.delta {
            if delta.mask == 0
                || prior.is_some_and(|id| id >= delta.header)
                || !self
                    .windows
                    .iter()
                    .any(|w| w.header == delta.header && delta.mask & w.unavailable == delta.mask)
            {
                return Err(Error::Binding);
            }
            prior = Some(delta.header);
        }
        Ok(())
    }
    pub fn validate_for(&self, policy: &Policy, owner: u8) -> Result<(), Error> {
        self.validate()?;
        let (seal, _) = policy.roster.get(owner as usize).ok_or(Error::Binding)?;
        if self.network != policy.network
            || self.wallet != policy.wallet
            || self.configuration != policy.configuration
            || self.policy != policy.id()?
            || self.owner != *seal
        {
            return Err(Error::Binding);
        }
        Ok(())
    }
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let mut out = Vec::with_capacity(335 + 37 * self.windows.len() + 36 * self.delta.len());
        out.push(1);
        for id in [
            self.network,
            self.wallet,
            self.configuration,
            self.policy,
            self.owner,
        ] {
            out.extend(id);
        }
        out.extend(self.sequence.to_be_bytes());
        out.extend(self.timestamp.to_be_bytes());
        for id in [
            self.previous,
            self.runtime,
            self.attempt,
            self.context,
            self.plan,
        ] {
            out.extend(id);
        }
        out.push(self.windows.len() as u8);
        for w in &self.windows {
            out.extend(w.header);
            out.push(w.count);
            out.extend(w.unavailable.to_be_bytes());
        }
        out.push(self.delta.len() as u8);
        for d in &self.delta {
            out.extend(d.header);
            out.extend(d.mask.to_be_bytes());
        }
        Ok(out)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(bytes, MAX_BYTES)?;
        if r.u8()? != 1 {
            return Err(Error::Unsupported);
        }
        let mut value = Self {
            network: r.fixed()?,
            wallet: r.fixed()?,
            configuration: r.fixed()?,
            policy: r.fixed()?,
            owner: r.fixed()?,
            sequence: r.u64()?,
            timestamp: r.u32()?,
            previous: r.fixed()?,
            runtime: r.fixed()?,
            attempt: r.fixed()?,
            context: r.fixed()?,
            plan: r.fixed()?,
            windows: Vec::new(),
            delta: Vec::new(),
        };
        let n = r.u8()? as usize;
        if n > MAX_WINDOWS {
            return Err(Error::Bounds);
        }
        for _ in 0..n {
            value.windows.push(Window {
                header: r.fixed()?,
                count: r.u8()?,
                unavailable: r.u32()?,
            });
        }
        let n = r.u8()? as usize;
        if n > MAX_DELTAS {
            return Err(Error::Bounds);
        }
        for _ in 0..n {
            value.delta.push(Delta {
                header: r.fixed()?,
                mask: r.u32()?,
            });
        }
        r.end()?;
        if value.encode()? != bytes {
            return Err(Error::Encoding);
        }
        Ok(value)
    }
    pub fn digest(&self) -> Result<Id, Error> {
        Ok(tagged(
            b"Roundtable/Tally/checkpoint-v1/state",
            &self.encode()?,
        ))
    }
}
pub fn full_mask(count: u8) -> Result<u32, Error> {
    match count {
        1..=31 => Ok((1u32 << count) - 1),
        32 => Ok(u32::MAX),
        _ => Err(Error::Bounds),
    }
}
