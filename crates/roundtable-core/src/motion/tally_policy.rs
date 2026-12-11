//! Immutable checkpoint namespace and network-selected height policy.
use super::tally_codec::{tagged, Error, Id, Reader};
use crate::{Chain, Network};
use bitcoin::secp256k1::XOnlyPublicKey;
use std::collections::BTreeSet;

const VERSION: u8 = 3;
const TABLE_MODE: u8 = 5;
const MAX_BYTES: usize = 18_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Timing {
    pub lifetime: u32,
    pub naming: u32,
    pub refill: u32,
}
impl Timing {
    pub fn from_interval(seconds: u32) -> Result<Self, Error> {
        if seconds == 0 {
            return Err(Error::Bounds);
        }
        let blocks = |duration: u64| -> Result<u32, Error> {
            u32::try_from(duration.div_ceil(u64::from(seconds))).map_err(|_| Error::Bounds)
        };
        let value = Self {
            lifetime: blocks(345_600)?,
            naming: blocks(86_400)?,
            refill: blocks(86_400)?,
        };
        value.validate()?;
        Ok(value)
    }
    /// Exact formation identity, including the Signet challenge. Regtest must
    /// supply its fixture policy explicitly; an unknown chain never falls back.
    pub fn for_chain(chain: &Chain, regtest: Option<Self>) -> Result<Self, Error> {
        let value = match Network::from_negotiation_chain(chain).ok_or(Error::Unsupported)? {
            Network::Mutinynet => Self::from_interval(30)?,
            Network::Shrincsnet => Self::from_interval(150)?,
            Network::Bitcoin | Network::Testnet | Network::Testnet4 | Network::Signet => {
                Self::from_interval(600)?
            }
            Network::Regtest => regtest.ok_or(Error::Unsupported)?,
        };
        value.validate()?;
        Ok(value)
    }
    pub fn validate(self) -> Result<(), Error> {
        if self.naming == 0 || self.naming != self.refill || self.naming >= self.lifetime {
            Err(Error::Bounds)
        } else {
            Ok(())
        }
    }
    pub fn expiry(self, created: u32) -> Result<u32, Error> {
        self.validate()?;
        created.checked_add(self.lifetime).ok_or(Error::Bounds)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Policy {
    pub network: Id,
    pub wallet: Id,
    pub configuration: Id,
    pub history: Id,
    pub relays: Vec<String>,
    /// Ordered formation seats: (original seal, original publisher).
    pub roster: Vec<(Id, Id)>,
    /// Hash-bound comparison metadata, never a legacy audit fallback.
    pub page: u16,
    pub max_page: u16,
    pub max_pages: u32,
    pub max_events: u32,
    pub max_bytes: u64,
    pub timeout_ms: u32,
    pub timing: Timing,
}
impl Policy {
    pub fn validate(&self) -> Result<(), Error> {
        self.timing.validate()?;
        if [self.network, self.wallet, self.configuration, self.history].contains(&[0; 32])
            || !(1..=8).contains(&self.relays.len())
            || !(2..=20).contains(&self.roster.len())
            || self.page == 0
            || self.max_page < self.page
            || self.max_page > 8192
            || self.max_pages == 0
            || self.max_events == 0
            || self.max_bytes == 0
            || self.timeout_ms == 0
            || self.relays.windows(2).any(|w| w[0] >= w[1])
        {
            return Err(Error::Bounds);
        }
        for relay in &self.relays {
            let url = url::Url::parse(relay).map_err(|_| Error::Encoding)?;
            if relay.len() > 2048
                || url.as_str() != relay
                || !url.username().is_empty()
                || url.password().is_some()
                || url.query().is_some()
                || url.fragment().is_some()
                || url.host_str().is_none()
                || !(url.scheme() == "wss"
                    || (url.scheme() == "ws" && url.host_str() == Some("127.0.0.1")))
            {
                return Err(Error::Encoding);
            }
        }
        let mut seals = BTreeSet::new();
        let mut publishers = BTreeSet::new();
        for (seal, publisher) in &self.roster {
            XOnlyPublicKey::from_slice(seal).map_err(|_| Error::Encoding)?;
            XOnlyPublicKey::from_slice(publisher).map_err(|_| Error::Encoding)?;
            if !seals.insert(*seal) || !publishers.insert(*publisher) {
                return Err(Error::Binding);
            }
        }
        Ok(())
    }
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let mut out = vec![VERSION, TABLE_MODE];
        for id in [self.network, self.wallet, self.configuration, self.history] {
            out.extend(id);
        }
        out.push(self.relays.len() as u8);
        for relay in &self.relays {
            out.extend((relay.len() as u16).to_be_bytes());
            out.extend(relay.as_bytes());
        }
        out.push(self.roster.len() as u8);
        for (seal, publisher) in &self.roster {
            out.extend(seal);
            out.extend(publisher);
        }
        out.extend(self.page.to_be_bytes());
        out.extend(self.max_page.to_be_bytes());
        out.extend(self.max_pages.to_be_bytes());
        out.extend(self.max_events.to_be_bytes());
        out.extend(self.max_bytes.to_be_bytes());
        out.extend(self.timeout_ms.to_be_bytes());
        for v in [self.timing.lifetime, self.timing.naming, self.timing.refill] {
            out.extend(v.to_be_bytes());
        }
        Ok(out)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(bytes, MAX_BYTES)?;
        if r.u8()? != VERSION || r.u8()? != TABLE_MODE {
            return Err(Error::Unsupported);
        }
        let (network, wallet, configuration, history) =
            (r.fixed()?, r.fixed()?, r.fixed()?, r.fixed()?);
        let n = r.u8()?;
        if !(1..=8).contains(&n) {
            return Err(Error::Bounds);
        }
        let mut relays = Vec::with_capacity(n as usize);
        for _ in 0..n {
            let len = r.u16()? as usize;
            if len > 2048 {
                return Err(Error::Bounds);
            }
            relays.push(
                core::str::from_utf8(r.take(len)?)
                    .map_err(|_| Error::Encoding)?
                    .to_owned(),
            );
        }
        let n = r.u8()?;
        if !(2..=20).contains(&n) {
            return Err(Error::Bounds);
        }
        let mut roster = Vec::with_capacity(n as usize);
        for _ in 0..n {
            roster.push((r.fixed()?, r.fixed()?));
        }
        let value = Self {
            network,
            wallet,
            configuration,
            history,
            relays,
            roster,
            page: r.u16()?,
            max_page: r.u16()?,
            max_pages: r.u32()?,
            max_events: r.u32()?,
            max_bytes: r.u64()?,
            timeout_ms: r.u32()?,
            timing: Timing {
                lifetime: r.u32()?,
                naming: r.u32()?,
                refill: r.u32()?,
            },
        };
        r.end()?;
        if value.encode()? != bytes {
            return Err(Error::Encoding);
        }
        Ok(value)
    }
    pub fn id(&self) -> Result<Id, Error> {
        Ok(tagged(
            b"Roundtable/Tally/checkpoint-v1/policy",
            &self.encode()?,
        ))
    }
    pub fn slot(&self, owner: u8) -> Result<Id, Error> {
        let (_, publisher) = self.roster.get(owner as usize).ok_or(Error::Binding)?;
        let mut bytes = self.id()?.to_vec();
        bytes.extend(publisher);
        bytes.extend(self.wallet);
        bytes.extend(self.configuration);
        Ok(tagged(b"Roundtable/Tally/checkpoint-v1/address", &bytes))
    }
}
