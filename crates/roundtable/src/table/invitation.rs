//! Authenticated local table context and display commitments.
use crate::Network;
use bitcoin::hashes::{sha256, Hash, HashEngine};
use bitcoin::secp256k1::XOnlyPublicKey;

#[cfg(test)]
mod tests;

const VERSION: u8 = 2;
const CONTEXT_BYTES: usize = 238;

/// The longest a table name may be, in UTF-8 bytes.
///
/// The design's name field is one line of 28-38px display type; 64 bytes is
/// past anything that renders there and still leaves the confidential
/// invitation far inside its bound.
pub const MAX_TABLE_NAME_BYTES: usize = 64;

/// Check a table name before it is committed to or displayed.
///
/// The rules are deliberately thin, because no second party ever re-derives
/// this string: the founder types it once, the exact bytes travel inside the
/// invitation, and every other member verifies them against
/// [`Context::name_hash`]. So there is nothing here about Unicode
/// normalisation — only what keeps the name bounded, displayable, and free of
/// leading or trailing space that would make two tables look identical.
pub fn validate_table_name(name: &str) -> Result<(), InvitationError> {
    super::member_name::validate_member_name(name).map_err(|_| InvitationError::Malformed)
}

/// The commitment a context carries in place of the name itself.
#[must_use]
pub fn table_name_hash(name: &str) -> [u8; 32] {
    tagged(b"MDK/RoundtableTableName/v1", name.as_bytes())
}

/// Confidential files and constructors share these exact relay bounds.
pub(crate) fn validate_relays(relays: &[String]) -> Result<(), InvitationError> {
    let mut seen = std::collections::BTreeSet::new();
    if !(1..=8).contains(&relays.len()) {
        return Err(InvitationError::Malformed);
    }
    for relay in relays {
        if !seen.insert(relay) || crate::websocket::RelayConnectTarget::parse(relay).is_err() {
            return Err(InvitationError::Malformed);
        }
    }
    Ok(())
}

/// The immutable local context derived from the signed setup intent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Context {
    /// The formation stream's session.
    pub session_id: [u8; 32],
    /// The wallet this formation creates.
    pub wallet_id: [u8; 32],
    /// Exact Bitcoin network, independently of relay transport.
    pub network: Network,
    /// Number of members, including the founder.
    pub members: u16,
    /// Signatures required to spend.
    pub threshold: u16,
    /// Formation creation time.
    pub table_created: u64,
    /// Commitment to the promised table stream.
    pub stream_commitment: [u8; 32],
    /// Founder seal key authenticated by the confidential handoff.
    pub founder: XOnlyPublicKey,
    /// Commitment to the ordered formation relay URLs.
    pub formation_relay_list_hash: [u8; 32],
    /// Commitment to the ordered relay URLs used after formation drains.
    pub wallet_relay_list_hash: [u8; 32],
    /// Commitment to the table's name. The name itself travels in the
    /// invitation file; this is what binds it to the formation every member
    /// approves, so a bearer invitation cannot be relabelled in transit.
    pub name_hash: [u8; 32],
}

/// Why a wallet context or its relay policy was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InvitationError {
    /// The authenticated table policy or its encoding is invalid.
    Malformed,
}

impl Context {
    /// Canonical public bytes suitable for the formation context store.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.encode()
    }

    /// Parse canonical public bytes from the formation context store.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, InvitationError> {
        Self::decode(bytes)
    }

    /// Check this profile's finite member and threshold bounds.
    pub fn validate(&self) -> Result<(), InvitationError> {
        if !(2..=20).contains(&self.members)
            || self.threshold == 0
            || self.threshold > self.members
            || self.table_created == 0
            || self.table_created > i64::MAX as u64
        {
            return Err(InvitationError::Malformed);
        }
        Ok(())
    }

    /// Durable commitment checked when a member reopens its store.
    #[must_use]
    pub fn commitment(&self) -> [u8; 32] {
        tagged(b"MDK/RoundtableInvitationContext/v1", &self.encode())
    }

    fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(CONTEXT_BYTES);
        bytes.push(VERSION);
        bytes.extend_from_slice(&self.session_id);
        bytes.extend_from_slice(&self.wallet_id);
        bytes.push(match self.network {
            Network::Bitcoin => 0,
            Network::Testnet => 1,
            Network::Signet => 2,
            Network::Regtest => 3,
            Network::Testnet4 => 4,
            Network::Mutinynet => 5,
            Network::Shrincsnet => 6,
        });
        bytes.extend_from_slice(&self.members.to_be_bytes());
        bytes.extend_from_slice(&self.threshold.to_be_bytes());
        bytes.extend_from_slice(&self.table_created.to_be_bytes());
        bytes.extend_from_slice(&self.stream_commitment);
        bytes.extend_from_slice(&self.founder.serialize());
        bytes.extend_from_slice(&self.formation_relay_list_hash);
        bytes.extend_from_slice(&self.wallet_relay_list_hash);
        bytes.extend_from_slice(&self.name_hash);
        bytes
    }

    fn decode(bytes: &[u8]) -> Result<Self, InvitationError> {
        if bytes.len() != CONTEXT_BYTES || bytes[0] != VERSION {
            return Err(InvitationError::Malformed);
        }
        let network = match bytes[65] {
            0 => Network::Bitcoin,
            1 => Network::Testnet,
            2 => Network::Signet,
            3 => Network::Regtest,
            4 => Network::Testnet4,
            5 => Network::Mutinynet,
            6 => Network::Shrincsnet,
            _ => return Err(InvitationError::Malformed),
        };
        let context = Self {
            session_id: array(&bytes[1..33])?,
            wallet_id: array(&bytes[33..65])?,
            network,
            members: u16::from_be_bytes(array(&bytes[66..68])?),
            threshold: u16::from_be_bytes(array(&bytes[68..70])?),
            table_created: u64::from_be_bytes(array(&bytes[70..78])?),
            stream_commitment: array(&bytes[78..110])?,
            founder: XOnlyPublicKey::from_slice(&bytes[110..142])
                .map_err(|_| InvitationError::Malformed)?,
            formation_relay_list_hash: array(&bytes[142..174])?,
            wallet_relay_list_hash: array(&bytes[174..206])?,
            name_hash: array(&bytes[206..238])?,
        };
        context.validate()?;
        Ok(context)
    }
}

pub(crate) fn tagged(tag: &[u8], bytes: &[u8]) -> [u8; 32] {
    let tag = sha256::Hash::hash(tag);
    let mut engine = sha256::Hash::engine();
    engine.input(tag.as_byte_array());
    engine.input(tag.as_byte_array());
    engine.input(bytes);
    sha256::Hash::from_engine(engine).to_byte_array()
}

fn array<const N: usize>(bytes: &[u8]) -> Result<[u8; N], InvitationError> {
    bytes.try_into().map_err(|_| InvitationError::Malformed)
}
