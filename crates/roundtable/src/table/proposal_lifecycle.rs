//! Compact member-authenticated proposal terms and final decline statements.
//!
//! These records authenticate application facts, never Bitcoin signatures.
//! They survive forwarding independently of the enclosing seal's author. An
//! origin does not establish globally unique authorship or replace pinned terms.

use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::{
    schnorr::Signature, Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey,
};
use bitcoin::Txid;

use super::invitation::{tagged, Context};
use crate::crypto::stream::EPOCH;
use crate::motion::header::Header;

/// Maximum roster size carried by one bounded lifecycle packet.
pub const MAX_DECLINES: usize = 20;
/// Exact canonical origin size, including its independent signature.
pub use roundtable_core::limits::MAX_ORIGIN_STAMP_BYTES;
/// Current untimed signed origin attestation, including its member signature.
pub const CURRENT_ORIGIN_STAMP_BYTES: usize = 166;
/// Exact canonical decline size, including its independent signature.
pub const MAX_DECLINE_STATEMENT_BYTES: usize = 135;

const VERSION: u8 = 1;
const DECLINED: u8 = 1;
const CURRENT_ORIGIN_TAG: &[u8] = b"MDK/RoundtableProposalOrigin/v2";
const CURRENT_ID_TAG: &[u8] = b"MDK/RoundtablePaymentIdentity/v2";
const DECLINE_TAG: &[u8] = b"MDK/RoundtableProposalDeclined/v1";

/// Why an independently signed application record was not admitted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LifecycleError {
    /// Wrong length, version, decision, or canonical field encoding.
    Malformed,
    /// The signed wallet/formation context or epoch differs.
    ContextMismatch,
    /// The slot is absent, ambiguous, or outside the authenticated roster.
    Unauthorized,
    /// The original member's signature does not verify.
    InvalidSignature,
}

impl core::fmt::Display for LifecycleError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Malformed => "proposal lifecycle record is malformed",
            Self::ContextMismatch => "proposal lifecycle context differs",
            Self::Unauthorized => "proposal lifecycle member is not authorized",
            Self::InvalidSignature => "proposal lifecycle signature does not verify",
        })
    }
}
impl std::error::Error for LifecycleError {}

/// Immutable transaction identity for a new `[0]` table. `configuration`
/// commits the selected Bitcoin policy, roster, wallet and setup. The header's
/// memo, proposer attribution and replacement hint cannot affect this digest.
#[must_use]
pub fn payment_identity(configuration: [u8; 32], txid: Txid) -> [u8; 32] {
    let mut bytes = Vec::with_capacity(64);
    bytes.extend_from_slice(&configuration);
    bytes.extend_from_slice(&txid.to_raw_hash().to_byte_array());
    tagged(CURRENT_ID_TAG, &bytes)
}

/// Immutable payment identity for the selected wallet configuration.
pub fn header_digest_for_profile(
    header: &Header,
    configuration: Option<[u8; 32]>,
) -> Result<[u8; 32], LifecycleError> {
    let configuration = configuration
        .filter(|id| *id != [0; 32])
        .ok_or(LifecycleError::ContextMismatch)?;
    Ok(payment_identity(configuration, header.txid))
}

/// Verified original proposal terms; the signature is not their semantic ID.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OriginStamp {
    version: u8,
    context: [u8; 32],
    txid: Txid,
    slot: u8,
    header: [u8; 32],
    configuration: Option<[u8; 32]>,
    signature: [u8; 64],
}

impl OriginStamp {
    /// Sign a transaction/policy attestation for the selected configuration.
    pub fn sign_for_profile(
        context: &Context,
        header: &Header,
        signer_slot: u8,
        _now: u64,
        secret: &SecretKey,
        configuration: Option<[u8; 32]>,
    ) -> Result<Self, LifecycleError> {
        let configuration = configuration.ok_or(LifecycleError::ContextMismatch)?;
        validate_slot(context, signer_slot)?;
        if configuration == [0; 32] {
            return Err(LifecycleError::ContextMismatch);
        }
        let mut stamp = Self {
            version: 2,
            context: context.commitment(),
            txid: header.txid,
            slot: signer_slot,
            header: payment_identity(configuration, header.txid),
            configuration: Some(configuration),
            signature: [0; 64],
        };
        stamp.signature = sign_record(CURRENT_ORIGIN_TAG, &stamp.body(), secret);
        Ok(stamp)
    }

    /// Verify the exact configuration-bound profile. A copy may be
    /// signed by any authenticated member; its signed identity is independent
    /// of who first forwarded the bytes or what that member wrote about them.
    pub fn verify_for_profile(
        bytes: &[u8],
        context: &Context,
        roster: &[(u8, XOnlyPublicKey)],
        _now: u64,
        configuration: Option<[u8; 32]>,
    ) -> Result<Self, LifecycleError> {
        let configuration = configuration.ok_or(LifecycleError::ContextMismatch)?;
        if configuration == [0; 32]
            || bytes.len() != CURRENT_ORIGIN_STAMP_BYTES
            || bytes.first() != Some(&2)
        {
            return Err(LifecycleError::Malformed);
        }
        check_context(bytes, context)?;
        let slot = bytes[69];
        let public = roster_key(context, roster, slot)?;
        let stamp = Self {
            version: 2,
            context: array(&bytes[1..33])?,
            txid: read_txid(&bytes[37..69])?,
            slot,
            header: array(&bytes[70..102])?,
            configuration: Some(configuration),
            signature: array(&bytes[102..])?,
        };
        if stamp.header != payment_identity(configuration, stamp.txid) {
            return Err(LifecycleError::ContextMismatch);
        }
        verify_record(CURRENT_ORIGIN_TAG, &stamp.body(), &stamp.signature, public)?;
        Ok(stamp)
    }

    fn body(&self) -> Vec<u8> {
        let mut bytes = record_prefix(self.context, self.txid, self.slot);
        bytes[0] = self.version;
        bytes.extend_from_slice(&self.header);
        bytes
    }
    /// Exact original bytes, repeated on forwarded modern PSBTs.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = self.body();
        bytes.extend_from_slice(&self.signature);
        bytes
    }
    /// Signature-independent identity of these terms, not a new proposal ID.
    pub fn terms_id(&self) -> [u8; 32] {
        self.header
    }
    /// Exact unsigned Bitcoin transaction.
    pub fn txid(&self) -> Txid {
        self.txid
    }
    /// Selected configuration identity for the transaction attestation.
    pub fn configuration(&self) -> Option<[u8; 32]> {
        self.configuration
    }
    /// Authenticated original roster slot.
    pub fn slot(&self) -> u8 {
        self.slot
    }
    /// Exact immutable-header digest.
    pub fn header_digest(&self) -> [u8; 32] {
        self.header
    }
    /// Whether a displayed header is the one the original member authenticated.
    pub fn matches_header(&self, header: &Header) -> bool {
        self.txid == header.txid
            && self.configuration.is_some_and(|configuration| {
                self.header == payment_identity(configuration, header.txid)
            })
    }
}

/// One authenticated member's immutable refusal of an exact transaction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeclineStatement {
    context: [u8; 32],
    txid: Txid,
    slot: u8,
    signature: [u8; 64],
}

impl DeclineStatement {
    /// Sign a refusal. Eligibility, serialization and durability belong to Member/Ledger.
    pub fn sign(
        context: &Context,
        txid: Txid,
        slot: u8,
        secret: &SecretKey,
    ) -> Result<Self, LifecycleError> {
        validate_slot(context, slot)?;
        let mut statement = Self {
            context: context.commitment(),
            txid,
            slot,
            signature: [0; 64],
        };
        statement.signature = sign_record(DECLINE_TAG, &statement.body(), secret);
        Ok(statement)
    }
    /// Verify the original decliner independently of the forwarding seal/publisher.
    pub fn verify(
        bytes: &[u8],
        context: &Context,
        roster: &[(u8, XOnlyPublicKey)],
    ) -> Result<Self, LifecycleError> {
        if bytes.len() != MAX_DECLINE_STATEMENT_BYTES
            || bytes[0] != VERSION
            || bytes[70] != DECLINED
        {
            return Err(LifecycleError::Malformed);
        }
        check_context(bytes, context)?;
        let public = roster_key(context, roster, bytes[69])?;
        let statement = Self {
            context: array(&bytes[1..33])?,
            txid: read_txid(&bytes[37..69])?,
            slot: bytes[69],
            signature: array(&bytes[71..])?,
        };
        verify_record(DECLINE_TAG, &statement.body(), &statement.signature, public)?;
        Ok(statement)
    }
    fn body(&self) -> Vec<u8> {
        let mut bytes = record_prefix(self.context, self.txid, self.slot);
        bytes.push(DECLINED);
        bytes
    }
    /// Compact signed proof suitable for protected journal recovery.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = self.body();
        bytes.extend_from_slice(&self.signature);
        bytes
    }
    /// Stable semantic decision identity; alternate signatures cannot add votes.
    pub fn decision_id(&self) -> [u8; 32] {
        tagged(DECLINE_TAG, &self.body())
    }
    /// Exact unsigned transaction, independently of any origin stamp.
    pub fn txid(&self) -> Txid {
        self.txid
    }
    /// Original member's authenticated roster slot.
    pub fn slot(&self) -> u8 {
        self.slot
    }
}

fn validate_slot(context: &Context, slot: u8) -> Result<(), LifecycleError> {
    if context.members == 0
        || usize::from(context.members) > MAX_DECLINES
        || u16::from(slot) >= context.members
    {
        Err(LifecycleError::Unauthorized)
    } else {
        Ok(())
    }
}
fn roster_key(
    context: &Context,
    roster: &[(u8, XOnlyPublicKey)],
    slot: u8,
) -> Result<XOnlyPublicKey, LifecycleError> {
    validate_slot(context, slot)?;
    let mut matching = roster.iter().filter(|(seat, _)| *seat == slot);
    let key = matching.next().ok_or(LifecycleError::Unauthorized)?.1;
    if matching.next().is_some()
        || roster
            .iter()
            .any(|(seat, public)| *seat != slot && *public == key)
    {
        return Err(LifecycleError::Unauthorized);
    }
    Ok(key)
}
fn record_prefix(context: [u8; 32], txid: Txid, slot: u8) -> Vec<u8> {
    let mut bytes = vec![VERSION];
    bytes.extend_from_slice(&context);
    bytes.extend_from_slice(&EPOCH.to_be_bytes());
    bytes.extend_from_slice(&txid.to_raw_hash().to_byte_array());
    bytes.push(slot);
    bytes
}
fn check_context(bytes: &[u8], context: &Context) -> Result<(), LifecycleError> {
    if bytes[1..33] != context.commitment() || bytes[33..37] != EPOCH.to_be_bytes() {
        Err(LifecycleError::ContextMismatch)
    } else {
        Ok(())
    }
}
fn sign_record(tag: &[u8], body: &[u8], secret: &SecretKey) -> [u8; 64] {
    let secp = Secp256k1::new();
    let key = Keypair::from_secret_key(&secp, secret);
    secp.sign_schnorr_no_aux_rand(&Message::from_digest(tagged(tag, body)), &key)
        .serialize()
}
fn verify_record(
    tag: &[u8],
    body: &[u8],
    signature: &[u8; 64],
    public: XOnlyPublicKey,
) -> Result<(), LifecycleError> {
    let signature =
        Signature::from_slice(signature).map_err(|_| LifecycleError::InvalidSignature)?;
    crate::crypto::verifier()
        .verify_schnorr(
            &signature,
            &Message::from_digest(tagged(tag, body)),
            &public,
        )
        .map_err(|_| LifecycleError::InvalidSignature)
}
fn array<const N: usize>(bytes: &[u8]) -> Result<[u8; N], LifecycleError> {
    bytes.try_into().map_err(|_| LifecycleError::Malformed)
}
fn read_txid(bytes: &[u8]) -> Result<Txid, LifecycleError> {
    Ok(Txid::from_raw_hash(
        bitcoin::hashes::sha256d::Hash::from_byte_array(array(bytes)?),
    ))
}
