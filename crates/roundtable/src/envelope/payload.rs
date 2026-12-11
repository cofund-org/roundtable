//! What a Roundtable message actually says, and how big it is allowed to look.
//!
//! # The size classes are the point
//!
//! Every payload is zero-padded to one of three tops before it is encrypted, so
//! every wrap a relay stores is one of three sizes. Without that, a relay reads
//! the number of inputs in a spend off the length of the wrap carrying it —
//! which is a good estimate of how much the table is moving and how many coins
//! it holds.
//!
//! The tops are payload sizes. What a gate must assert is the size of the
//! *minted wrap*, because two base64 layers and two rounds of NIP-44 padding
//! sit between here and the wire, and the largest class clears the relay's
//! event cap by about 2,290 bytes — so anything that grows the envelope
//! skeleton is multiplied by roughly 1.78 before it reaches that boundary.
//!
//! # Why this is not CBOR
//!
//! The specification says CBOR. This is a hand-rolled, length-prefixed binary
//! encoding instead, for the same reason the relay grammar is hand-rolled: the
//! crate's dependency floor is rust-bitcoin, and a payload that is only ever
//! read by Roundtable — inside two layers of encryption — buys nothing from a
//! self-describing format. What it must be is *canonical*, so that two devices
//! encoding the same message produce the same bytes, and a fixed field order
//! with explicit lengths gives that without the care canonical CBOR needs. The
//! class tops are unaffected: they are padding targets, not encoding artifacts.

use crate::table::proposal_lifecycle::{
    MAX_DECLINES, MAX_DECLINE_STATEMENT_BYTES, MAX_ORIGIN_STAMP_BYTES,
};
use bitcoin::Txid;

/// The three payload sizes every message is padded to.
///
/// A message larger than the last one cannot be sent: the wrap it would make
/// clears the relay's event cap.
pub const CLASSES: [usize; 3] = [5_007, 10_383, 21_135];

/// Format version, refused if it is not this.
const VERSION: u8 = 2;

// Kind 4 was a proposal with no origin stamp. It is never reused: it now
// decodes as malformed.
const KIND_PSBT_WITH_TERMS: u8 = 8;
const KIND_PROPOSAL_LIFECYCLE: u8 = 9;
const KIND_FIXED_SIGNING: u8 = 15;
const KIND_P2MR_SIGNATURES: u8 = 16;
const KIND_P2MR_DEVICE_RECORD: u8 = 17;
const KIND_P2MR_CHECKPOINT: u8 = 18;

/// Largest memo a proposer may attach.
///
/// Bounded because it is attacker-chosen text that a peer will display, and
/// because it competes with the PSBT for room inside a size class.
pub use roundtable_core::limits::MAX_MEMO_BYTES;

/// What a message says.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Payload {
    /// One canonical fixed-session approval, manifest fragment or nonce offer.
    FixedSigning {
        /// Formed wallet identity, also authenticated by the outer carrier.
        wallet_id: [u8; 32],
        /// Transaction checked against the manifest; zero for supply/control bodies.
        unsigned_txid: Txid,
        /// Canonical approval (1), manifest fragment (2), or nonce offer (3).
        body: Vec<u8>,
    },

    /// Record authentication is separate, so invalid terms cannot erase valid cells.
    PsbtWithTerms {
        /// Exact wallet context, independently checked against the enclosing rumor.
        wallet_id: [u8; 32],
        /// Existing proposal identity, unchanged by terms or signature updates.
        unsigned_txid: Txid,
        /// Original proposer named by the immutable header.
        proposer_slot: u8,
        /// Original immutable memo.
        memo: String,
        /// Existing replacement metadata; this payload grants no replacement authority.
        replaces: Option<Txid>,
        /// Canonical PSBT bytes, independently validated by the spending layer.
        psbt: Vec<u8>,
        /// Bounded original stamp bytes, verified independently against the roster.
        origin_stamp: Vec<u8>,
    },
    /// Compact original terms and/or declines for one exact proposal.
    /// At least one record is required. There is no authoritative closure/expiry claim.
    ProposalLifecycle {
        /// Exact wallet context.
        wallet_id: [u8; 32],
        /// Exact proposal identity shared by every admitted record.
        unsigned_txid: Txid,
        /// Optional independently authenticated original terms, also usable alone.
        origin_stamp: Option<Vec<u8>>,
        /// Bounded independently authenticated decisions. Semantic admission deduplicates slots.
        declines: Vec<Vec<u8>>,
    },
    /// One fragment of one member's P2MR signatures for one proposal
    /// (`docs/post-quantum-multisig.md` §6.4). The proposal itself travels as
    /// [`Payload::PsbtWithTerms`] and carries no signature.
    P2mrSignatures {
        /// Exact wallet context.
        wallet_id: [u8; 32],
        /// The proposal the signatures are for.
        unsigned_txid: Txid,
        /// A fragment as [`crate::table::p2mr_wire`] encodes it.
        fragment: Vec<u8>,
    },
    /// One signed P2MR device record (`docs/p2mr-multisig-spec.md` §3): a member's new device
    /// id and static key, signed by its identity key. Any member may carry any seat's record.
    P2mrDeviceRecord {
        /// Exact wallet context.
        wallet_id: [u8; 32],
        /// The record's body followed by its identity signature.
        record: Vec<u8>,
    },
    /// One member's sealed P2MR state checkpoint (`docs/p2mr-multisig-spec.md` §5), carried
    /// as Tally carries its checkpoint: under the one `["c", slot]` tag, read and published by
    /// [`crate::table::p2mr_relays`]. Only that member's recovery words open it.
    P2mrCheckpoint {
        /// Exact wallet context.
        wallet_id: [u8; 32],
        /// `nonce ‖ ChaCha20-Poly1305(body)`, as [`roundtable_p2mr::Checkpoint::seal`] makes it.
        sealed: Vec<u8>,
    },
}

/// Why a payload could not be encoded or decoded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PayloadError {
    /// Larger than the biggest class.
    TooLarge,
    /// Not a length this codec ever produces.
    NotAClass,
    /// Truncated, mislabelled, or a field out of range.
    Malformed,
    /// The padding carried something other than zeros.
    ///
    /// Its own answer because it means a peer put data where nothing should be:
    /// a covert channel inside a message that authenticates perfectly.
    DirtyPadding,
}

/// The smallest class a payload of this size fits in.
#[must_use]
pub fn class_for(length: usize) -> Option<usize> {
    CLASSES.into_iter().find(|top| length <= *top)
}

impl Payload {
    /// Encode, then pad to the smallest class that fits.
    ///
    /// # Errors
    ///
    /// [`PayloadError::TooLarge`] if it does not fit the largest class.
    pub fn encode(&self) -> Result<Vec<u8>, PayloadError> {
        self.check_lifecycle_bounds()?;
        let mut body = self.encode_body();
        // The authenticated wallet frame ends in the reserved zero byte.
        body.push(0);
        // The length prefix is what makes the padding safe to strip: without
        // it, a decoder would have to guess where the message ends and the
        // zeros begin, and a message legitimately ending in a zero byte would
        // be truncated.
        let mut framed = Vec::with_capacity(body.len() + 5);
        framed.push(VERSION);
        framed.extend_from_slice(
            &u32::try_from(body.len())
                .map_err(|_| PayloadError::TooLarge)?
                .to_be_bytes(),
        );
        framed.extend_from_slice(&body);

        let top = class_for(framed.len()).ok_or(PayloadError::TooLarge)?;
        framed.resize(top, 0);
        Ok(framed)
    }

    /// Decode a padded payload.
    ///
    /// # Errors
    ///
    /// Any of [`PayloadError`].
    pub fn decode(padded: &[u8]) -> Result<Self, PayloadError> {
        // The length must be exactly a class. A payload of any other size was
        // not produced by this codec, and accepting it would let a sender vary
        // wrap sizes -- which is the whole thing the classes prevent.
        if !CLASSES.contains(&padded.len()) {
            return Err(PayloadError::NotAClass);
        }
        if padded.first().copied() != Some(VERSION) {
            return Err(PayloadError::Malformed);
        }
        let length = usize::try_from(u32::from_be_bytes(
            padded
                .get(1..5)
                .ok_or(PayloadError::Malformed)?
                .try_into()
                .map_err(|_| PayloadError::Malformed)?,
        ))
        .map_err(|_| PayloadError::Malformed)?;
        let body = padded.get(5..5 + length).ok_or(PayloadError::Malformed)?;
        if padded[5 + length..].iter().any(|byte| *byte != 0) {
            return Err(PayloadError::DirtyPadding);
        }
        let decoded = Self::decode_body(body)?;
        if matches!(decoded, Self::FixedSigning { .. })
            && class_for(5 + length) != Some(padded.len())
        {
            return Err(PayloadError::Malformed);
        }
        Ok(decoded)
    }

    fn encode_body(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::FixedSigning {
                wallet_id,
                unsigned_txid,
                body,
            } => {
                out.push(KIND_FIXED_SIGNING);
                out.extend(wallet_id);
                out.extend(txid_bytes(unsigned_txid));
                push_bytes(&mut out, body);
            }

            Self::PsbtWithTerms {
                wallet_id,
                unsigned_txid,
                proposer_slot,
                memo,
                replaces,
                psbt,
                origin_stamp,
            } => {
                out.push(KIND_PSBT_WITH_TERMS);
                out.extend_from_slice(wallet_id);
                out.extend_from_slice(&txid_bytes(unsigned_txid));
                out.push(*proposer_slot);
                push_bytes(&mut out, memo.as_bytes());
                match replaces {
                    Some(txid) => {
                        out.push(1);
                        out.extend_from_slice(&txid_bytes(txid));
                    }
                    None => out.push(0),
                }
                push_bytes(&mut out, psbt);
                push_bytes(&mut out, origin_stamp);
            }

            Self::ProposalLifecycle {
                wallet_id,
                unsigned_txid,
                origin_stamp,
                declines,
            } => {
                out.push(KIND_PROPOSAL_LIFECYCLE);
                out.extend_from_slice(wallet_id);
                out.extend_from_slice(&txid_bytes(unsigned_txid));
                out.push(u8::from(origin_stamp.is_some()));
                if let Some(stamp) = origin_stamp {
                    push_bytes(&mut out, stamp);
                }
                out.push(declines.len() as u8); // bounded before encoding
                for decline in declines {
                    push_bytes(&mut out, decline);
                }
            }

            Self::P2mrSignatures {
                wallet_id,
                unsigned_txid,
                fragment,
            } => {
                out.push(KIND_P2MR_SIGNATURES);
                out.extend_from_slice(wallet_id);
                out.extend_from_slice(&txid_bytes(unsigned_txid));
                push_bytes(&mut out, fragment);
            }

            Self::P2mrDeviceRecord { wallet_id, record } => {
                out.push(KIND_P2MR_DEVICE_RECORD);
                out.extend_from_slice(wallet_id);
                push_bytes(&mut out, record);
            }

            Self::P2mrCheckpoint { wallet_id, sealed } => {
                out.push(KIND_P2MR_CHECKPOINT);
                out.extend_from_slice(wallet_id);
                push_bytes(&mut out, sealed);
            }
        }
        out
    }

    fn decode_body(body: &[u8]) -> Result<Self, PayloadError> {
        let mut cursor = Cursor::new(body);
        let kind = cursor.byte()?;
        let payload = match kind {
            KIND_FIXED_SIGNING => Self::FixedSigning {
                wallet_id: cursor.array32()?,
                unsigned_txid: txid_from(cursor.array32()?),
                body: cursor
                    .bounded_bytes(crate::motion::sign_protocol::FRAGMENT_BYTES + 40)?
                    .to_vec(),
            },
            KIND_PSBT_WITH_TERMS => {
                let wallet_id = cursor.array32()?;
                let unsigned_txid = txid_from(cursor.array32()?);
                let proposer_slot = cursor.byte()?;
                let memo = core::str::from_utf8(cursor.bytes()?)
                    .map_err(|_| PayloadError::Malformed)?
                    .to_owned();
                if memo.len() > MAX_MEMO_BYTES {
                    return Err(PayloadError::Malformed);
                }
                let replaces = match cursor.byte()? {
                    0 => None,
                    1 => Some(txid_from(cursor.array32()?)),
                    _ => return Err(PayloadError::Malformed),
                };
                let psbt = cursor.bytes()?.to_vec();
                Self::PsbtWithTerms {
                    wallet_id,
                    unsigned_txid,
                    proposer_slot,
                    memo,
                    replaces,
                    psbt,
                    origin_stamp: cursor.bounded_bytes(MAX_ORIGIN_STAMP_BYTES)?.to_vec(),
                }
            }
            KIND_PROPOSAL_LIFECYCLE => {
                let wallet_id = cursor.array32()?;
                let unsigned_txid = txid_from(cursor.array32()?);
                let origin_stamp = match cursor.byte()? {
                    0 => None,
                    1 => Some(cursor.bounded_bytes(MAX_ORIGIN_STAMP_BYTES)?.to_vec()),
                    _ => return Err(PayloadError::Malformed),
                };
                let count = usize::from(cursor.byte()?);
                if count > MAX_DECLINES || (origin_stamp.is_none() && count == 0) {
                    return Err(PayloadError::Malformed);
                }
                let mut declines = Vec::with_capacity(count);
                for _ in 0..count {
                    declines.push(cursor.bounded_bytes(MAX_DECLINE_STATEMENT_BYTES)?.to_vec());
                }
                Self::ProposalLifecycle {
                    wallet_id,
                    unsigned_txid,
                    origin_stamp,
                    declines,
                }
            }
            KIND_P2MR_SIGNATURES => Self::P2mrSignatures {
                wallet_id: cursor.array32()?,
                unsigned_txid: txid_from(cursor.array32()?),
                fragment: cursor
                    .bounded_bytes(crate::table::p2mr_wire::MAX_FRAGMENT_BYTES)?
                    .to_vec(),
            },
            KIND_P2MR_DEVICE_RECORD => Self::P2mrDeviceRecord {
                wallet_id: cursor.array32()?,
                record: cursor
                    .bounded_bytes(crate::table::p2mr_devices::MAX_RECORD_BYTES)?
                    .to_vec(),
            },
            KIND_P2MR_CHECKPOINT => Self::P2mrCheckpoint {
                wallet_id: cursor.array32()?,
                sealed: cursor
                    .bounded_bytes(crate::table::p2mr_relays::MAX_SEALED_BYTES)?
                    .to_vec(),
            },
            _ => return Err(PayloadError::Malformed),
        };
        if cursor.byte()? != 0 || !cursor.is_finished() {
            return Err(PayloadError::Malformed);
        }
        payload.check_lifecycle_bounds()?;
        Ok(payload)
    }

    /// Exact target for every spend-plane evidence carrier; never a formation action.
    pub fn proposal_txid(&self) -> Option<Txid> {
        match self {
            Self::FixedSigning {
                unsigned_txid,
                body,
                ..
            } => match body.get(..2) {
                Some([1, 3]) => None,
                Some([2, 3] | [3, 7]) => None,
                _ => Some(*unsigned_txid),
            },
            Self::PsbtWithTerms { unsigned_txid, .. }
            | Self::ProposalLifecycle { unsigned_txid, .. }
            | Self::P2mrSignatures { unsigned_txid, .. } => Some(*unsigned_txid),
            Self::P2mrDeviceRecord { .. } | Self::P2mrCheckpoint { .. } => None,
        }
    }

    fn check_lifecycle_bounds(&self) -> Result<(), PayloadError> {
        let bad = match self {
            Self::FixedSigning {
                wallet_id,
                unsigned_txid,
                body,
            } => {
                use crate::motion::sign_protocol::{Approval, Fragment};
                use bitcoin::hashes::Hash;
                match body.get(..2) {
                    Some([1, 1]) if *unsigned_txid != Txid::all_zeros() => {
                        Approval::decode(body).map_err(|_| PayloadError::Malformed)?;
                    }
                    Some([1, 2]) if *unsigned_txid != Txid::all_zeros() => {
                        Fragment::decode(body).map_err(|_| PayloadError::Malformed)?;
                    }
                    Some([1, 3]) if *unsigned_txid == Txid::all_zeros() => {
                        let offer = crate::motion::sign_protocol::decode_offer(body)
                            .map_err(|_| PayloadError::Malformed)?;
                        if offer.descriptor.scope.wallet != *wallet_id {
                            return Err(PayloadError::Malformed);
                        }
                    }
                    Some([2, 3]) if *unsigned_txid == Txid::all_zeros() => {
                        let offer = crate::motion::tally_nonce::Offer::decode(body)
                            .map_err(|_| PayloadError::Malformed)?;
                        if offer.header.wallet != *wallet_id {
                            return Err(PayloadError::Malformed);
                        }
                    }
                    Some([3, 7]) if *unsigned_txid == Txid::all_zeros() => {
                        let state = crate::motion::sign_protocol::decode_checkpoint(body)
                            .map_err(|_| PayloadError::Malformed)?;
                        if state.wallet != *wallet_id {
                            return Err(PayloadError::Malformed);
                        }
                    }
                    _ => return Err(PayloadError::Malformed),
                }
                false
            }

            Self::PsbtWithTerms { origin_stamp, .. } => origin_stamp.len() > MAX_ORIGIN_STAMP_BYTES,

            Self::P2mrSignatures { fragment, .. } => {
                fragment.len() > crate::table::p2mr_wire::MAX_FRAGMENT_BYTES
            }

            Self::P2mrDeviceRecord { record, .. } => {
                record.len() > crate::table::p2mr_devices::MAX_RECORD_BYTES
            }

            Self::P2mrCheckpoint { sealed, .. } => {
                sealed.len() > crate::table::p2mr_relays::MAX_SEALED_BYTES
            }

            Self::ProposalLifecycle {
                origin_stamp,
                declines,
                ..
            } => {
                (origin_stamp.is_none() && declines.is_empty())
                    || declines.len() > MAX_DECLINES
                    || origin_stamp
                        .as_ref()
                        .is_some_and(|stamp| stamp.len() > MAX_ORIGIN_STAMP_BYTES)
                    || declines
                        .iter()
                        .any(|proof| proof.len() > MAX_DECLINE_STATEMENT_BYTES)
            }
        };
        if bad {
            Err(PayloadError::Malformed)
        } else {
            Ok(())
        }
    }
}

fn push_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&u32::try_from(bytes.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn txid_bytes(txid: &Txid) -> [u8; 32] {
    use bitcoin::hashes::Hash as _;
    txid.to_raw_hash().to_byte_array()
}

fn txid_from(bytes: [u8; 32]) -> Txid {
    use bitcoin::hashes::Hash as _;
    Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(bytes))
}

/// A bounds-checked walk over a message body.
struct Cursor<'a> {
    body: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    const fn new(body: &'a [u8]) -> Self {
        Self { body, at: 0 }
    }

    const fn is_finished(&self) -> bool {
        self.at == self.body.len()
    }

    fn byte(&mut self) -> Result<u8, PayloadError> {
        let byte = *self.body.get(self.at).ok_or(PayloadError::Malformed)?;
        self.at += 1;
        Ok(byte)
    }


    fn array32(&mut self) -> Result<[u8; 32], PayloadError> {
        let slice = self
            .body
            .get(self.at..self.at + 32)
            .ok_or(PayloadError::Malformed)?;
        self.at += 32;
        slice.try_into().map_err(|_| PayloadError::Malformed)
    }

    fn bytes(&mut self) -> Result<&'a [u8], PayloadError> {
        let length = usize::try_from(u32::from_be_bytes(
            self.body
                .get(self.at..self.at + 4)
                .ok_or(PayloadError::Malformed)?
                .try_into()
                .map_err(|_| PayloadError::Malformed)?,
        ))
        .map_err(|_| PayloadError::Malformed)?;
        self.at += 4;
        let slice = self
            .body
            .get(self.at..self.at + length)
            .ok_or(PayloadError::Malformed)?;
        self.at += length;
        Ok(slice)
    }

    fn bounded_bytes(&mut self, maximum: usize) -> Result<&'a [u8], PayloadError> {
        let bytes = self.bytes()?;
        if bytes.len() > maximum {
            Err(PayloadError::Malformed)
        } else {
            Ok(bytes)
        }
    }
}

#[cfg(test)]
mod retired_signing_payload_tests {
    use super::*;
    #[test]
    fn fixed_signing_uses_one_canonical_size_class() {
        use bitcoin::hashes::Hash;
        let approval = crate::motion::sign_protocol::Approval {
            manifest: [1; 32],
            author: 1,
            contributions: vec![crate::motion::sign_protocol::Contribution {
                group: 3,
                partials: vec![[2; 32]],
            }],
        };
        let payload = Payload::FixedSigning {
            wallet_id: [3; 32],
            unsigned_txid: bitcoin::Txid::from_byte_array([4; 32]),
            body: approval.encode().unwrap(),
        };
        let bytes = payload.encode().unwrap();
        assert_eq!(bytes.len(), CLASSES[0]);
        assert_eq!(Payload::decode(&bytes).unwrap(), payload);
        for size in &CLASSES[1..] {
            let mut larger = bytes.clone();
            larger.resize(*size, 0);
            assert_eq!(Payload::decode(&larger), Err(PayloadError::Malformed));
        }
        let mut current = bytes;
        let end = 5 + u32::from_be_bytes(current[1..5].try_into().unwrap()) as usize;
        assert_eq!(current[end - 1], 0);
        current[end - 1] = 1;
        assert_eq!(Payload::decode(&current), Err(PayloadError::Malformed));
        current[end - 1] = 0;
        current[0] = 1;
        assert_eq!(Payload::decode(&current), Err(PayloadError::Malformed));
    }

    #[test]
    fn retired_notice_and_round_kinds_and_old_framing_are_rejected_before_fields_are_parsed() {
        for kind in [1, 2, 3, 4, 5, 6, 7, 10, 11, 12, 13, 14] {
            for length in [1usize, 100, 4000] {
                let mut bytes = vec![0u8; CLASSES[0]];
                bytes[0] = VERSION;
                bytes[1..5].copy_from_slice(&(length as u32).to_be_bytes());
                bytes[5] = kind;
                assert_eq!(Payload::decode(&bytes), Err(PayloadError::Malformed));
            }
        }
        // Each of these retired formats carried a length-prefixed field.
        for kind in [1, 3, 5, 6, 7] {
            let mut old = vec![0; CLASSES[0]];
            old[0] = VERSION;
            old[1..5].copy_from_slice(&9u32.to_be_bytes());
            old[5] = kind;
            old[6..10].copy_from_slice(&3u32.to_be_bytes());
            old[10..13].copy_from_slice(&[1, 2, 3]);
            assert_eq!(Payload::decode(&old), Err(PayloadError::Malformed));
        }
    }
}
