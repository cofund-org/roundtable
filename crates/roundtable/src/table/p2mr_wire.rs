//! The Post-quantum type's spend messages (`docs/post-quantum-multisig.md` §6.4).
//!
//! # The proposal
//!
//! A proposal travels as an ordinary [`Payload::PsbtWithTerms`] whose PSBT carries only the
//! unsigned proposal: the unsigned transaction, each input's prevout (`witness_utxo`, for
//! external signers; receivers resolve the coin through their own wallet and compare) and, as
//! proprietary fields under the prefix `RTP2MR`, each input's coordinates (subtype 1) and each
//! change output's coordinates (subtype 2). Coordinates are `u8 keychain ‖ u8 lane ‖ u32
//! position`, big-endian. Nothing else may be present: a decoder re-encodes what it read and
//! refuses any difference, so no signature or other field can ride along.
//!
//! # The signatures
//!
//! One member's signatures for one proposal form one blob:
//!
//! ```text
//! blob     = u8 version (1) ‖ u8 seat ‖ u16 input count ‖ per input: u16 length ‖ signature
//!            ‖ zero padding to a multiple of 16,384 bytes
//! fragment = u8 version (1) ‖ u8 seat ‖ u8 index ‖ u8 count ‖ SHA-256(blob) ‖ 16,384 bytes
//! ```
//!
//! Every signature carries its hash type: 790 bytes stateful, 5,778 stateless. Every fragment
//! has the same size, so a relay sees only how many fragments a member sent, not which of its
//! signatures were stateful. At most 16 fragments; each travels in its own
//! [`Payload::P2mrSignatures`].
//!
//! [`Payload::PsbtWithTerms`]: crate::envelope::payload::Payload::PsbtWithTerms
//! [`Payload::P2mrSignatures`]: crate::envelope::payload::Payload::P2mrSignatures

use bitcoin::hashes::{sha256, Hash as _};
use bitcoin::psbt::raw::ProprietaryKey;
use bitcoin::{Psbt, Transaction, TxOut};
use roundtable_p2mr::{Coordinates, Keychain};

/// The bytes of one fragment's share of a blob.
pub const CHUNK_BYTES: usize = 16 * 1024;
/// The most fragments one member's signatures for one proposal may take.
pub const MAX_FRAGMENTS: usize = 16;
/// The size of one encoded fragment.
pub const MAX_FRAGMENT_BYTES: usize = 4 + 32 + CHUNK_BYTES;

const VERSION: u8 = 1;
const PREFIX: &[u8] = b"RTP2MR";
const INPUT_COORDINATES: u8 = 1;
const CHANGE_COORDINATES: u8 = 2;

/// Why a P2MR message was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WireError {
    /// Not a message this codec produces.
    Malformed,
    /// Larger than the limits allow.
    TooLarge,
}

/// An unsigned P2MR proposal: the transaction, each input's prevout and coordinates, and the
/// change outputs' coordinates.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Proposal {
    /// The unsigned transaction.
    pub tx: Transaction,
    /// Each input's prevout and coordinates, in input order.
    pub inputs: Vec<(TxOut, Coordinates)>,
    /// The change outputs, by output index, with their coordinates.
    pub change: Vec<(usize, Coordinates)>,
}

fn coordinates_bytes(at: Coordinates) -> Vec<u8> {
    let mut out = Vec::with_capacity(6);
    out.push(at.keychain.code());
    out.push(at.lane);
    out.extend_from_slice(&at.position.to_be_bytes());
    out
}

fn coordinates_from(bytes: &[u8]) -> Result<Coordinates, WireError> {
    let [keychain, lane, a, b, c, d] = bytes else {
        return Err(WireError::Malformed);
    };
    let keychain = match keychain {
        0 => Keychain::Receive,
        1 => Keychain::Change,
        _ => return Err(WireError::Malformed),
    };
    Ok(Coordinates {
        keychain,
        lane: *lane,
        position: u32::from_be_bytes([*a, *b, *c, *d]),
    })
}

fn key(subtype: u8) -> ProprietaryKey {
    ProprietaryKey {
        prefix: PREFIX.to_vec(),
        subtype,
        key: vec![],
    }
}

impl Proposal {
    /// The canonical PSBT of the proposal.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut unsigned = self.tx.clone();
        for input in &mut unsigned.input {
            input.script_sig = bitcoin::ScriptBuf::new();
            input.witness = bitcoin::Witness::new();
        }
        if unsigned != self.tx || self.inputs.len() != self.tx.input.len() {
            return Err(WireError::Malformed);
        }
        let mut psbt = Psbt::from_unsigned_tx(unsigned).map_err(|_| WireError::Malformed)?;
        for (input, (txout, at)) in psbt.inputs.iter_mut().zip(&self.inputs) {
            input.witness_utxo = Some(txout.clone());
            input
                .proprietary
                .insert(key(INPUT_COORDINATES), coordinates_bytes(*at));
        }
        let mut seen = std::collections::BTreeSet::new();
        for (output, at) in &self.change {
            let slot = psbt.outputs.get_mut(*output).ok_or(WireError::Malformed)?;
            if !seen.insert(*output) {
                return Err(WireError::Malformed);
            }
            slot.proprietary
                .insert(key(CHANGE_COORDINATES), coordinates_bytes(*at));
        }
        Ok(psbt.serialize())
    }

    /// Reads a proposal's PSBT, refusing anything but this codec's exact encoding.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let psbt = Psbt::deserialize(bytes).map_err(|_| WireError::Malformed)?;
        let mut inputs = Vec::with_capacity(psbt.inputs.len());
        for input in &psbt.inputs {
            let txout = input.witness_utxo.clone().ok_or(WireError::Malformed)?;
            let at = input
                .proprietary
                .get(&key(INPUT_COORDINATES))
                .ok_or(WireError::Malformed)?;
            inputs.push((txout, coordinates_from(at)?));
        }
        let mut change = Vec::new();
        for (index, output) in psbt.outputs.iter().enumerate() {
            if let Some(at) = output.proprietary.get(&key(CHANGE_COORDINATES)) {
                change.push((index, coordinates_from(at)?));
            }
        }
        let proposal = Proposal {
            tx: psbt.unsigned_tx,
            inputs,
            change,
        };
        if proposal.encode()? != bytes {
            return Err(WireError::Malformed);
        }
        Ok(proposal)
    }
}

/// One member's signatures for one proposal, one per input in input order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Signatures {
    /// The signer's seat.
    pub seat: u8,
    /// Each input's signature with its hash type.
    pub signatures: Vec<Vec<u8>>,
}

impl Signatures {
    /// The fragments carrying the signatures.
    pub fn fragments(&self) -> Result<Vec<Vec<u8>>, WireError> {
        let count = u16::try_from(self.signatures.len()).map_err(|_| WireError::TooLarge)?;
        let mut blob = vec![VERSION, self.seat];
        blob.extend_from_slice(&count.to_be_bytes());
        for signature in &self.signatures {
            let len = u16::try_from(signature.len()).map_err(|_| WireError::TooLarge)?;
            blob.extend_from_slice(&len.to_be_bytes());
            blob.extend_from_slice(signature);
        }
        let fragments = blob.len().div_ceil(CHUNK_BYTES);
        if fragments > MAX_FRAGMENTS {
            return Err(WireError::TooLarge);
        }
        blob.resize(fragments * CHUNK_BYTES, 0);
        let digest = sha256::Hash::hash(&blob).to_byte_array();
        Ok(blob
            .chunks(CHUNK_BYTES)
            .enumerate()
            .map(|(index, chunk)| {
                let mut fragment = vec![VERSION, self.seat, index as u8, fragments as u8];
                fragment.extend_from_slice(&digest);
                fragment.extend_from_slice(chunk);
                fragment
            })
            .collect())
    }

    /// Reassembles a member's signatures from all of its fragments, in any order.
    pub fn assemble(fragments: &[Fragment]) -> Result<Self, WireError> {
        let first = fragments.first().ok_or(WireError::Malformed)?;
        let count = usize::from(first.count);
        if fragments.len() != count
            || fragments
                .iter()
                .any(|f| f.seat != first.seat || f.count != first.count || f.digest != first.digest)
        {
            return Err(WireError::Malformed);
        }
        let mut blob = vec![0; count * CHUNK_BYTES];
        let mut present = vec![false; count];
        for fragment in fragments {
            let index = usize::from(fragment.index);
            if std::mem::replace(&mut present[index], true) {
                return Err(WireError::Malformed);
            }
            blob[index * CHUNK_BYTES..(index + 1) * CHUNK_BYTES].copy_from_slice(&fragment.chunk);
        }
        if sha256::Hash::hash(&blob).to_byte_array() != first.digest {
            return Err(WireError::Malformed);
        }
        let mut at = 4;
        if blob[0] != VERSION || blob[1] != first.seat {
            return Err(WireError::Malformed);
        }
        let inputs = usize::from(u16::from_be_bytes([blob[2], blob[3]]));
        let mut signatures = Vec::with_capacity(inputs);
        for _ in 0..inputs {
            let len = blob
                .get(at..at + 2)
                .map(|b| usize::from(u16::from_be_bytes([b[0], b[1]])))
                .ok_or(WireError::Malformed)?;
            at += 2;
            signatures.push(blob.get(at..at + len).ok_or(WireError::Malformed)?.to_vec());
            at += len;
        }
        // The padding is all zeros and no longer than it must be.
        if blob[at..].iter().any(|b| *b != 0) || blob.len() - at >= CHUNK_BYTES {
            return Err(WireError::Malformed);
        }
        Ok(Signatures {
            seat: first.seat,
            signatures,
        })
    }
}

/// One decoded fragment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Fragment {
    /// The signer's seat.
    pub seat: u8,
    /// Its position among the fragments.
    pub index: u8,
    /// How many fragments the blob has.
    pub count: u8,
    /// SHA-256 of the whole padded blob.
    pub digest: [u8; 32],
    /// Its share of the blob.
    pub chunk: Vec<u8>,
}

impl Fragment {
    /// Parses one fragment.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() != MAX_FRAGMENT_BYTES || bytes[0] != VERSION {
            return Err(WireError::Malformed);
        }
        let (index, count) = (bytes[2], bytes[3]);
        if count == 0 || usize::from(count) > MAX_FRAGMENTS || index >= count {
            return Err(WireError::Malformed);
        }
        Ok(Fragment {
            seat: bytes[1],
            index,
            count,
            digest: bytes[4..36].try_into().expect("32 bytes"),
            chunk: bytes[36..].to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::{absolute::LockTime, transaction::Version, Amount, OutPoint, ScriptBuf, TxIn};

    fn proposal() -> Proposal {
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::from_height(7).unwrap(),
            input: vec![TxIn {
                previous_output: OutPoint::new(bitcoin::Txid::from_byte_array([1; 32]), 3),
                sequence: bitcoin::Sequence(0xffff_fffd),
                ..TxIn::default()
            }],
            output: vec![
                TxOut {
                    value: Amount::from_sat(1_000),
                    script_pubkey: ScriptBuf::from_bytes(vec![0x52, 0x20, 7, 7]),
                },
                TxOut {
                    value: Amount::from_sat(2_000),
                    script_pubkey: ScriptBuf::from_bytes(vec![0x52, 0x20, 8, 8]),
                },
            ],
        };
        Proposal {
            tx,
            inputs: vec![(
                TxOut {
                    value: Amount::from_sat(5_000),
                    script_pubkey: ScriptBuf::from_bytes(vec![0x52, 0x20, 9]),
                },
                Coordinates {
                    keychain: Keychain::Receive,
                    lane: 0,
                    position: 0,
                },
            )],
            change: vec![(
                1,
                Coordinates {
                    keychain: Keychain::Change,
                    lane: 1,
                    position: u32::MAX,
                },
            )],
        }
    }

    #[test]
    fn a_proposal_round_trips_and_carries_nothing_else() {
        let proposal = proposal();
        let bytes = proposal.encode().unwrap();
        assert_eq!(Proposal::decode(&bytes).unwrap(), proposal);
        // A PSBT with a signature in it is not a proposal.
        let mut psbt = Psbt::deserialize(&bytes).unwrap();
        psbt.inputs[0].final_script_witness = Some(bitcoin::Witness::from_slice(&[[1u8; 3]]));
        assert_eq!(
            Proposal::decode(&psbt.serialize()),
            Err(WireError::Malformed)
        );
        // Every input needs its coordinates.
        let mut psbt = Psbt::deserialize(&bytes).unwrap();
        psbt.inputs[0].proprietary.clear();
        assert_eq!(
            Proposal::decode(&psbt.serialize()),
            Err(WireError::Malformed)
        );
    }

    #[test]
    fn signatures_fragment_to_one_size_and_reassemble_in_any_order() {
        let stateful = Signatures {
            seat: 2,
            signatures: vec![vec![5; 790]],
        };
        let fragments = stateful.fragments().unwrap();
        assert_eq!(fragments.len(), 1);
        assert_eq!(fragments[0].len(), MAX_FRAGMENT_BYTES);
        // Thirty stateless signatures, the most a 2-of-3 spend has.
        let stateless = Signatures {
            seat: 1,
            signatures: (0..30).map(|i| vec![i as u8 + 1; 5_778]).collect(),
        };
        let mut fragments = stateless
            .fragments()
            .unwrap()
            .iter()
            .map(|f| Fragment::decode(f).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(fragments.len(), 11);
        assert!(fragments.iter().all(|f| f.chunk.len() == CHUNK_BYTES));
        fragments.reverse();
        assert_eq!(Signatures::assemble(&fragments).unwrap(), stateless);
        // A missing or altered fragment is refused.
        assert_eq!(
            Signatures::assemble(&fragments[1..]),
            Err(WireError::Malformed)
        );
        fragments[3].chunk[0] ^= 1;
        assert_eq!(Signatures::assemble(&fragments), Err(WireError::Malformed));
        // A payload fits the largest size class.
        let payload = crate::envelope::payload::Payload::P2mrSignatures {
            wallet_id: [1; 32],
            unsigned_txid: bitcoin::Txid::from_byte_array([2; 32]),
            fragment: stateful.fragments().unwrap().remove(0),
        };
        let encoded = payload.encode().unwrap();
        assert_eq!(encoded.len(), crate::envelope::payload::CLASSES[2]);
        assert_eq!(
            crate::envelope::payload::Payload::decode(&encoded).unwrap(),
            payload
        );
    }
}
