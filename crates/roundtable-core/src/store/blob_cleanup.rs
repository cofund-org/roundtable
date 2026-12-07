//! Bounded proof reclamation values and streaming digest verification. These
//! values grant no deletion authority: adapters must bind protection to the
//! original current journal revision and retain that opening through effects.
use super::blob_format::{BlobRef, Error, Kind, HEADER};
use bitcoin::hashes::{sha256, Hash, HashEngine};
use std::collections::BTreeSet;

pub const ENTRIES_PER_TURN: usize = 16;
pub const BYTES_PER_TURN: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Name {
    Object([u8; 32]),
    Slot { execution: [u8; 32], kind: Kind },
}
impl Name {
    pub fn decode(bytes: &[u8], staging: bool) -> Result<Self, Error> {
        if (staging && !(66..=67).contains(&bytes.len())) || (!staging && bytes.len() != 64) {
            return Err(Error::Binding);
        }
        let nibble = |b| match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            _ => None,
        };
        let mut id = [0; 32];
        for (i, pair) in bytes[..64].chunks_exact(2).enumerate() {
            id[i] = nibble(pair[0]).ok_or(Error::Binding)? * 16
                + nibble(pair[1]).ok_or(Error::Binding)?;
        }
        if !staging {
            return Ok(Self::Object(id));
        }
        let kind = std::str::from_utf8(&bytes[65..])
            .ok()
            .and_then(|s| s.parse().ok())
            .and_then(Kind::decode)
            .ok_or(Error::Binding)?;
        if bytes[64] != b'.' || bytes[65..] != (kind as u8).to_string().as_bytes()[..] {
            return Err(Error::Binding);
        }
        Ok(Self::Slot {
            execution: id,
            kind,
        })
    }
}

/// Objects and slots of an owner referenced by the protected journal remain live.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Protection(BTreeSet<[u8; 32]>);

impl Protection {
    pub fn new(owners: BTreeSet<[u8; 32]>) -> Self {
        Self(owners)
    }
    pub fn protects(&self, owner: [u8; 32]) -> bool {
        self.0.contains(&owner)
    }
}

/// Verify an orphan without allocating its complete body. Each update is
/// bounded, including for a maximum-sized request. Malformed objects remain
/// for their owner to diagnose; their bytes never establish absence of use.
pub struct ObjectDigest {
    reference: BlobRef,
    engine: sha256::HashEngine,
    consumed: usize,
}
impl ObjectDigest {
    pub fn new(history: [u8; 32], digest: [u8; 32], length: u64, header: &[u8]) -> Option<Self> {
        if header.len() != HEADER || &header[..5] != b"RTSB1" || header[5..37] != history {
            return None;
        }
        let kind = Kind::decode(header[69])?;
        let declared =
            HEADER.checked_add(u32::from_be_bytes(header[70..74].try_into().ok()?) as usize)?;
        if declared as u64 != length || declared > kind.limit() {
            return None;
        }
        let reference = BlobRef {
            history,
            execution: header[37..69].try_into().ok()?,
            kind,
            length: declared as u32,
            digest,
        };
        let mut engine = sha256::Hash::engine();
        engine.input(b"Roundtable/SigningBlob");
        engine.input(header);
        Some(Self {
            reference,
            engine,
            consumed: HEADER,
        })
    }
    pub fn execution(&self) -> [u8; 32] {
        self.reference.execution
    }
    pub fn remaining(&self) -> usize {
        self.reference.length as usize - self.consumed
    }
    pub fn update(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if bytes.len() > BYTES_PER_TURN || bytes.len() > self.remaining() {
            return Err(Error::Capacity);
        }
        self.engine.input(bytes);
        self.consumed += bytes.len();
        Ok(())
    }
    pub fn finish(self) -> Option<BlobRef> {
        (self.remaining() == 0
            && sha256::Hash::from_engine(self.engine).to_byte_array() == self.reference.digest)
            .then_some(self.reference)
    }
}

#[cfg(test)]
mod tests {
    use super::super::blob_format::{encode, REQUEST_LIMIT};
    use super::*;
    #[test]
    fn proof_cleanup_names_are_canonical_and_kind_bounded() {
        for kind in Kind::ALL {
            let name = format!("{}.{}", "ab".repeat(32), *kind as u8);
            assert_eq!(
                Name::decode(name.as_bytes(), true),
                Ok(Name::Slot {
                    execution: [0xab; 32],
                    kind: *kind
                })
            );
        }
        assert_eq!(
            Name::decode("ab".repeat(32).as_bytes(), false),
            Ok(Name::Object([0xab; 32]))
        );
        for name in ["AB".repeat(32), "ab".repeat(31), "ab".repeat(33)] {
            assert!(Name::decode(name.as_bytes(), false).is_err());
        }
        for suffix in ["01", "0", "255", "-1", "1x"] {
            assert!(
                Name::decode(format!("{}.{}", "ab".repeat(32), suffix).as_bytes(), true).is_err()
            );
        }
    }
    #[test]
    fn proof_cleanup_streaming_preserves_exact_existing_blob_digests_and_limits() {
        let (reference, bytes) = encode(
            [1; 32],
            [2; 32],
            Kind::Request,
            &vec![9; REQUEST_LIMIT - HEADER],
        )
        .unwrap();
        let mut digest = ObjectDigest::new(
            [1; 32],
            reference.digest,
            bytes.len() as u64,
            &bytes[..HEADER],
        )
        .unwrap();
        assert!(digest
            .update(&bytes[HEADER..HEADER + BYTES_PER_TURN + 1])
            .is_err());
        assert_eq!(digest.remaining(), bytes.len() - HEADER);
        for chunk in bytes[HEADER..].chunks(BYTES_PER_TURN) {
            digest.update(chunk).unwrap();
        }
        assert_eq!(digest.finish(), Some(reference.clone()));
        let mut digest = ObjectDigest::new(
            [1; 32],
            reference.digest,
            bytes.len() as u64,
            &bytes[..HEADER],
        )
        .unwrap();
        digest.update(&[0]).unwrap();
        assert!(digest.finish().is_none());
        assert!(ObjectDigest::new(
            [3; 32],
            reference.digest,
            bytes.len() as u64,
            &bytes[..HEADER]
        )
        .is_none());
        assert!(ObjectDigest::new(
            [1; 32],
            reference.digest,
            bytes.len() as u64 + 1,
            &bytes[..HEADER]
        )
        .is_none());
    }
}
