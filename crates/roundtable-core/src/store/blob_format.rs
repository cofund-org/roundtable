//! Canonical immutable-blob values and byte checks, independent of file I/O.
//! Store-wide quotas, file leases, preallocation and durability stay in the
//! native adapter. Logical message caps still share their existing owners.
use bitcoin_hashes::sha256;

fn digest(bytes: &[u8]) -> [u8; 32] {
    sha256::Hash::hash_byte_chunks([b"Roundtable/SigningBlob".as_slice(), bytes]).to_byte_array()
}

pub const REQUEST_LIMIT: usize = 5 * 1024 * 1024;
pub const CAPSULE_LIMIT: usize = 256 * 1024;
pub const HEADER: usize = 74;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Capacity,
    Binding,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
pub enum Kind {
    Request = 1,
    Result = 2,
    Application = 3,
    FormationStage = 17,
    AdmissionEvidence = 33,
    FixedManifest = 35,
    FixedEvidence = 36,
    FixedApproval = 37,
    FixedPublication = 38,
    FixedCompletion = 39,
    FixedCompletionPublication = 40,
    FixedProposerPlan = 41,
    FixedProposedManifest = 42,
    FixedProposerOriginals = 43,
    #[cfg(feature = "experimental-tally")]
    NonceDomain = 44,
    #[cfg(feature = "experimental-tally")]
    TallyDependencies = 46,
    #[cfg(feature = "experimental-tally")]
    TallyCheckpoint = 45,
}
impl Kind {
    pub const fn limit(self) -> usize {
        match self {
            #[cfg(feature = "experimental-tally")]
            Self::TallyCheckpoint => crate::limits::MAX_EVENT_BYTES + HEADER,
            // Reserved slots are physically written in full filesystem pages.
            // Leave a page for the authenticated container header.
            Self::FixedManifest | Self::FixedProposerPlan | Self::FixedProposedManifest => {
                crate::motion::sign_protocol::MAX_OBJECT_BYTES + 4096
            }
            Self::FixedProposerOriginals => 1024 * 1024 + 4096,
            Self::FixedEvidence => 1024 * 1024 + 4096,
            #[cfg(feature = "experimental-tally")]
            Self::TallyDependencies => 2 * 1024 * 1024 + 4096,
            Self::FixedApproval => 8192 + 4096,
            Self::Request => REQUEST_LIMIT,
            Self::Result | Self::Application => CAPSULE_LIMIT,
            Self::AdmissionEvidence => 1024 * 1024,
            _ => 64 * 1024,
        }
    }
    pub fn decode(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::Request),
            2 => Some(Self::Result),
            3 => Some(Self::Application),
            17 => Some(Self::FormationStage),
            33 => Some(Self::AdmissionEvidence),
            35 => Some(Self::FixedManifest),
            36 => Some(Self::FixedEvidence),
            37 => Some(Self::FixedApproval),
            38 => Some(Self::FixedPublication),
            39 => Some(Self::FixedCompletion),
            40 => Some(Self::FixedCompletionPublication),
            41 => Some(Self::FixedProposerPlan),
            42 => Some(Self::FixedProposedManifest),
            43 => Some(Self::FixedProposerOriginals),
            #[cfg(feature = "experimental-tally")]
            44 => Some(Self::NonceDomain),
            #[cfg(feature = "experimental-tally")]
            46 => Some(Self::TallyDependencies),
            #[cfg(feature = "experimental-tally")]
            45 => Some(Self::TallyCheckpoint),
            _ => None,
        }
    }
    pub const ALL: &'static [Self] = &[
        Self::Request,
        Self::Result,
        Self::Application,
        Self::FormationStage,
        Self::AdmissionEvidence,
        Self::FixedManifest,
        Self::FixedEvidence,
        Self::FixedApproval,
        Self::FixedPublication,
        Self::FixedCompletion,
        Self::FixedCompletionPublication,
        Self::FixedProposerPlan,
        Self::FixedProposedManifest,
        Self::FixedProposerOriginals,
        #[cfg(feature = "experimental-tally")]
        Self::NonceDomain,
        #[cfg(feature = "experimental-tally")]
        Self::TallyDependencies,
        #[cfg(feature = "experimental-tally")]
        Self::TallyCheckpoint,
    ];
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobRef {
    pub history: [u8; 32],
    pub execution: [u8; 32],
    pub kind: Kind,
    pub length: u32,
    pub digest: [u8; 32],
}

/// One bounded canonical encoding, not a saved observation of a file or any
/// current signing authority. Constructed only by the existing encoder; neither
/// its bytes nor its reference can be replaced or deserialized independently.
///
/// The owner must read the current file and protected reference on every use.
/// Exact equality with this encoding authenticates those current bytes without
/// hashing them again. Current owner, consent and storage checks stay separate.
pub struct ExpectedBlob {
    reference: BlobRef,
    bytes: Box<[u8]>,
}
impl ExpectedBlob {
    pub fn new(
        history: [u8; 32],
        execution: [u8; 32],
        kind: Kind,
        body: &[u8],
    ) -> Result<Self, Error> {
        let (reference, bytes) = encode(history, execution, kind, body)?;
        Ok(Self {
            reference,
            bytes: bytes.into_boxed_slice(),
        })
    }
    pub fn reference(&self) -> &BlobRef {
        &self.reference
    }
    pub fn verify_current(
        &self,
        history: [u8; 32],
        reference: &BlobRef,
        bytes: &[u8],
    ) -> Result<(), Error> {
        if history != self.reference.history
            || reference != &self.reference
            || bytes != self.bytes.as_ref()
        {
            return Err(Error::Binding);
        }
        Ok(())
    }
}

pub fn encode(
    history: [u8; 32],
    execution: [u8; 32],
    kind: Kind,
    body: &[u8],
) -> Result<(BlobRef, Vec<u8>), Error> {
    let length = HEADER.checked_add(body.len()).ok_or(Error::Capacity)?;
    if execution == [0; 32] || length > kind.limit() {
        return Err(Error::Capacity);
    }
    let mut bytes = b"RTSB1".to_vec();
    bytes.extend(history);
    bytes.extend(execution);
    bytes.push(kind as u8);
    bytes.extend((body.len() as u32).to_be_bytes());
    bytes.extend(body);
    let reference = BlobRef {
        history,
        execution,
        kind,
        length: length as u32,
        digest: digest(&bytes),
    };
    Ok((reference, bytes))
}
pub fn verify(history: [u8; 32], reference: &BlobRef, bytes: &[u8]) -> Result<(), Error> {
    if reference.history != history
        || bytes.len() != reference.length as usize
        || bytes.len() < HEADER
        || bytes.len() > reference.kind.limit()
        || &bytes[..5] != b"RTSB1"
        || bytes[5..37] != history
        || bytes[37..69] != reference.execution
        || Kind::decode(bytes[69]) != Some(reference.kind)
        || u32::from_be_bytes(bytes[70..74].try_into().map_err(|_| Error::Binding)?) as usize
            != bytes.len() - HEADER
    {
        return Err(Error::Binding);
    }
    if digest(bytes) != reference.digest {
        return Err(Error::Binding);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hex::FromHex;

    fn fixture() -> serde_json::Value {
        serde_json::from_str(include_str!(
            "../../../roundtable/tests/fixtures/blob-format.json"
        ))
        .unwrap()
    }

    #[test]
    fn blob_format_preserves_frozen_native_bytes_and_reference_serialization() {
        let vectors = fixture();
        for v in vectors["vectors"].as_array().unwrap() {
            let wire = v["kind_byte"].as_u64().unwrap() as u8;
            if v["tally"].as_bool().unwrap() && !cfg!(feature = "experimental-tally") {
                assert_eq!(Kind::decode(wire), None);
                continue;
            }
            let kind = Kind::decode(wire).unwrap();
            assert_eq!(kind.limit(), v["limit"].as_u64().unwrap() as usize);
            let expected: BlobRef = serde_json::from_value(v["reference"].clone()).unwrap();
            let bytes = Vec::<u8>::from_hex(v["bytes"].as_str().unwrap()).unwrap();
            let body = Vec::<u8>::from_hex(v["body"].as_str().unwrap()).unwrap();
            let (reference, encoded) =
                encode(expected.history, expected.execution, kind, &body).unwrap();
            assert_eq!(reference, expected);
            assert_eq!(serde_json::to_value(&reference).unwrap(), v["reference"]);
            assert_eq!(encoded, bytes);
            assert_eq!(verify(expected.history, &expected, &bytes), Ok(()));
        }
        // The kind namespace is closed, including the unused range before Tally.
        for wire in 0..=u8::MAX {
            let supported = vectors["vectors"].as_array().unwrap().iter().any(|v| {
                v["kind_byte"].as_u64() == Some(u64::from(wire))
                    && (!v["tally"].as_bool().unwrap() || cfg!(feature = "experimental-tally"))
            });
            assert_eq!(Kind::decode(wire).is_some(), supported);
        }
    }

    #[test]
    fn expected_blob_checks_current_bytes_and_complete_reference() {
        let history = [1; 32];
        let execution = [2; 32];
        let body = b"original dependency bytes";
        let (reference, bytes) = encode(history, execution, Kind::Request, body).unwrap();
        let expected = ExpectedBlob::new(history, execution, Kind::Request, body).unwrap();
        assert_eq!(expected.reference(), &reference);
        assert_eq!(expected.verify_current(history, &reference, &bytes), Ok(()));
        for i in 0..bytes.len() {
            let mut changed = bytes.clone();
            changed[i] ^= 1;
            assert_eq!(
                expected.verify_current(history, &reference, &changed),
                Err(Error::Binding)
            );
            assert_eq!(
                expected.verify_current(history, &reference, &bytes[..i]),
                Err(Error::Binding)
            );
        }
        let mut appended = bytes.clone();
        appended.push(0);
        assert!(expected
            .verify_current(history, &reference, &appended)
            .is_err());
        // Each replacement authenticates under its own valid reference. None
        // can stand in for the original bytes, history, execution or kind.
        for (other, encoded) in [
            encode([3; 32], execution, Kind::Request, body).unwrap(),
            encode(history, [4; 32], Kind::Request, body).unwrap(),
            encode(history, execution, Kind::Result, body).unwrap(),
            encode(
                history,
                execution,
                Kind::Request,
                b"changed dependency bytes",
            )
            .unwrap(),
        ] {
            verify(other.history, &other, &encoded).unwrap();
            assert!(expected
                .verify_current(other.history, &other, &encoded)
                .is_err());
        }
        assert!(expected
            .verify_current([5; 32], &reference, &bytes)
            .is_err());
        let mut other = reference.clone();
        other.digest[0] ^= 1;
        assert!(expected.verify_current(history, &other, &bytes).is_err());
        other = reference.clone();
        other.length += 1;
        assert!(expected.verify_current(history, &other, &bytes).is_err());
        assert!(ExpectedBlob::new(history, [0; 32], Kind::Request, body).is_err());
        assert!(ExpectedBlob::new(
            history,
            execution,
            Kind::Result,
            &vec![0; Kind::Result.limit() - HEADER + 1]
        )
        .is_err());
    }

    #[test]
    fn blob_format_refuses_corrupt_bytes_truncation_and_wrong_binding() {
        let v = &fixture()["vectors"][0];
        let expected: BlobRef = serde_json::from_value(v["reference"].clone()).unwrap();
        let bytes = Vec::<u8>::from_hex(v["bytes"].as_str().unwrap()).unwrap();
        for i in 0..bytes.len() {
            let mut corrupted = bytes.clone();
            corrupted[i] ^= 1;
            assert_eq!(
                verify(expected.history, &expected, &corrupted),
                Err(Error::Binding)
            );
            assert_eq!(
                verify(expected.history, &expected, &bytes[..i]),
                Err(Error::Binding)
            );
        }
        let mut wrong = expected.clone();
        wrong.execution[0] ^= 1;
        assert_eq!(
            verify(expected.history, &wrong, &bytes),
            Err(Error::Binding)
        );
        let mut wrong = expected.clone();
        wrong.kind = Kind::Result;
        assert_eq!(
            verify(expected.history, &wrong, &bytes),
            Err(Error::Binding)
        );
        let mut wrong = expected.clone();
        wrong.digest[0] ^= 1;
        assert_eq!(
            verify(expected.history, &wrong, &bytes),
            Err(Error::Binding)
        );
        assert_eq!(verify([9; 32], &expected, &bytes), Err(Error::Binding));
        assert_eq!(
            encode(expected.history, [0; 32], Kind::Request, b"x"),
            Err(Error::Capacity)
        );
    }
}
