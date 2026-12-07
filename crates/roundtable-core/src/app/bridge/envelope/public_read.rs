//! Public wallet reads only. Native actions, validation and lifetime remain authoritative.
use crate::app::local::{Action, ProposalQuery};
use serde::{Deserialize, Serialize};
#[cfg(test)]
mod tests;
#[derive(Serialize, Deserialize)]
#[serde(remote = "Action", deny_unknown_fields)]
pub(super) enum PublicAction {
    #[serde(skip)]
    ApproveFormation {
        candidate_id: String,
    },
    #[serde(skip)]
    RejectFormation,
    #[serde(skip)]
    RetryFormation,
    #[serde(skip)]
    ResumeDelivery,
    #[serde(skip)]
    Republish {
        txid: String,
    },
    #[serde(skip)]
    CheckSavedSignatures {
        txid: String,
    },
    #[serde(skip)]
    Hide {
        txid: String,
    },
    #[serde(skip)]
    Restore {
        txid: String,
    },
    #[serde(skip)]
    AcknowledgeClosures {
        high_water: u64,
    },
    #[serde(skip)]
    Snapshot,
    #[serde(skip)]
    RefreshExecution,
    #[serde(skip)]
    SoftwareCustodyWords,
    PublicDescriptors,
    PublicAgreement,
    InvitationDiagnostics,
    #[serde(skip)]
    OpenProposal {
        txid: String,
    },
    #[serde(skip)]
    QueryProposals {
        query: ProposalQuery,
    },
    #[serde(skip)]
    ProjectScreen {
        selected_txid: Option<String>,
    },

    #[serde(skip)]
    StopPaymentWork {
        txid: String,
    },
    #[serde(skip)]
    DiscardPreparation {
        txid: String,
        incarnation: u64,
    },
}

/// Detached public observations, not installation, signing or backup authority.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum PublicReadResult {
    Descriptors {
        external_descriptor: String,
        external_checksum: String,
        internal_descriptor: String,
        internal_checksum: String,
    },
    Agreement {
        #[serde(with = "agreement_bytes")]
        bytes: Option<Vec<u8>>,
    },
    Diagnostics {
        diagnostics: super::InvitationDiagnostics,
    },
}
impl PublicReadResult {
    pub(super) fn matches(&self, action: &Action) -> bool {
        matches!(
            (action, self),
            (Action::PublicDescriptors, Self::Descriptors { .. })
                | (Action::PublicAgreement, Self::Agreement { .. })
                | (Action::InvitationDiagnostics, Self::Diagnostics { .. })
        )
    }
}
pub(super) fn accepts(action: &Action) -> bool {
    matches!(
        action,
        Action::PublicDescriptors | Action::PublicAgreement | Action::InvitationDiagnostics
    )
}
/// The existing negotiation decoder accepts at most 64 KiB. Framing does not
/// validate an agreement: the original public archive verifier still must do so.
pub const MAX_AGREEMENT_BYTES: usize = 65536;
const CHUNK_BYTES: usize = 2048;
mod agreement_bytes {
    use super::*;
    use serde::{de, ser::SerializeSeq, Deserializer, Serializer};
    struct Chunks<'a>(&'a [u8]);
    impl Serialize for Chunks<'_> {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            if self.0.len() > MAX_AGREEMENT_BYTES {
                return Err(serde::ser::Error::custom("agreement byte bound"));
            }
            let mut seq = s.serialize_seq(Some(self.0.len().div_ceil(CHUNK_BYTES)))?;
            const HEX: &[u8; 16] = b"0123456789abcdef";
            for chunk in self.0.chunks(CHUNK_BYTES) {
                let mut value = String::with_capacity(chunk.len() * 2);
                for byte in chunk {
                    value.push(HEX[(byte >> 4) as usize] as char);
                    value.push(HEX[(byte & 15) as usize] as char);
                }
                seq.serialize_element(&value)?;
            }
            seq.end()
        }
    }
    pub fn serialize<S: Serializer>(value: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match value {
            None => s.serialize_none(),
            Some(bytes) => s.serialize_some(&Chunks(bytes)),
        }
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        let Some(chunks) = Option::<Vec<String>>::deserialize(d)? else {
            return Ok(None);
        };
        if chunks.len() > MAX_AGREEMENT_BYTES / CHUNK_BYTES {
            return Err(de::Error::custom("agreement chunk bound"));
        }
        let mut bytes = Vec::new();
        for (i, chunk) in chunks.iter().enumerate() {
            if chunk.is_empty()
                || chunk.len() > 2 * CHUNK_BYTES
                || chunk.len() % 2 != 0
                || (i + 1 < chunks.len() && chunk.len() != 2 * CHUNK_BYTES)
                || !chunk
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(de::Error::custom("noncanonical agreement chunks"));
            }
            fn nibble(b: u8) -> u8 {
                if b <= b'9' {
                    b - b'0'
                } else {
                    b - b'a' + 10
                }
            }
            bytes.extend(
                chunk
                    .as_bytes()
                    .chunks_exact(2)
                    .map(|p| nibble(p[0]) * 16 + nibble(p[1])),
            );
        }
        Ok(Some(bytes))
    }
}
