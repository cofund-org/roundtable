//! Immutable FROST ceremony stages and policy claims in journal subfamilies 32/33.
use crate::store::proposal_journal::Record as Journal;
use crate::store::{
    orderings::{Ledger, LedgerError},
    signing_blobs::{BlobRef, Kind},
};
use bitcoin::hashes::{sha256, Hash};
use std::collections::{BTreeMap, BTreeSet};
pub(crate) const FINAL_APPROVAL: u8 = 6;
pub(crate) const BACKUP_VERIFIED: u8 = 7;
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Record {
    pub setup: [u8; 32],
    pub seat: u8,
    pub phase: u8,
    pub artifact: BlobRef,
}

/// Immutable FROST policy registration, distinct from legacy alias claims.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct RegistryClaim {
    pub script: [u8; 32],
    pub policy: [u8; 32],
    pub wallet: [u8; 32],
    pub history: [u8; 32],
}
#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Index {
    #[serde(with = "crate::store::checkpoint_codec::map")]
    pub registry: BTreeMap<[u8; 32], RegistryClaim>,
    #[serde(with = "crate::store::checkpoint_codec::map")]
    pub stages: BTreeMap<([u8; 32], u8, u8), BlobRef>,
}
pub(crate) fn owner(setup: [u8; 32], seat: u8, phase: u8) -> [u8; 32] {
    let mut b = b"Roundtable/FrostFormationStage/v1".to_vec();
    b.extend(setup);
    b.extend([seat, phase]);
    sha256::Hash::hash(&b).to_byte_array()
}
impl Index {
    pub fn register(&mut self, claim: &RegistryClaim) -> Option<()> {
        if self
            .registry
            .get(&claim.script)
            .is_some_and(|old| old != claim)
        {
            return None;
        }
        self.registry.insert(claim.script, claim.clone());
        Some(())
    }
    pub fn owners(&self) -> BTreeSet<[u8; 32]> {
        self.stages.values().map(|r| r.execution).collect()
    }
    pub fn absorb(&mut self, r: &Record) -> Option<()> {
        let key = (r.setup, r.seat, r.phase);
        if r.seat >= 5
            || r.phase > 8
            || r.artifact.execution != owner(r.setup, r.seat, r.phase)
            || r.artifact.kind != Kind::FormationStage
            || r.artifact.length as usize > Kind::FormationStage.limit()
            || self.stages.contains_key(&key)
        {
            return None;
        }
        self.stages.insert(key, r.artifact.clone());
        Some(())
    }
}
impl Ledger {
    pub(crate) fn frost_wallet_policy(
        &self,
        script: [u8; 32],
    ) -> Result<Option<RegistryClaim>, LedgerError> {
        self.with_journal_index(|i| Ok(i.frost_formation.registry.get(&script).cloned()))
    }
    pub(crate) fn claim_frost_wallet_policy(
        &mut self,
        claim: RegistryClaim,
    ) -> Result<(), LedgerError> {
        if let Some(old) = self.frost_wallet_policy(claim.script)? {
            return if old == claim {
                Ok(())
            } else {
                Err(LedgerError::ContextMismatch)
            };
        }
        let record = Journal::FrostWalletPolicy(claim);
        self.reserve_journal_records(&[record.clone()])?;
        if self
            .append_journal_payload(&record.encode().ok_or(LedgerError::Capacity)?)
            .is_err()
        {
            self.require_reopen();
            return Err(LedgerError::ReopenRequired);
        }
        Ok(())
    }
    pub(crate) fn frost_formation_load(
        &self,
        setup: [u8; 32],
        seat: u8,
        phase: u8,
    ) -> Result<Option<Vec<u8>>, LedgerError> {
        let r = self.with_journal_index(|i| {
            Ok(i.frost_formation.stages.get(&(setup, seat, phase)).cloned())
        })?;
        r.map(|r| self.signing_blobs(false)?.read(&r)).transpose()
    }
    pub(crate) fn frost_formation_save(
        &mut self,
        setup: [u8; 32],
        seat: u8,
        phase: u8,
        bytes: &[u8],
    ) -> Result<(), LedgerError> {
        if let Some(old) = self.frost_formation_load(setup, seat, phase)? {
            return if old == bytes {
                Ok(())
            } else {
                Err(LedgerError::ContextMismatch)
            };
        }
        let blobs = self.signing_blobs(true)?;
        let (artifact, body) =
            blobs.encode(owner(setup, seat, phase), Kind::FormationStage, bytes)?;
        blobs.install(&artifact, &body)?;
        let record = Journal::FrostFormation(Record {
            setup,
            seat,
            phase,
            artifact,
        });
        self.reserve_journal_records(&[record.clone()])?;
        if self
            .append_journal_payload(&record.encode().ok_or(LedgerError::Capacity)?)
            .is_err()
        {
            self.require_reopen();
            return Err(LedgerError::ReopenRequired);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::proposal_journal::Record as Journal;

    #[test]
    fn frost_registry_fixed_codec_rejects_aliases_and_unknown_framing() {
        let claim = RegistryClaim {
            script: [1; 32],
            policy: [2; 32],
            wallet: [3; 32],
            history: [4; 32],
        };
        let record = Journal::FrostWalletPolicy(claim.clone());
        let bytes = record.encode().unwrap();
        assert_eq!(bytes.len(), 131);
        assert_eq!(&bytes[..3], &[15, 1, 33]);
        assert_eq!(Journal::decode(&bytes), Some(record));
        assert!(Journal::decode(&bytes[..130]).is_none());
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(Journal::decode(&trailing).is_none());
        let mut unknown = bytes;
        unknown[1] = 2;
        assert!(Journal::decode(&unknown).is_none());
        let mut index = Index::default();
        assert_eq!(index.register(&claim), Some(()));
        assert_eq!(index.register(&claim), Some(()));
        for field in 0..3 {
            let mut conflicting = claim.clone();
            match field {
                0 => conflicting.policy[0] ^= 1,
                1 => conflicting.wallet[0] ^= 1,
                _ => conflicting.history[0] ^= 1,
            }
            assert_eq!(index.register(&conflicting), None);
            assert_eq!(index.registry.get(&claim.script), Some(&claim));
        }
    }
}
