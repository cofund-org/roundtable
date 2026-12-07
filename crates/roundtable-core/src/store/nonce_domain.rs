//! Durable nonce-domain references and their one-way journal index.
//! Cryptographic material and its derivation live outside the storage layer.
use super::blob_format::{BlobRef, Kind, HEADER};
use crate::motion::tally_codec::Id;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const MAX_DOMAINS: usize = 8;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub scope: Id,
    pub domain: Id,
    /// Authenticated ciphertext, never a raw domain secret or a live permit.
    pub sealed: BlobRef,
}
impl Record {
    fn valid(&self) -> bool {
        self.scope != [0; 32]
            && self.domain != [0; 32]
            && self.sealed.kind == Kind::NonceDomain
            && self.sealed.execution == self.domain
            && self.sealed.history != [0; 32]
            && self.sealed.digest != [0; 32]
            && (HEADER as u32..=Kind::NonceDomain.limit() as u32).contains(&self.sealed.length)
    }
}
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Index {
    #[serde(with = "crate::store::checkpoint_codec::map")]
    pub domains: BTreeMap<Id, Record>,
}
impl Index {
    pub fn valid(&self) -> bool {
        let mut seen = std::collections::BTreeSet::new();
        self.domains.len() <= MAX_DOMAINS
            && self.domains.iter().all(|(scope, record)| {
                *scope == record.scope && record.valid() && seen.insert(record.domain)
            })
    }
    pub fn absorb(&mut self, record: &Record) -> Option<()> {
        if !self.valid()
            || !record.valid()
            || self.domains.len() >= MAX_DOMAINS
            || self.domains.contains_key(&record.scope)
            || self.domains.values().any(|r| r.domain == record.domain)
        {
            return None;
        }
        self.domains.insert(record.scope, record.clone());
        Some(())
    }
}
