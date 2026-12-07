//! Checkpoint representation of the pinned policy. The live coordinator keeps
//! one policy per table. Negotiated single-policy snapshots retain their original layout.
use crate::motion::{
    tally_codec::{Error, Id},
    tally_policy::Policy,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Index {
    #[serde(with = "crate::store::checkpoint_codec::map")]
    policies: BTreeMap<Id, Vec<u8>>,
    pending: Option<()>,
}

impl Index {
    pub fn from_pinned(bytes: Option<&[u8]>) -> Result<Self, Error> {
        let mut index = Self::default();
        if let Some(bytes) = bytes {
            let id = Policy::decode(bytes)?.id()?;
            index.policies.insert(id, bytes.to_vec());
        }
        Ok(index)
    }
}
