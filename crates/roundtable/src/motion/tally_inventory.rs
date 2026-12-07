//! Native authentication for the shared advisory inventory. No custody or
//! live signing authority moves into its portable values.
use super::{
    tally_codec::{Error, Id},
    tally_policy::Policy,
};
use crate::{
    crypto::stream::StreamKey,
    envelope::{open, payload::Payload},
    socket::event::MAX_EVENT_BYTES,
};
use bitcoin::{hashes::Hash, Txid};
use roundtable_core::motion::tally_inventory as shared;
pub(crate) use shared::MAX_STATE;

#[cfg(test)]
thread_local! {
    static DECODES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static HEAD_OPENS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
#[cfg(test)]
pub(crate) fn test_decodes() -> usize {
    DECODES.with(std::cell::Cell::get)
}

#[cfg(test)]
pub(crate) fn test_head_opens() -> usize {
    HEAD_OPENS.with(std::cell::Cell::get)
}

#[derive(Clone)]
pub(crate) struct Head(shared::Head);
impl Head {
    /// Accept an original owner seal. Forwarding does not add private authority.
    pub(crate) fn open(
        seal: &[u8],
        stream: &StreamKey,
        policy: &Policy,
        owner: u8,
    ) -> Result<Self, Error> {
        #[cfg(test)]
        HEAD_OPENS.with(|count| count.set(count.get() + 1));
        if seal.len() > MAX_EVENT_BYTES {
            return Err(Error::Bounds);
        }
        let opened = open::open_seal(stream, &policy.wallet, seal).map_err(|_| Error::Proof)?;
        let Payload::FixedSigning {
            wallet_id,
            unsigned_txid,
            body,
        } = &opened.payload
        else {
            return Err(Error::Binding);
        };
        let checkpoint =
            super::sign_protocol::decode_checkpoint(body).map_err(|_| Error::Encoding)?;
        checkpoint.validate_for(policy, owner)?;
        if *wallet_id != policy.wallet
            || *unsigned_txid != Txid::all_zeros()
            || opened.author.serialize() != checkpoint.owner
            || opened.sealed_at != u64::from(checkpoint.timestamp)
        {
            return Err(Error::Binding);
        }
        shared::Head::from_authenticated(checkpoint, seal.to_vec()).map(Self)
    }
    pub(crate) fn logical(&self) -> &shared::Head {
        &self.0
    }
}
impl std::ops::Deref for Head {
    type Target = shared::Head;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[derive(Clone, Default)]
pub(crate) struct Inventory(shared::Inventory);
impl Inventory {
    pub(crate) fn retained_headers(&self) -> impl Iterator<Item = Id> + '_ {
        self.0.retained_headers()
    }
    pub(crate) fn restricted_by(&self, heads: &[Head]) -> Result<Self, Error> {
        self.0
            .restricted_by(&heads.iter().map(|h| h.0.clone()).collect::<Vec<_>>())
            .map(Self)
    }
    pub(crate) fn observe_head(&mut self, head: Head) -> Result<bool, Error> {
        self.0.observe_head(head.0)
    }
    pub(crate) fn decode(
        bytes: &[u8],
        stream: &StreamKey,
        policy: &Policy,
        owner: u8,
        proposer: u8,
    ) -> Result<Self, Error> {
        #[cfg(test)]
        DECODES.with(|count| count.set(count.get() + 1));
        shared::Inventory::decode(bytes, policy, owner, proposer, |seal| {
            Head::open(seal, stream, policy, owner).map(|h| h.0)
        })
        .map(Self)
    }
}
impl std::ops::Deref for Inventory {
    type Target = shared::Inventory;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl std::ops::DerefMut for Inventory {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}
