#![deny(missing_docs)]
#![forbid(unsafe_code)]
//! Portable, owned wallet commit payloads. These identify requests, not durability.
//!
//! The host still binds its exact wallet/history, owner, operation and phase,
//! performs atomic revision CAS with metadata, and supplies completion evidence.
//! No database, clock, signer, serialization of live authority, or replay API is
//! present here. Construct on a bounded storage worker, not a controller turn.
use bdk_wallet::{chain, ChangeSet};
use bitcoin::{
    consensus::Encodable,
    hashes::{sha256, Hash, HashEngine},
};

pub mod opening;
pub mod query;
pub mod retention;

/// The native revision domain is nonnegative signed 64-bit SQLite integers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// A negative revision is not a valid committed wallet revision.
    InvalidRevision,
    /// A staged graph change cannot advance the revision any further.
    RevisionExhausted,
}

/// An immutable changeset and its versioned payload commitment. Deliberately
/// non-cloneable; a host may borrow the changeset for its single transaction.
pub struct Commit {
    staged: Option<ChangeSet>,
    expected: i64,
    resulting: i64,
    digest: [u8; 32],
}
impl Commit {
    /// Bind all changes plus the application's canonical metadata instructions.
    /// Metadata must include its schema, CAS preconditions and every intended
    /// write/delete. Its size and the changeset must already satisfy host limits.
    /// `None` preserves the graph revision, even when metadata changes.
    pub fn new(expected: i64, staged: Option<ChangeSet>, metadata: &[u8]) -> Result<Self, Error> {
        if expected < 0 {
            return Err(Error::InvalidRevision);
        }
        let resulting = if staged.is_some() {
            expected.checked_add(1).ok_or(Error::RevisionExhausted)?
        } else {
            expected
        };
        let mut encoded = Encoder::new();
        encoded.bytes(b"MDK/WalletCommit/v1");
        encoded.u64(expected as u64);
        encoded.u64(resulting as u64);
        encoded.option(staged.as_ref(), |out, changes| out.changes(changes));
        encoded.bytes(metadata);
        Ok(Self {
            staged,
            expected,
            resulting,
            digest: encoded.finish(),
        })
    }
    /// Expected revision checked by the atomic adapter.
    pub fn expected_revision(&self) -> i64 {
        self.expected
    }
    /// Resulting revision, unchanged for metadata-only transactions.
    pub fn resulting_revision(&self) -> i64 {
        self.resulting
    }
    /// Exact staged changes consumed by this request, if present.
    pub fn staged(&self) -> Option<&ChangeSet> {
        self.staged.as_ref()
    }
    /// Canonical request commitment, never proof that the write happened.
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }
}

// Version 1: fields in the order below; options have a one-byte discriminant,
// integers are BE, byte strings and collections have a BE u64 length. BTree
// collections use their typed ascending order. Bitcoin values use consensus
// encoding (including transaction witnesses), streamed into a SHA256 subdigest.
// Exhaustive destructuring makes new BDK fields require an encoding decision.
struct Encoder(sha256::HashEngine);
impl Encoder {
    fn new() -> Self {
        Self(sha256::Hash::engine())
    }
    fn finish(self) -> [u8; 32] {
        sha256::Hash::from_engine(self.0).to_byte_array()
    }
    fn byte(&mut self, value: u8) {
        self.0.input(&[value]);
    }
    fn u64(&mut self, value: u64) {
        self.0.input(&value.to_be_bytes());
    }
    fn u32(&mut self, value: u32) {
        self.0.input(&value.to_be_bytes());
    }
    fn bytes(&mut self, value: &[u8]) {
        self.u64(value.len() as u64);
        self.0.input(value);
    }
    fn option<T>(&mut self, value: Option<T>, f: impl FnOnce(&mut Self, T)) {
        match value {
            None => self.byte(0),
            Some(value) => {
                self.byte(1);
                f(self, value);
            }
        }
    }
    fn consensus(&mut self, value: &impl Encodable) {
        let mut engine = sha256::Hash::engine();
        value
            .consensus_encode(&mut engine)
            .expect("hash engine cannot fail");
        self.0
            .input(sha256::Hash::from_engine(engine).as_byte_array());
    }
    fn changes(&mut self, changes: &ChangeSet) {
        let ChangeSet {
            descriptor,
            change_descriptor,
            network,
            local_chain,
            tx_graph,
            indexer,
            locked_outpoints,
        } = changes;
        self.option(descriptor.as_ref(), |out, value| {
            out.bytes(value.to_string().as_bytes())
        });
        self.option(change_descriptor.as_ref(), |out, value| {
            out.bytes(value.to_string().as_bytes())
        });
        self.option(network.as_ref(), |out, value| {
            out.bytes(value.to_string().as_bytes())
        });
        let chain::local_chain::ChangeSet { blocks } = local_chain;
        self.u64(blocks.len() as u64);
        for (height, hash) in blocks {
            self.u32(*height);
            self.option(hash.as_ref(), |out, hash| out.consensus(hash));
        }
        let chain::tx_graph::ChangeSet {
            txs,
            txouts,
            anchors,
            first_seen,
            last_seen,
            last_evicted,
        } = tx_graph;
        self.u64(txs.len() as u64);
        for tx in txs {
            self.consensus(tx.as_ref());
        }
        self.u64(txouts.len() as u64);
        for (outpoint, txout) in txouts {
            self.consensus(outpoint);
            self.consensus(txout);
        }
        self.u64(anchors.len() as u64);
        for (anchor, txid) in anchors {
            let chain::ConfirmationBlockTime {
                block_id,
                confirmation_time,
            } = anchor;
            self.u32(block_id.height);
            self.consensus(&block_id.hash);
            self.u64(*confirmation_time);
            self.consensus(txid);
        }
        for timestamps in [first_seen, last_seen, last_evicted] {
            self.u64(timestamps.len() as u64);
            for (txid, timestamp) in timestamps {
                self.consensus(txid);
                self.u64(*timestamp);
            }
        }
        let chain::indexer::keychain_txout::ChangeSet {
            last_revealed,
            spk_cache,
        } = indexer;
        self.u64(last_revealed.len() as u64);
        for (descriptor, index) in last_revealed {
            self.bytes(descriptor.as_ref());
            self.u32(*index);
        }
        self.u64(spk_cache.len() as u64);
        for (descriptor, scripts) in spk_cache {
            self.bytes(descriptor.as_ref());
            self.u64(scripts.len() as u64);
            for (index, script) in scripts {
                self.u32(*index);
                self.bytes(script.as_bytes());
            }
        }
        let bdk_wallet::locked_outpoints::ChangeSet { outpoints } = locked_outpoints;
        self.u64(outpoints.len() as u64);
        for (outpoint, locked) in outpoints {
            self.consensus(outpoint);
            self.byte(u8::from(*locked));
        }
    }
}
