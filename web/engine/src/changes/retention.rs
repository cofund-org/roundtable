//! Owned existing-format immutable scan evidence. This is a storage request,
//! never chain evidence, a wallet update, or a recovered operation receipt.
use super::*;

/// Existing native held-row limits, shared with prospective host adapters.
pub const MAX_METADATA_BYTES: usize = 32768;
/// Maximum existing encoded transaction-vector size, including its count.
pub const MAX_TRANSACTION_BYTES: usize = 8 * 1024 * 1024;
/// Existing native per-wallet held-row capacity; never evict on overflow.
pub const MAX_HELD_ROWS: i64 = 8;
/// Existing aggregate transaction-byte limit across held rows.
pub const MAX_HELD_TOTAL_BYTES: i64 = 16 * 1024 * 1024;

/// Invalid immutable retention request; no storage has been invoked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetentionError {
    /// The existing row format's byte limits were exceeded.
    Size,
    /// Invalid wallet revision.
    Revision(Error),
}

/// One immutable held-row request. Exact row bytes and their legacy content ID
/// are retained alongside the canonical request commitment. No clone/retry API.
pub struct Retention {
    request: Commit,
    id: [u8; 32],
    metadata: String,
    transactions: Vec<u8>,
}
impl Retention {
    /// The native encoder has already validated transactions and metadata.
    /// Keep those existing bytes unchanged; the host checks the actual revision
    /// and any existing row atomically, and reports real transaction completion.
    pub fn new(
        expected: i64,
        metadata: String,
        transactions: Vec<u8>,
    ) -> Result<Self, RetentionError> {
        if metadata.len() > MAX_METADATA_BYTES
            || !(4..=MAX_TRANSACTION_BYTES).contains(&transactions.len())
        {
            return Err(RetentionError::Size);
        }
        let mut content = sha256::Hash::engine();
        content.input(metadata.as_bytes());
        content.input(&transactions);
        let id = sha256::Hash::from_engine(content).to_byte_array();
        let mut binding = Encoder::new();
        binding.bytes(b"MDK/WalletRetention/v1");
        binding.bytes(metadata.as_bytes());
        binding.bytes(&transactions);
        let request =
            Commit::new(expected, None, &binding.finish()).map_err(RetentionError::Revision)?;
        Ok(Self {
            request,
            id,
            metadata,
            transactions,
        })
    }
    /// Exact metadata-only request; does not advance the graph revision.
    pub fn request(&self) -> &Commit {
        &self.request
    }
    /// Existing SHA256(metadata || transactions) row key; not a durable receipt.
    pub fn id(&self) -> [u8; 32] {
        self.id
    }
    /// Exact existing UTF-8 row bytes, including advisory metadata only.
    pub fn metadata(&self) -> &str {
        &self.metadata
    }
    /// Exact existing transaction-vector bytes, with no spend/chain authority.
    pub fn transactions(&self) -> &[u8] {
        &self.transactions
    }
}
