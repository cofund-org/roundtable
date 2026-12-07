//! Canonical format bounds, shared with the native format/admission adapters.
pub use crate::transport::limits::MAX_EVENT_BYTES;
/// Maximum payload in the existing protected-journal record format.
pub const MAX_JOURNAL_PAYLOAD_BYTES: usize = 4_096;
/// Maximum authenticated payment memo, unchanged from the current wire format.
pub const MAX_MEMO_BYTES: usize = 256;
/// Maximum origin attestation, unchanged from the current lifecycle format.
pub const MAX_ORIGIN_STAMP_BYTES: usize = 166;
