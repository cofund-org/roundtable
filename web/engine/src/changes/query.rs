//! Owned, bounded descriptions for wallet reads. Host adapters pair these
//! with the exact requested computation; the digest does not verify its output.
use super::Encoder;

/// Invalid read description; it cannot be dispatched.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// A graph revision must be a nonnegative SQLite integer.
    InvalidRevision,
    /// A gap/batch parameter is zero or exceeds its fixed-width domain.
    InvalidParameter,
}

/// Versioned request commitment and optional exact graph revision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Query {
    digest: [u8; 32],
    expected: Option<u64>,
}
impl Query {
    fn new(kind: u64, expected: Option<i64>, args: &[u64]) -> Result<Self, Error> {
        let expected = expected
            .map(|v| u64::try_from(v).map_err(|_| Error::InvalidRevision))
            .transpose()?;
        let mut out = Encoder::new();
        out.bytes(b"MDK/WalletRead/v1");
        out.u64(kind);
        out.option(expected, |out, value| out.u64(value));
        for value in args {
            out.u64(*value);
        }
        Ok(Self {
            digest: out.finish(),
            expected,
        })
    }
    /// Load one bounded scan candidate; `None` selects incremental acquisition.
    pub fn scan(full_gap: Option<u32>, batch_size: usize) -> Result<Self, Error> {
        if full_gap == Some(0) || batch_size == 0 || batch_size > u32::MAX as usize {
            return Err(Error::InvalidParameter);
        }
        Self::new(
            0,
            None,
            &[
                u64::from(full_gap.is_some()),
                full_gap.unwrap_or(0) as u64,
                batch_size as u64,
            ],
        )
    }
    /// Read coverage for this gap, optionally against a preceding completion.
    pub fn coverage(stop_gap: u32, expected: Option<i64>) -> Result<Self, Error> {
        if stop_gap == 0 {
            return Err(Error::InvalidParameter);
        }
        Self::new(1, expected, &[stop_gap as u64])
    }
    /// Capture a wallet view, optionally at an exact observed graph revision.
    pub fn snapshot(expected: Option<i64>) -> Result<Self, Error> {
        Self::new(2, expected, &[])
    }
    /// Load/build one candidate from the latest committed wallet. The host
    /// supplies canonical commitments to the full payment request and its
    /// captured input-selection evidence; these are not permission to mutate.
    pub fn preparation(request: [u8; 32], selection: [u8; 32]) -> Self {
        let mut out = Encoder::new();
        out.bytes(b"MDK/WalletRead/v1");
        out.u64(3);
        out.option(None::<u64>, |out, value| out.u64(value));
        out.bytes(&request);
        out.bytes(&selection);
        Self {
            digest: out.finish(),
            expected: None,
        }
    }
    /// Canonical query commitment, not result evidence or live authority.
    pub fn digest(self) -> [u8; 32] {
        self.digest
    }
    /// Required graph revision, if supplied by the caller.
    pub fn expected_revision(self) -> Option<u64> {
        self.expected
    }
}
