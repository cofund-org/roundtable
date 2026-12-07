//! Host-protected nonce counters and immutable proposer publication bindings.
//!
//! Each platform keeps one number per stream where the app's data can't reach
//! it: Android Keystore aliases, the Apple Keychain, and a development stand-in
//! on desktop. The core decides when to read, move or remove a marker; the host
//! only stores it. Proposer publication bindings retain the full verified
//! manifest digest and are never removed by nonce-counter cleanup.
use roundtable::table::nonce_marker::{self, MarkerError, MarkerKey, NonceMarker};
use std::sync::Arc;

/// Why the host's marker store could not answer.
#[derive(Debug, thiserror::Error)]
pub enum BrowserNonceMarkerError {
    /// The operation could not be confirmed. A failed write may have taken effect.
    #[error("nonce marker store unavailable")]
    Unavailable,
    /// The call would lower a marker or claim a range whose start is no longer current.
    #[error("nonce marker claim refused")]
    Refused,
}

/// One number per nonce stream, kept outside the app's data. `history` (32
/// bytes) and `stream` (16 bytes) arrive as lowercase hex and together name
/// the marker.
///
/// Every write returns a receipt naming what the host now holds, and the core
/// accepts only an exact receipt. A callback that failed without reporting an
/// error, such as a JVM `Error` escaping the Kotlin wrapper, returns an empty
/// default instead, which never matches, so the write reads as unconfirmed.

pub trait BrowserNonceMarker: Send + Sync {
    /// Store exactly one nonzero 32-byte lowercase-hex manifest per scope,
    /// atomically across processes. Repeating it succeeds; changing it is
    /// Refused. Keep it outside wallet restores, including after counter removal.
    /// Returns the manifest now bound, which must be `manifest`.
    fn bind_proposal(
        &self,
        history: String,
        stream: String,
        manifest: String,
    ) -> Result<String, BrowserNonceMarkerError>;
    /// Stable nonzero 32-byte lowercase-hex binding for this history on this host.
    /// The root is created atomically in the marker backend and never copied
    /// with a table. It must be independent of core-provided nonce randomness.
    fn installation_binding(&self, history: String) -> Result<String, BrowserNonceMarkerError>;
    /// The stored value, if any.
    fn read(&self, history: String, stream: String)
        -> Result<Option<u64>, BrowserNonceMarkerError>;
    /// Store `value` durably before returning. Refuse to lower a marker; the
    /// same value again succeeds. Returns the stored value in decimal, which
    /// must be `value`.
    fn advance(
        &self,
        history: String,
        stream: String,
        value: u64,
    ) -> Result<String, BrowserNonceMarkerError>;
    /// Compare and advance as one durable operation across all callers and
    /// processes. Refuse if the stored value is not exactly `expected`.
    /// Returns the stored value in decimal, which must be `value`.
    fn consume(
        &self,
        history: String,
        stream: String,
        expected: u64,
        value: u64,
    ) -> Result<String, BrowserNonceMarkerError>;
    /// Forget the marker. Forgetting a missing one succeeds. Returns `stream`
    /// once nothing is stored for it.
    fn remove(&self, history: String, stream: String) -> Result<String, BrowserNonceMarkerError>;
}

struct HostMarker(Box<dyn BrowserNonceMarker>);

fn error(error: BrowserNonceMarkerError) -> MarkerError {
    match error {
        BrowserNonceMarkerError::Unavailable => MarkerError::Unavailable,
        BrowserNonceMarkerError::Refused => MarkerError::Refused,
    }
}

/// A write counts only with the exact receipt; anything else is unconfirmed.
fn receipt(
    result: Result<String, BrowserNonceMarkerError>,
    expected: &str,
) -> Result<(), MarkerError> {
    if result.map_err(error)? == expected {
        Ok(())
    } else {
        Err(MarkerError::Unavailable)
    }
}

impl NonceMarker for HostMarker {
    fn bind_proposal(&self, key: MarkerKey, manifest: [u8; 32]) -> Result<(), MarkerError> {
        if manifest == [0; 32] {
            return Err(MarkerError::Refused);
        }
        let manifest = super::hex(&manifest);
        receipt(
            self.0.bind_proposal(
                super::hex(&key.history),
                super::hex(&key.stream),
                manifest.clone(),
            ),
            &manifest,
        )
    }
    fn installation_binding(&self, history: [u8; 32]) -> Result<[u8; 32], MarkerError> {
        let value = self
            .0
            .installation_binding(super::hex(&history))
            .map_err(error)?;
        if value.len() != 64
            || !value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(MarkerError::Unavailable);
        }
        let mut binding = [0; 32];
        for (index, byte) in binding.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
                .map_err(|_| MarkerError::Unavailable)?;
        }
        if binding == [0; 32] {
            return Err(MarkerError::Unavailable);
        }
        Ok(binding)
    }
    fn read(&self, key: MarkerKey) -> Result<Option<u64>, MarkerError> {
        self.0
            .read(super::hex(&key.history), super::hex(&key.stream))
            .map_err(error)
    }
    fn advance(&self, key: MarkerKey, value: u64) -> Result<(), MarkerError> {
        receipt(
            self.0
                .advance(super::hex(&key.history), super::hex(&key.stream), value),
            &value.to_string(),
        )
    }
    fn remove(&self, key: MarkerKey) -> Result<(), MarkerError> {
        let stream = super::hex(&key.stream);
        receipt(
            self.0.remove(super::hex(&key.history), stream.clone()),
            &stream,
        )
    }
    fn consume(&self, key: MarkerKey, expected: u64, value: u64) -> Result<(), MarkerError> {
        receipt(
            self.0.consume(
                super::hex(&key.history),
                super::hex(&key.stream),
                expected,
                value,
            ),
            &value.to_string(),
        )
    }
}

/// Install this process's marker store. Every host calls it once at startup,
/// before any table opens; nonce streams refuse to open or spend without it.

pub fn browser_table_install_nonce_marker(marker: Box<dyn BrowserNonceMarker>) {
    nonce_marker::install(Arc::new(HostMarker(marker)));
}
