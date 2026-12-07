//! Relay URL admission, deadlines and entropy.
mod budget;
mod dial;
#[cfg(not(target_arch = "wasm32"))]
mod resolver;
pub use budget::{WireDeadline, MAX_EVENT_BYTES};
#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) use dial::MAX_CONNECTOR_RELAY_URL_BYTES;
pub use dial::{ConnectorEntropy, OsConnectorEntropy, RelayConnectTarget, RelayTlsPolicy};
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use resolver::BoundedDnsResolver;
