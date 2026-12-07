//! Process relay transport with independent logical owners. Endpoint actors
//! never receive signing keys or enter wallet/SQLite locks.

mod application_probe;
mod control_probe;
mod liveness;
pub use liveness::{KeepaliveProfile, LivenessSnapshot, ProbeStatus};
mod memory;
pub mod permit;
pub(crate) mod policy;
mod registry;
pub(crate) mod rt;
mod service;
pub use registry::{ProcessPhase, ProcessStatus};
mod ack;
mod authentication;
mod subscriptions;
mod wake;
pub use authentication::AuthRequest;
pub use wake::WakeRegistration;
pub(crate) mod link;

pub use memory::{Envelope, MemoryCredit, PageState};
pub use permit::{Authority, WriteClass, WritePermit, WriteState};
pub use service::{ScopePort, SharedRelayHub, WriteTicket};

/// Sharing key derived only from an already accepted connection target.
/// Aliases retain their original signed route slots outside this key.
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd)]
pub struct EndpointKey {
    tls: bool,
    host: String,
    port: u16,
    target: String,
}
impl std::fmt::Debug for EndpointKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("EndpointKey([redacted])")
    }
}
impl EndpointKey {
    /// Validate the URL and derive its physical sharing identity.
    pub fn parse(url: &str) -> Result<Self, HubError> {
        let target =
            crate::websocket::RelayConnectTarget::parse(url).map_err(|_| HubError::Configuration)?;
        Ok(Self {
            tls: target.tls_policy() == crate::websocket::RelayTlsPolicy::WebPkiTls,
            host: target.host().to_owned(),
            port: target.port(),
            target: target.request_target().to_owned(),
        })
    }
}

/// Closed errors distinguish local admission and cancellation from an outage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HubError {
    /// The endpoint is outside the configured transport profile.
    Configuration,
    /// Local capacity is temporarily occupied; no network attempt occurred.
    Deferred,
    /// This owner no longer has execution authority.
    Revoked,
    /// The physical generation ended.
    Closed,
    /// An absolute transport deadline expired.
    Timeout,
    /// Framing or protocol validation failed.
    Protocol,
    /// The request can never fit its supported resource bounds.
    Capacity,
    /// A bounded transport operation failed.
    Io,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_transport_equivalent_aliases_share() {
        assert_eq!(
            EndpointKey::parse("wss://relay.example").unwrap(),
            EndpointKey::parse("wss://relay.example:443/").unwrap()
        );
        assert_ne!(
            EndpointKey::parse("wss://relay.example/a").unwrap(),
            EndpointKey::parse("wss://relay.example/a?x=1").unwrap()
        );
        assert_ne!(
            EndpointKey::parse("wss://relay.example").unwrap(),
            EndpointKey::parse("wss://other.example").unwrap()
        );
        assert_eq!(
            EndpointKey::parse("ws://relay.example"),
            Err(HubError::Configuration)
        );
    }
}

#[cfg(test)]
mod adversarial_tests;

#[cfg(test)]
mod endpoint_workload_tests;

#[cfg(test)]
mod control_service_tests;

#[cfg(test)]
mod subscription_progress_tests;

#[cfg(test)]
mod application_service_tests;
