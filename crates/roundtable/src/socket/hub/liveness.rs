//! Diagnostic facts only; never a source of nonce/history/signing readiness.
use crate::clock::Instant;

/// Immutable I/O liveness selection for one hub and its generations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeepaliveProfile {
    /// Native WebSocket Ping/Pong; the default build.
    NativeControl,
    /// Bounded Nostr REQ/EOSE/CLOSE, explicitly selected at build time.
    ApplicationProbe,
}
impl KeepaliveProfile {
    /// Stable diagnostic/build profile name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NativeControl => "native-control",
            Self::ApplicationProbe => "application-probe",
        }
    }
    /// Immutable build selection; never a runtime fallback after failure.
    /// Browser code can neither send nor see WebSocket pings, so the browser
    /// build always uses the application probe.
    pub const fn compiled() -> Self {
        if cfg!(any(
            feature = "application-keepalive",
            target_arch = "wasm32"
        )) {
            Self::ApplicationProbe
        } else {
            Self::NativeControl
        }
    }
}
/// Most recent probe outcome, separate from inbound traffic activity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProbeStatus {
    /// No probe in this physical generation.
    NeverProbed,
    /// The generation ended; no earlier positive result is current.
    Retired,
    /// A probe occupies transport resources and awaits its bounded response.
    Awaiting,
    /// Local slot, byte, queue or rate capacity did not permit the probe.
    DeferredCapacity,
    /// A matching native Pong followed actual flush.
    MatchedTransport,
    /// A matching application EOSE followed actual flush.
    MatchedApplication,
    /// The relay refused the application query.
    Refused,
}
/// Ephemeral diagnostics. These facts grant no history or signing authority.
#[derive(Clone, Copy, Debug)]
pub struct LivenessSnapshot {
    /// Selected liveness capability.
    pub profile: KeepaliveProfile,
    /// Last received transport message in this generation.
    pub last_activity: Option<Instant>,
    /// Probe result; traffic alone never promotes this value to matched.
    pub probe: ProbeStatus,
}
