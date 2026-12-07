//! Bounded connection observations. These are not persisted protocol authority.

// Bind the existing FFI names directly to shared Rust observation values.
pub use roundtable::app::observations::RelayConnectionState as BrowserTableRelayConnectionState;
pub use roundtable::app::observations::RelayDiagnostic as BrowserTableRelayDiagnostic;
pub use roundtable::app::observations::RelayDiagnosticGroup as BrowserTableRelayDiagnosticGroup;
pub use roundtable::app::observations::RelayFailure as BrowserTableRelayFailure;
pub use roundtable::app::observations::RelayFailureKind as BrowserTableRelayFailureKind;
pub use roundtable::app::observations::RelayPhase as BrowserTableRelayPhase;
pub use roundtable::app::observations::RelayPurpose as BrowserTableRelayPurpose;

use roundtable::socket::courier::{RelayConnectionState, RelayDiagnostic};
use roundtable::socket::seams::{LinkDiagnostic, LinkFailureKind, LinkPhase};
use roundtable::table::member::{RelayDiagnosticGroup, RelayDiagnosticPurpose};

pub(super) fn relay_diagnostics_projection(
    groups: Vec<RelayDiagnosticGroup>,
) -> Vec<BrowserTableRelayDiagnosticGroup> {
    groups
        .into_iter()
        .map(|group| BrowserTableRelayDiagnosticGroup {
            purpose: match group.purpose {
                RelayDiagnosticPurpose::Formation => BrowserTableRelayPurpose::Formation,
                RelayDiagnosticPurpose::Wallet => BrowserTableRelayPurpose::Wallet,
                RelayDiagnosticPurpose::Cancellation => BrowserTableRelayPurpose::Cancellation,
            },
            relays: group.relays.into_iter().map(relay_projection).collect(),
        })
        .collect()
}

fn relay_projection(value: RelayDiagnostic) -> BrowserTableRelayDiagnostic {
    BrowserTableRelayDiagnostic {
        relay: value.relay,
        state: match value.state {
            RelayConnectionState::Disconnected => BrowserTableRelayConnectionState::Disconnected,
            RelayConnectionState::Authenticating => {
                BrowserTableRelayConnectionState::Authenticating
            }
            RelayConnectionState::Connected => BrowserTableRelayConnectionState::Connected,
            RelayConnectionState::Refused => BrowserTableRelayConnectionState::Refused,
        },
        connection_attempts: value.connection_attempts,
        consecutive_failures: value.consecutive_failures,
        last_attempt_unix: value.last_attempt_unix,
        last_attempt_duration_ms: value.last_attempt_duration_ms,
        connected_at_unix: value.connected_at_unix,
        last_failure: value.last_failure.map(failure_projection),
        last_failure_unix: value.last_failure_unix,
        next_connect_unix: value.next_connect_unix,
    }
}

fn failure_projection(value: LinkDiagnostic) -> BrowserTableRelayFailure {
    BrowserTableRelayFailure {
        phase: match value.phase {
            LinkPhase::Configuration => BrowserTableRelayPhase::Configuration,
            LinkPhase::Dns => BrowserTableRelayPhase::Dns,
            LinkPhase::Tcp => BrowserTableRelayPhase::Tcp,
            LinkPhase::Tls => BrowserTableRelayPhase::Tls,
            LinkPhase::WebSocket => BrowserTableRelayPhase::WebSocket,
            LinkPhase::Read => BrowserTableRelayPhase::Read,
            LinkPhase::Write => BrowserTableRelayPhase::Write,
            LinkPhase::Authentication => BrowserTableRelayPhase::Authentication,
            LinkPhase::History => BrowserTableRelayPhase::History,
            LinkPhase::Publication => BrowserTableRelayPhase::Publication,
            LinkPhase::Unspecified => BrowserTableRelayPhase::Unspecified,
        },
        kind: match value.kind {
            LinkFailureKind::Unavailable => BrowserTableRelayFailureKind::Unavailable,
            LinkFailureKind::Failed => BrowserTableRelayFailureKind::Failed,
            LinkFailureKind::Timeout => BrowserTableRelayFailureKind::Timeout,
            LinkFailureKind::Closed => BrowserTableRelayFailureKind::Closed,
            LinkFailureKind::Protocol => BrowserTableRelayFailureKind::Protocol,
            LinkFailureKind::Limit => BrowserTableRelayFailureKind::Limit,
            LinkFailureKind::Entropy => BrowserTableRelayFailureKind::Entropy,
            LinkFailureKind::Refused => BrowserTableRelayFailureKind::Refused,
            LinkFailureKind::Unknown => BrowserTableRelayFailureKind::Unknown,
        },
    }
}
