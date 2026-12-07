//! Wallet and relay requests shared by native and browser hosts.
//!
//! These values describe work. They carry no live route, session, clock, execution
//! permission or durable completion receipt. Hosts capture those separately and
//! retain the original owner and deadline through waits and cancellation drain.
//! No serialization or browser endpoint is introduced here.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WalletOperation {
    Refresh,
    Sync,
    Recovery {
        stop_gap: u32,
    },
    Chain {
        current_time_seconds: u64,
    },
    /// Background discovery. A complete, quiet subscription may defer the next full scan.
    Poll,
    /// Evidence for a proposal someone is currently reviewing.
    ReviewChain {
        current_time_seconds: u64,
    },
}

/// Requested scan scope, not evidence of completed coverage or fresh chain state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScanMode {
    Covered,
    ExplicitRecovery,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScanRequest {
    pub mode: ScanMode,
    pub stop_gap: u32,
}

impl WalletOperation {
    /// Preserve the requested depth. Admission must check valid_scan_depth first;
    /// describing an invalid request never normalizes it into an accepted scan.
    pub fn scan_request(self) -> Option<ScanRequest> {
        use ScanMode::{Covered, ExplicitRecovery};
        let (mode, stop_gap) = match self {
            Self::Refresh | Self::Poll => (Covered, 20),
            Self::Sync => (ExplicitRecovery, 20),
            Self::Recovery { stop_gap } => (ExplicitRecovery, stop_gap),
            Self::Chain { .. } | Self::ReviewChain { .. } => return None,
        };
        Some(ScanRequest { mode, stop_gap })
    }

    /// Existing recovery-depth admission rule. Endpoint and live authority are
    /// independent host checks, and a valid depth does not grant scan permission.
    pub fn valid_scan_depth(self) -> bool {
        match self {
            Self::Recovery { stop_gap } => matches!(stop_gap, 20 | 1_000 | 10_000),
            _ => true,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RelayOperation {
    Drive,
    /// One already-owned signing phase; no new relay cut or chain acquisition.
    ContinueSigning,
    Deliver {
        budget_ms: u64,
        electrum_endpoint: Option<String>,
    },
    /// One already-retained public manifest unit; no courier or private work.
    ContinuePublicInbox,
}

impl RelayOperation {
    /// Existing per-request work ceiling; intersect with the original owner
    /// deadline once at admission. This value cannot renew that deadline or
    /// release an invoked completion duty. Zero delivery keeps observation only.
    pub fn work_budget_ms(&self) -> u64 {
        match self {
            Self::Drive | Self::ContinueSigning | Self::ContinuePublicInbox => 10_000,
            Self::Deliver { budget_ms, .. } => (*budget_ms).min(12_000),
        }
    }
}

#[cfg(test)]
mod tests;
