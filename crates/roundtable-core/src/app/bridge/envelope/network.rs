//! Wire adapters for actual shared requests; native FFI remains unchanged.
use crate::app::{
    bridge::{decimal_u64, required_option},
    network::{RelayOperation, WalletOperation},
};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
#[serde(remote = "WalletOperation", deny_unknown_fields)]
pub(super) enum Wallet {
    Refresh,
    Sync,
    Recovery {
        stop_gap: u32,
    },
    Chain {
        #[serde(with = "decimal_u64")]
        current_time_seconds: u64,
    },
    Poll,
    ReviewChain {
        #[serde(with = "decimal_u64")]
        current_time_seconds: u64,
    },
}
#[derive(Serialize, Deserialize)]
#[serde(remote = "RelayOperation", deny_unknown_fields)]
pub(super) enum Relay {
    Drive,
    ContinueSigning,
    Deliver {
        #[serde(with = "decimal_u64")]
        budget_ms: u64,
        #[serde(deserialize_with = "required_option")]
        electrum_endpoint: Option<String>,
    },
    ContinuePublicInbox,
}
#[cfg(test)]
mod tests;
