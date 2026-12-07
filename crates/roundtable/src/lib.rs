//! Wallet-local multisig coordination, encrypted Nostr transport and durable table state.
#![deny(missing_docs)]
#![forbid(unsafe_code)]

/// Portable application command values and existing request-identity framing.
pub use roundtable_core::app;

pub mod addressing;

pub mod crypto;
pub mod envelope;
pub mod motion;
pub mod network;
pub(crate) use crate::platform as os;
pub mod runtime;
pub mod socket;
pub mod store;
pub mod table;

pub use network::Network;

pub use addressing::{
    Addressing, BadPublisherRoster, Filter, RelayRequirements, RelayVisibility, TableStream,
    BOUNDED_TWEAK_MARGIN_SECONDS, FULL_BACKDATE_MARGIN_SECONDS, FUTURE_BOUND_SECONDS,
    MAX_PUBLISHERS, ROUNDTABLE_KIND,
};

/// Native author-list addressing with one independently owned publisher per
/// original participant. Before unanimous formation, the same concrete type
/// addresses the common formation rendezvous under its single bootstrap author.
pub type RoundtableAddressing = TableStream;

/// Ws support.
pub(crate) mod websocket;

/// Os support.
pub mod platform;

/// Browser fs support.
pub mod browser_files;

/// Clock support.
pub mod clock;

/// Native time support.
pub mod elapsed;

/// Entropy support.
pub mod entropy;

pub mod wallet_signer;
