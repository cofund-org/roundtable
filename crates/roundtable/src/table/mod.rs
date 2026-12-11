//! The wallet core: what a table is, above the wraps that carry it.
//!
//! The courier below moves ciphertext between relays and knows nothing about
//! tables. This is the layer that knows: it holds the store, decides what a
//! message means, keeps the sign-once latch, and drives formation and spending.

pub mod cut;
pub mod delivery;
pub(crate) mod fixed_completion;
pub(crate) mod fixed_proposing;
pub(crate) mod fixed_signing;
pub mod formation;
pub mod invitation;
pub mod member;
pub mod member_name;
pub mod meter;
pub mod negotiation;
pub mod nonce_marker;
pub(crate) mod nonce_windows;
pub mod p2mr_devices;
pub mod p2mr_relays;
pub mod p2mr_state;
pub mod p2mr_wire;
pub mod delivery_clock;
pub mod proposal_lifecycle;
pub mod pump;
pub mod relays;
pub mod republication;
pub(crate) mod runtime;
pub mod seams;
pub mod tally_chain;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "Tally supply is connected to member maintenance after P2/P3 barriers"
    )
)]
pub(crate) mod tally_supply;

pub(crate) mod tally_exchange;

pub(crate) mod tally_signing;

pub(crate) mod tally_delivery;
