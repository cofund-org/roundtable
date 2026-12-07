//! Shared wire resource values without connections, platform clocks or I/O.
//! The native WebSocket adapter and portable protocol use this same owner.
#![forbid(unsafe_code)]
pub mod authority;
pub mod endpoint;
pub mod lifecycle;
pub mod limits;
pub mod nostr;
pub mod time;

pub mod memory;
