//! Carrying a table's messages to and from relays.
//!
//! Each module here is named for the silent failure it prevents, because every
//! failure at this layer is silent: a withheld wrap looks like a wrap that was
//! never sent, a truncated page arrives with a genuine end-of-stored-events,
//! and a request made before authentication is answered with an empty page
//! that reads as an empty table.

pub mod auth;
pub mod courier;
mod incremental_recovery;
pub mod event;
// The native connector reads WebSocket frames itself; a browser's WebSocket
// frames for itself, so the guard on partial frames is native only.
#[cfg(not(target_arch = "wasm32"))]
mod frame_guard;
pub mod grammar;
mod hex;
pub mod hub;
pub mod lane;
pub mod observation;
pub mod outbox;
pub(crate) mod recovery_schedule;
pub mod recovery_state;
pub mod seams;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod transport;
#[cfg(target_arch = "wasm32")]
#[path = "transport_browser.rs"]
pub(crate) mod transport;
