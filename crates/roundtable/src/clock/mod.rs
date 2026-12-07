//! The process clock, one interface for every platform.
//!
//! Native builds re-export `std::time::{Instant, SystemTime, UNIX_EPOCH}`
//! unchanged, so native behaviour is exactly the standard library's.
//! `wasm32-unknown-unknown` has no standard clock: `Instant::now` and
//! `SystemTime::now` panic there. The browser build supplies the same
//! interface over `performance.now()` and `Date.now()`.
//!
//! Code that runs in the browser imports these names from here, never from
//! `std::time`. `Duration` stays `std::time::Duration` everywhere.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
mod browser;
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
pub use browser::{try_monotonic_nanos, Instant, SystemTime, UNIX_EPOCH};

#[cfg(test)]
mod tests {
    use super::{Instant, SystemTime, UNIX_EPOCH};
    use std::time::Duration;

    #[test]
    fn native_names_are_the_standard_library_types() {
        let now: std::time::Instant = Instant::now();
        let wall: std::time::SystemTime = SystemTime::now();
        assert!(now.elapsed() < Duration::from_secs(60));
        assert!(wall.duration_since(UNIX_EPOCH).unwrap() > Duration::from_secs(1_700_000_000));
    }
}
