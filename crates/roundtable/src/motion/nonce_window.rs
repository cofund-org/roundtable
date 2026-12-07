//! Shared portable values; native persistence/authority stays at the caller.
pub(crate) use roundtable_core::motion::nonce_window::*;

#[cfg(test)]
include!("../../../roundtable-core/src/motion/nonce_window_fixture.rs");
