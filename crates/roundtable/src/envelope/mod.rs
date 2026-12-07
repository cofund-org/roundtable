//! The Roundtable envelope: what goes inside a wrap, and what comes out.

pub mod build;
pub mod open;
pub mod payload;
pub(crate) mod tally;

#[cfg(any(test, feature = "test-support"))]
pub mod publication_observer;

#[cfg(any(test, feature = "test-support"))]
pub mod inventory_observer;
