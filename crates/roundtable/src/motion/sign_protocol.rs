//! Shared portable values; native persistence/authority stays at the caller.
pub(crate) use roundtable_core::motion::sign_protocol::*;

#[cfg(test)]
#[path = "sign_protocol_tests.rs"]
mod tests;
