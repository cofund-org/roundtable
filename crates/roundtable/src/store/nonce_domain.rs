//! Shared portable values; native persistence/authority stays at the caller.
pub(crate) use crate::motion::nonce_domain::{Scope, Secret};
pub(crate) use roundtable_core::store::nonce_domain::*;

#[cfg(test)]
#[path = "nonce_domain_tests.rs"]
mod tests;
