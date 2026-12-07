//! Private Bitcoin signing adapters for the local wallet.
mod frost;
pub(in crate::wallet) mod frost_dkg;
pub(in crate::wallet) mod musig2;
pub(super) mod p2wsh;

mod chilldkg;
