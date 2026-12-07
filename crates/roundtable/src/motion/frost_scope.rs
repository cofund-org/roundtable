//! Immutable context of the certified FROST formation.
#[derive(Clone, Debug, Eq, PartialEq)]
/// Immutable profile, chain, wallet and final-policy identity.
pub struct Scope {
    /// Digest identifying the pinned cryptographic and wallet profile.
    pub profile: [u8; 32],
    /// Hash of the complete network/genesis/signet-challenge identity.
    pub chain: [u8; 32],
    /// Authenticated formed wallet identifier.
    pub wallet: [u8; 32],
    /// Digest of the unanimous final policy.
    pub policy: [u8; 32],
    /// Key epoch; the initial profile requires zero.
    pub epoch: u32,
}
