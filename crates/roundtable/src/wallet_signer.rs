//! Local wallet capabilities used after Roundtable's single-use checkpoint.
//! A nonce exposes its public commitment and a consuming operation for one
//! verified session. The coordinator cannot serialize or recover its secret.
use bitcoin::secp256k1::PublicKey;
use roundtable_core::spend_verification::frost::Session as FrostSession;
use roundtable_core::spend_verification::script::musig2::Session as MusigSession;

/// A missing key, mismatched session or refused private operation.
#[derive(Clone, Copy, Debug)]
pub struct Refused;

/// A wallet-owned, single-use BIP327 nonce.
pub trait MusigNonce: Send {
    /// Fixture-only bytes used to assert that secret nonces never enter public artifacts.
    #[cfg(test)]
    fn fixture_bytes(&self) -> [u8; 64];
    /// Two compressed public points for the offer.
    fn public(&self) -> [u8; 66];
    /// Consume the nonce for the seat and the exact admitted public session.
    fn sign(self: Box<Self>, seat: u8, session: &MusigSession) -> Result<[u8; 32], Refused>;
}
/// A wallet account capable of BIP327 preprocessing and signing.
pub trait WalletAccount: Send + Sync {
    /// Public account key bound to this member at formation.
    fn public_key(&self) -> PublicKey;
    /// Prepare a wallet-owned nonce, optionally bound to the proposer message.
    fn nonce(
        &self,
        seed: [u8; 32],
        extra: &[u8],
        transaction: Option<(PublicKey, [u8; 32])>,
    ) -> Result<Box<dyn MusigNonce>, Refused>;
}
/// A wallet-owned threshold nonce with one private signing operation.
pub trait FrostNonce: Send {
    /// Fixture-only bytes used to assert that secret nonces never enter public artifacts.
    #[cfg(test)]
    fn fixture_bytes(&self) -> [u8; 64];
    /// Two compressed public points for the offer.
    fn public(&self) -> [u8; 66];
    /// Consume the nonce for the original public subset and message.
    fn sign(self: Box<Self>, seat: u8, session: &FrostSession) -> Result<[u8; 32], Refused>;
}
/// One participant's FROST signing share.
pub trait FrostWallet: Send + Sync {
    /// The public verification share certified at formation.
    fn public_share(&self) -> [u8; 33];
    /// Sample a nonce bound to the supplied group key and optional proposer message.
    fn nonce(
        &self,
        seed: [u8; 32],
        extra: &[u8],
        group_key: [u8; 33],
        message: Option<[u8; 32]>,
    ) -> Result<Box<dyn FrostNonce>, Refused>;
}

#[cfg(any(test, feature = "test-support"))]
#[path = "../tests/support/wallet.rs"]
mod fixture;

pub mod formation {
    //! Private FROST participant capability and public continuation bindings.
    use super::{FrostWallet, Refused};
    use roundtable_core::spend_verification::frost::dkg::{
        ParticipantState1, RecoveryData, SessionParameters,
    };
    use std::sync::Arc;

    /// Authenticated scope for the wallet's encrypted second-round continuation.
    pub struct StorageScope {
        /// Table history identity.
        pub history: [u8; 32],
        /// Public setup commitment.
        pub setup: [u8; 32],
        /// Canonical wallet, intent, seat and profile key-derivation context.
        pub context: Vec<u8>,
    }
    /// Certified public transcript plus the wallet's opaque share capability.
    pub struct ParticipantResult {
        /// Participant's index in the public roster.
        pub participant_id: u32,
        /// Common verified public recovery data.
        pub recovery: RecoveryData,
        /// Private signing remains inside the wallet.
        pub share: Arc<dyn FrostWallet>,
    }
    /// One wallet's DKG host. Secret continuations cross this boundary only encrypted.
    pub trait FrostParticipant: Send + Sync {
        /// Compressed public host key for the offered roster.
        fn host_public(&self) -> [u8; 33];
        /// Produce the first public message and its public continuation.
        fn begin(
            &self,
            params: &SessionParameters,
            entropy: [u8; 32],
        ) -> Result<(ParticipantState1, Vec<u8>), Refused>;
        /// Validate the coordinator message and encrypt the resulting private state.
        fn respond(
            &self,
            scope: &StorageScope,
            previous: ParticipantState1,
            message: &[u8],
            aux: [u8; 32],
            encryption_nonce: [u8; 32],
        ) -> Result<(Vec<u8>, [u8; 64]), Refused>;
        /// Authenticate the encrypted continuation and verify the final certificate.
        fn finalize(
            &self,
            scope: &StorageScope,
            ciphertext: &[u8],
            certificate: &[u8],
        ) -> Result<ParticipantResult, Refused>;
        /// Validate recovery from this participant's custody.
        fn recover(&self, recovery: &RecoveryData) -> Result<ParticipantResult, Refused>;
        /// Sign the acknowledgement only after validating recovery with this host.
        fn acknowledge(
            &self,
            recovery: &RecoveryData,
            entropy: [u8; 32],
        ) -> Result<[u8; 64], Refused>;
    }
}
