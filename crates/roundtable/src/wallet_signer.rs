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

pub mod p2mr {
    //! A Post-quantum seat's SHRINCS key custody (`docs/p2mr-multisig-spec.md` §1).
    //!
    //! The table's recovery words stay with the wallet, which derives the seat's keys from
    //! them. The coordinator draws and stores the device id, asks for the public keys and the
    //! static key's tree cache, and keeps the cache with the seat's formation state so signing
    //! need not regenerate the tree.
    use super::Refused;

    /// A seat's public P2MR keys for one device id, and the static key's tree cache.
    pub struct P2mrKeys {
        /// `0x01 ‖ SHRINCS public key` of the static key for the device id.
        pub static_key: [u8; 49],
        /// `0x01 ‖ SHRINCS public key` of the provably stateless identity key.
        pub identity_key: [u8; 49],
        /// The static key's tree cache: public hashes, bound to the key's root.
        pub cache: Vec<u8>,
    }

    /// The wallet holding one seat's table recovery words.
    pub trait P2mrCustody: Send + Sync {
        /// The identity key and the static key for `device` at the setup `setup`. Generating a
        /// static key costs seconds.
        fn keys(&self, setup: [u8; 32], device: [u8; 20]) -> Result<P2mrKeys, Refused>;
        /// Sign a P2MR signature hash with the static key of `device`, rebuilt from its stored
        /// tree `cache`, on `path`. The result carries its hash type and verifies against the
        /// key; the caller checks it again before release. A stateful `path` is used only after
        /// the coordinator reserved the position in every state record.
        fn sign(
            &self,
            setup: [u8; 32],
            device: [u8; 20],
            cache: &[u8],
            sighash: &[u8; 32],
            path: roundtable_p2mr::SigningPath,
        ) -> Result<Vec<u8>, Refused>;
        /// Sign a P2MR signature hash statelessly with `static_key`, the static key of
        /// `device`, rebuilt from the recovery words and the public key alone: no tree and no
        /// cache. This is how a restored seat signs for coins at a device id it may have used
        /// on another installation, which it must never use statefully again. Refused if
        /// `static_key` is not this seat's key for `device`.
        fn sign_stateless(
            &self,
            setup: [u8; 32],
            device: [u8; 20],
            static_key: &[u8; 49],
            sighash: &[u8; 32],
        ) -> Result<Vec<u8>, Refused>;
        /// Encrypt a state checkpoint of `device` for the relays, under keys from the
        /// recovery words (`docs/p2mr-multisig-spec.md` §5). `nonce` is fresh randomness.
        fn seal_checkpoint(
            &self,
            setup: [u8; 32],
            seat: u8,
            device: [u8; 20],
            checkpoint: &roundtable_p2mr::Checkpoint,
            nonce: [u8; 12],
        ) -> Result<Vec<u8>, Refused>;
        /// Authenticate and decrypt a sealed state checkpoint of `device`.
        fn open_checkpoint(
            &self,
            setup: [u8; 32],
            seat: u8,
            device: [u8; 20],
            sealed: &[u8],
        ) -> Result<roundtable_p2mr::Checkpoint, Refused>;
        /// Sign a device record of this seat statelessly with the identity key of the setup
        /// `setup` (`docs/p2mr-multisig-spec.md` §3). Returns the record's wire form: its body
        /// followed by the signature.
        fn sign_device_record(
            &self,
            setup: [u8; 32],
            record: &roundtable_p2mr::DeviceRecord,
        ) -> Result<Vec<u8>, Refused>;
    }

    /// Software custody of the account key `m/360'/1'/0'` of the table's recovery words.
    impl P2mrCustody for roundtable_p2mr::AccountKey {
        fn keys(&self, setup: [u8; 32], device: [u8; 20]) -> Result<P2mrKeys, Refused> {
            let static_key = self.static_key(&setup, &roundtable_p2mr::DeviceId(device));
            Ok(P2mrKeys {
                static_key: *static_key.key().as_bytes(),
                identity_key: *self.identity_key(&setup).key().as_bytes(),
                cache: static_key.cache_bytes(),
            })
        }

        fn sign(
            &self,
            setup: [u8; 32],
            device: [u8; 20],
            cache: &[u8],
            sighash: &[u8; 32],
            path: roundtable_p2mr::SigningPath,
        ) -> Result<Vec<u8>, Refused> {
            let key = roundtable_p2mr::StaticKey::with_stored_cache(
                self,
                &setup,
                &roundtable_p2mr::DeviceId(device),
                cache,
            )
            .map_err(|_| Refused)?;
            roundtable_p2mr::signing::sign(&key, sighash, path).map_err(|_| Refused)
        }

        fn sign_stateless(
            &self,
            setup: [u8; 32],
            device: [u8; 20],
            static_key: &[u8; 49],
            sighash: &[u8; 32],
        ) -> Result<Vec<u8>, Refused> {
            let public = roundtable_p2mr::P2mrKey::from_slice(static_key).map_err(|_| Refused)?;
            let key = roundtable_p2mr::StaticKey::stateless_only(
                self,
                &setup,
                &roundtable_p2mr::DeviceId(device),
                &public,
            )
            .map_err(|_| Refused)?;
            roundtable_p2mr::signing::sign(&key, sighash, roundtable_p2mr::SigningPath::Stateless)
                .map_err(|_| Refused)
        }

        fn seal_checkpoint(
            &self,
            setup: [u8; 32],
            seat: u8,
            device: [u8; 20],
            checkpoint: &roundtable_p2mr::Checkpoint,
            nonce: [u8; 12],
        ) -> Result<Vec<u8>, Refused> {
            checkpoint
                .seal(self, &setup, seat, &roundtable_p2mr::DeviceId(device), nonce)
                .map_err(|_| Refused)
        }

        fn open_checkpoint(
            &self,
            setup: [u8; 32],
            seat: u8,
            device: [u8; 20],
            sealed: &[u8],
        ) -> Result<roundtable_p2mr::Checkpoint, Refused> {
            roundtable_p2mr::Checkpoint::open(
                sealed,
                self,
                &setup,
                seat,
                &roundtable_p2mr::DeviceId(device),
            )
            .map_err(|_| Refused)
        }

        fn sign_device_record(
            &self,
            setup: [u8; 32],
            record: &roundtable_p2mr::DeviceRecord,
        ) -> Result<Vec<u8>, Refused> {
            record.sign(&self.identity_key(&setup)).map_err(|_| Refused)
        }
    }
}
