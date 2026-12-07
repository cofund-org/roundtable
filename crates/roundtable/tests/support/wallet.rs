//! In-process wallet for native coordinator tests with deterministic fixture keys.
use crate::wallet_signer::*;
use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use roundtable_core::spend_verification::frost;
use roundtable_core::spend_verification::script::musig2;
impl WalletAccount for SecretKey {
    fn public_key(&self) -> PublicKey {
        self.public_key(&Secp256k1::new())
    }
    fn nonce(
        &self,
        seed: [u8; 32],
        extra: &[u8],
        transaction: Option<(PublicKey, [u8; 32])>,
    ) -> Result<Box<dyn MusigNonce>, Refused> {
        let nonce = match transaction {
            Some((key, message)) => musig2::generate_secnonce(seed, *self, key, message, extra),
            None => musig2::pooled_secnonce(seed, *self, extra),
        };
        Ok(Box::new(Musig(*self, nonce)))
    }
}
struct Musig(SecretKey, musig2::SecNonce);
impl MusigNonce for Musig {
    #[cfg(test)]
    fn fixture_bytes(&self) -> [u8; 64] {
        musig2::serialize_secnonce(&self.1)[..64]
            .try_into()
            .unwrap()
    }
    fn public(&self) -> [u8; 66] {
        musig2::public_nonce(&self.1)
    }
    fn sign(self: Box<Self>, seat: u8, session: &musig2::Session) -> Result<[u8; 32], Refused> {
        session.sign(seat, self.0, self.1).map_err(|_| Refused)
    }
}
impl FrostWallet for frost::SecretShare {
    fn public_share(&self) -> [u8; 33] {
        self.public_share()
    }
    fn nonce(
        &self,
        seed: [u8; 32],
        extra: &[u8],
        group: [u8; 33],
        message: Option<[u8; 32]>,
    ) -> Result<Box<dyn FrostNonce>, Refused> {
        let key = group[1..].try_into().map_err(|_| Refused)?;
        let nonce = match message {
            Some(message) => frost::nonce_gen(seed, self, key, &message, extra),
            None => frost::nonce_preprocess(seed, self, key, extra),
        }
        .map_err(|_| Refused)?;
        Ok(Box::new(Frost(
            frost::SecretShare::from_bytes(*self.to_secret_bytes()).map_err(|_| Refused)?,
            nonce,
        )))
    }
}
struct Frost(frost::SecretShare, frost::SecretNonce);
impl FrostNonce for Frost {
    #[cfg(test)]
    fn fixture_bytes(&self) -> [u8; 64] {
        *self.1.to_secret_bytes()
    }
    fn public(&self) -> [u8; 66] {
        self.1.public_nonce().to_bytes()
    }
    fn sign(self: Box<Self>, seat: u8, session: &frost::Session) -> Result<[u8; 32], Refused> {
        session
            .sign(seat.into(), &self.0, self.1)
            .map_err(|_| Refused)
    }
}

#[path = "formation.rs"]
mod formation;
