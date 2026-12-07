//! The browser wallet's BIP327 participant.
use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use musig2::{PartialSignature, SecNonce, SecNonceBuilder};
use roundtable::wallet_signer::{FrostWallet, MusigNonce, Refused, WalletAccount};
use roundtable_core::spend_verification::script::musig2::Session;

pub(in crate::wallet) struct Account(pub SecretKey);
impl Drop for Account {
    fn drop(&mut self) {
        self.0.non_secure_erase();
    }
}
impl WalletAccount for Account {
    fn public_key(&self) -> PublicKey {
        self.0.public_key(&Secp256k1::new())
    }
    fn nonce(
        &self,
        seed: [u8; 32],
        extra: &[u8],
        transaction: Option<(PublicKey, [u8; 32])>,
    ) -> Result<Box<dyn MusigNonce>, Refused> {
        let nonce = match transaction {
            Some((group, message)) => SecNonce::generate(seed, self.0, group, message, extra),
            None => SecNonceBuilder::from_seckey(seed, self.0)
                .with_extra_input(&extra)
                .build(),
        };
        Ok(Box::new(Nonce {
            account: Account(self.0),
            nonce,
        }))
    }
}
struct Nonce {
    account: Account,
    nonce: SecNonce,
}
impl MusigNonce for Nonce {
    fn public(&self) -> [u8; 66] {
        self.nonce.public_nonce().serialize()
    }
    fn sign(self: Box<Self>, seat: u8, session: &Session) -> Result<[u8; 32], Refused> {
        if session.signer(seat) != Some((self.public(), self.account.public_key())) {
            return Err(Refused);
        }
        let (context, aggregate, message) = session.signing_inputs();
        let partial: PartialSignature =
            musig2::sign_partial(context, self.account.0, self.nonce, aggregate, message)
                .map_err(|_| Refused)?;
        Ok(partial.serialize())
    }
}
