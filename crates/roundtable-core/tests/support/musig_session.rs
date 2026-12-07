//! Private signing primitives used only by protocol test fixtures.
use super::*;
impl Session {
    /// Consume a secret nonce and verify the result against this exact session.
    /// Reloading a secret nonce is never single-use authorization by itself.
    pub fn sign(
        &self,
        seat: u8,
        secret: SecretKey,
        nonce: SecNonce,
    ) -> Result<[u8; 32], Musig2Error> {
        let index = usize::from(seat);
        let key = PublicKey::from_secret_key(&bitcoin::secp256k1::Secp256k1::new(), &secret);
        if self.keys.get(index) != Some(&key)
            || self.nonces.get(index).map(|n| n.serialize()) != Some(public_nonce(&nonce))
        {
            return Err(Musig2Error::Session);
        }
        let result = create_partial(&self.context, secret, nonce, &self.aggregate, self.message)?;
        self.verify_partial(seat, result)?;
        Ok(result)
    }
}
