//! One immutable BIP327 signing context in application roster order.
use super::*;

/// Fully specified public MuSig2 session. Keys and tweaks come from the local
/// policy; the complete nonce vector is in that policy's application seat order.
/// Nonce ownership, user consent and durable single-use authority are the
/// caller's responsibilities, exactly as for the primitive signing functions.
pub struct Session {
    context: KeyAggContext,
    aggregate: AggNonce,
    nonces: Vec<PubNonce>,
    keys: Vec<PublicKey>,
    message: [u8; 32],
}

impl Session {
    /// Build from the locally held policy and independently computed sighash.
    pub fn new(
        policy: &RangedMusig2,
        keychain: Keychain,
        index: u32,
        nonces: &[[u8; 66]],
        message: [u8; 32],
    ) -> Result<Self, Musig2Error> {
        if nonces.len() != policy.signer_count() {
            return Err(Musig2Error::Session);
        }
        let context = policy.signing_context(keychain, index)?;
        let nonces = nonces
            .iter()
            .map(|n| parse_pubnonce(n))
            .collect::<Result<Vec<_>, _>>()?;
        let aggregate = aggregate_nonces(&nonces)?;
        Ok(Self {
            context,
            aggregate,
            nonces,
            keys: policy
                .account_cosigners()
                .iter()
                .map(|c| c.account_xpub().public_key)
                .collect(),
            message,
        })
    }

    /// The locally derived final BIP340 verification key, including all tweaks.
    pub fn output_key(&self) -> bitcoin::secp256k1::XOnlyPublicKey {
        let key: PublicKey = self.context.aggregated_pubkey();
        key.x_only_public_key().0
    }

    /// Public aggregation context, nonce and message for the wallet's BIP327 signer.
    pub fn signing_inputs(&self) -> (&KeyAggContext, &AggNonce, [u8;32]) {
        (&self.context, &self.aggregate, self.message)
    }

    /// Original public nonce and account key at this session's roster position.
    pub fn signer(&self, seat: u8) -> Option<([u8;66], PublicKey)> {
        let i=usize::from(seat);
        Some((self.nonces.get(i)?.serialize(), *self.keys.get(i)?))
    }

    

    /// Verify one contribution against its application seat and original nonce.
    pub fn verify_partial(&self, seat: u8, partial: [u8; 32]) -> Result<(), Musig2Error> {
        let index = usize::from(seat);
        check_partial(
            &self.context,
            &partial,
            *self.keys.get(index).ok_or(Musig2Error::Session)?,
            self.nonces.get(index).ok_or(Musig2Error::Session)?,
            &self.aggregate,
            self.message,
        )
    }

    /// Combine one verified contribution per seat and check the final signature.
    pub fn aggregate(&self, partials: &[(u8, [u8; 32])]) -> Result<[u8; 64], Musig2Error> {
        if partials.len() != self.keys.len() {
            return Err(Musig2Error::Session);
        }
        let mut slots = vec![None; self.keys.len()];
        for &(seat, partial) in partials {
            self.verify_partial(seat, partial)?;
            let slot = slots
                .get_mut(usize::from(seat))
                .ok_or(Musig2Error::Session)?;
            if slot.replace(partial).is_some() {
                return Err(Musig2Error::Session);
            }
        }
        let ordered = slots
            .into_iter()
            .collect::<Option<Vec<_>>>()
            .ok_or(Musig2Error::Session)?;
        let result = finalize_signature(&self.context, &self.aggregate, &ordered, self.message)?;
        bitcoin::secp256k1::Secp256k1::verification_only()
            .verify_schnorr(
                &result,
                &bitcoin::secp256k1::Message::from_digest(self.message),
                &self.output_key(),
            )
            .map_err(|_| Musig2Error::Session)?;
        Ok(result.serialize())
    }
}

#[cfg(any(test, feature="test-support"))]
#[path="../../../../tests/support/musig_session.rs"]
mod musig_session;
