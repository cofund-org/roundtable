//! Browser-owned DKG host key, encrypted local continuation and recovery.
use bitcoin::secp256k1::{Secp256k1, SecretKey};
use roundtable::crypto::{hkdf, nip44};
use roundtable::wallet_signer::{formation::*, Refused};
use roundtable_core::spend_verification::frost::dkg;
use std::sync::Arc;
use zeroize::Zeroizing;

pub struct Host(pub SecretKey);
impl Drop for Host {
    fn drop(&mut self) {
        self.0.non_secure_erase();
    }
}
impl Host {
    fn host(&self) -> Result<super::chilldkg::HostSecret, Refused> {
        super::chilldkg::HostSecret::from_bytes(self.0.secret_bytes()).map_err(|_| Refused)
    }
    fn storage_key(&self, scope: &StorageScope) -> nip44::ConversationKey {
        let prk = Zeroizing::new(hkdf::extract(
            b"MDK/FROST/DkgStorage/v1",
            &self.0.secret_bytes(),
        ));
        let mut out = Zeroizing::new([0; 32]);
        hkdf::expand(&prk, &scope.context, out.as_mut());
        nip44::ConversationKey::from_bytes(*out)
    }
    fn result(result: super::chilldkg::ParticipantOutput) -> Result<ParticipantResult, Refused> {
        Ok(ParticipantResult {
            participant_id: result.participant_id,
            recovery: result.recovery,
            share: Arc::new(result.share),
        })
    }
}
impl FrostParticipant for Host {
    fn host_public(&self) -> [u8; 33] {
        self.0.public_key(&Secp256k1::new()).serialize()
    }
    fn begin(
        &self,
        params: &dkg::SessionParameters,
        entropy: [u8; 32],
    ) -> Result<(dkg::ParticipantState1, Vec<u8>), Refused> {
        super::chilldkg::participant_step1(&self.host()?, params, entropy).map_err(|_| Refused)
    }
    fn respond(
        &self,
        scope: &StorageScope,
        previous: dkg::ParticipantState1,
        message: &[u8],
        aux: [u8; 32],
        encryption_nonce: [u8; 32],
    ) -> Result<(Vec<u8>, [u8; 64]), Refused> {
        let (next, signature) =
            super::chilldkg::participant_step2(&self.host()?, previous, message, aux)
                .map_err(|_| Refused)?;
        let secret = next.to_secret_bytes();
        let len = u32::try_from(secret.len()).map_err(|_| Refused)?;
        let mut plain = Zeroizing::new(Vec::with_capacity(69 + secret.len()));
        plain.push(1);
        plain.extend(scope.history);
        plain.extend(scope.setup);
        plain.extend(len.to_be_bytes());
        plain.extend_from_slice(&secret);
        let cipher = nip44::encrypt(&self.storage_key(scope), &plain, &encryption_nonce)
            .map_err(|_| Refused)?;
        Ok((cipher, signature))
    }
    fn finalize(
        &self,
        scope: &StorageScope,
        cipher: &[u8],
        certificate: &[u8],
    ) -> Result<ParticipantResult, Refused> {
        let plain =
            Zeroizing::new(nip44::decrypt(&self.storage_key(scope), cipher).map_err(|_| Refused)?);
        if plain.len() < 70
            || plain[0] != 1
            || plain[1..33] != scope.history
            || plain[33..65] != scope.setup
            || u32::from_be_bytes(plain[65..69].try_into().map_err(|_| Refused)?) as usize
                != plain.len() - 69
        {
            return Err(Refused);
        }
        let next = super::chilldkg::ParticipantState2::from_secret_bytes(&plain[69..])
            .map_err(|_| Refused)?;
        Self::result(super::chilldkg::participant_finalize(next, certificate).map_err(|_| Refused)?)
    }
    fn recover(&self, recovery: &dkg::RecoveryData) -> Result<ParticipantResult, Refused> {
        Self::result(
            super::chilldkg::participant_recover(&self.host()?, recovery).map_err(|_| Refused)?,
        )
    }
    fn acknowledge(
        &self,
        recovery: &dkg::RecoveryData,
        entropy: [u8; 32],
    ) -> Result<[u8; 64], Refused> {
        super::chilldkg::recovery_ack_sign(&self.host()?, recovery, entropy).map_err(|_| Refused)
    }
}
