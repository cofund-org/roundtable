//! In-process participant fixture for the coordinator state-machine tests.
use crate::crypto::{hkdf, nip44};
use crate::wallet_signer::{formation::*, Refused};
use bitcoin::secp256k1::{Secp256k1, SecretKey};
use roundtable_core::spend_verification::frost::dkg;
use std::sync::Arc;
use zeroize::Zeroizing;

fn host(key: &SecretKey) -> Result<dkg::HostSecret, Refused> {
    dkg::HostSecret::from_bytes(key.secret_bytes()).map_err(|_| Refused)
}
fn storage_key(key: &SecretKey, scope: &StorageScope) -> nip44::ConversationKey {
    let prk = Zeroizing::new(hkdf::extract(
        b"MDK/FROST/DkgStorage/v1",
        &key.secret_bytes(),
    ));
    let mut out = Zeroizing::new([0; 32]);
    hkdf::expand(&prk, &scope.context, out.as_mut());
    nip44::ConversationKey::from_bytes(*out)
}
fn result(result: dkg::ParticipantOutput) -> Result<ParticipantResult, Refused> {
    Ok(ParticipantResult {
        participant_id: result.participant_id,
        recovery: result.recovery,
        share: Arc::new(result.share),
    })
}
impl FrostParticipant for SecretKey {
    fn host_public(&self) -> [u8; 33] {
        self.public_key(&Secp256k1::new()).serialize()
    }
    fn begin(
        &self,
        params: &dkg::SessionParameters,
        entropy: [u8; 32],
    ) -> Result<(dkg::ParticipantState1, Vec<u8>), Refused> {
        dkg::participant_step1(&host(self)?, params, entropy).map_err(|_| Refused)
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
            dkg::participant_step2(&host(self)?, previous, message, aux).map_err(|_| Refused)?;
        let secret = next.to_secret_bytes();
        let len = u32::try_from(secret.len()).map_err(|_| Refused)?;
        let mut plain = Zeroizing::new(Vec::with_capacity(69 + secret.len()));
        plain.push(1);
        plain.extend(scope.history);
        plain.extend(scope.setup);
        plain.extend(len.to_be_bytes());
        plain.extend_from_slice(&secret);
        let cipher = nip44::encrypt(&storage_key(self, scope), &plain, &encryption_nonce)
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
            Zeroizing::new(nip44::decrypt(&storage_key(self, scope), cipher).map_err(|_| Refused)?);
        if plain.len() < 70
            || plain[0] != 1
            || plain[1..33] != scope.history
            || plain[33..65] != scope.setup
            || u32::from_be_bytes(plain[65..69].try_into().map_err(|_| Refused)?) as usize
                != plain.len() - 69
        {
            return Err(Refused);
        }
        let next = dkg::ParticipantState2::from_secret_bytes(&plain[69..]).map_err(|_| Refused)?;
        result(dkg::participant_finalize(next, certificate).map_err(|_| Refused)?)
    }
    fn recover(&self, recovery: &dkg::RecoveryData) -> Result<ParticipantResult, Refused> {
        result(dkg::participant_recover(&host(self)?, recovery).map_err(|_| Refused)?)
    }
    fn acknowledge(
        &self,
        recovery: &dkg::RecoveryData,
        entropy: [u8; 32],
    ) -> Result<[u8; 64], Refused> {
        dkg::recovery_ack_sign(&host(self)?, recovery, entropy).map_err(|_| Refused)
    }
}
