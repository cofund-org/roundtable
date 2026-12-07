//! Wallet-local ChillDKG participant transitions. Public transcript verification
//! and message codecs are shared with the coordinator.
use super::frost::Share as SecretShare;
use chilldkg_rs::{
    crypto::ec::compress_default,
    dkg::{
        msg::{CoordinatorMsg2, DKGOutput, ParticipantMsg2},
        party::{
            ParticipantInitialState, ParticipantState, ParticipantStep1State, ParticipantStep2State,
        },
    },
};
use k256::{elliptic_curve::PrimeField, ProjectivePoint, Scalar};
use roundtable::wallet_signer::FrostWallet;
use roundtable_core::spend_verification::frost::dkg::{
    ack_message, decode_certificate, decode_cmsg1, decode_transcript, encode_pmsg1, public_output,
    threshold_info, validated_recovery, ParticipantState1, RecoveryData, SessionParameters,
};
use roundtable_core::spend_verification::frost::{Error, Result, ThresholdInfo};
use zeroize::Zeroizing;
fn scalar(bytes: [u8; 32], nonzero: bool) -> Result<Scalar> {
    Option::<Scalar>::from(Scalar::from_repr(bytes.into()))
        .filter(|s| !nonzero || *s != Scalar::ZERO)
        .ok_or(Error::KeyMismatch)
}
fn point(bytes: &[u8; 33], _infinity: bool) -> Result<ProjectivePoint> {
    super::frost::point(*bytes).map_err(|_| Error::KeyMismatch)
}
pub struct HostSecret(Zeroizing<Scalar>);

impl HostSecret {
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self> {
        let bytes = Zeroizing::new(bytes);
        Ok(Self(Zeroizing::new(scalar(*bytes, true)?)))
    }
    pub fn public_key(&self) -> [u8; 33] {
        compress_default(&(ProjectivePoint::GENERATOR * self.0.as_ref()))
    }
}

pub struct ParticipantState2(ParticipantStep2State);

impl ParticipantState2 {
    pub fn to_secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut b = Zeroizing::new(vec![2]);
        b.extend_from_slice(&(self.0.dkg_output.idx as u32).to_be_bytes());
        b.extend_from_slice(&self.0.dkg_output.secshare.to_bytes());
        b.extend_from_slice(&self.0.pmsg2.sig);
        b.extend_from_slice(&Vec::<u8>::from(&self.0.transcript));
        b
    }
    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 101 || bytes[0] != 2 {
            return Err(Error::Encoding("state2 version/length"));
        }
        let id = u32::from_be_bytes(
            bytes[1..5]
                .try_into()
                .map_err(|_| Error::Encoding("state2"))?,
        ) as usize;
        let secret = SecretShare::decode(
            bytes[5..37]
                .try_into()
                .map_err(|_| Error::Encoding("state2"))?,
        )?;
        let pmsg2 = ParticipantMsg2 {
            sig: bytes[37..101]
                .try_into()
                .map_err(|_| Error::Encoding("state2 message"))?,
        };
        let transcript = decode_transcript(&bytes[101..])?;
        let out = public_output(&transcript)?;
        let info = threshold_info(&out)?;
        info.validate_public_share(id as u32, secret.public_share())?;
        Ok(Self(ParticipantStep2State {
            pmsg2,
            transcript,
            dkg_output: DKGOutput {
                idx: id,
                t: out.t,
                secshare: *secret.0,
                threshold_pubkey: out.threshold_pubkey,
                pubshares: out.pubshares,
            },
        }))
    }
}

pub struct ParticipantOutput {
    pub participant_id: u32,
    pub share: SecretShare,
    pub threshold_info: ThresholdInfo,
    pub recovery: RecoveryData,
}

pub fn participant_step1(
    host: &HostSecret,
    params: &SessionParameters,
    random: [u8; 32],
) -> Result<(ParticipantState1, Vec<u8>)> {
    params.seat_of(host.public_key())?;
    if random == [0; 32] {
        return Err(Error::Parameters("DKG randomness is zero"));
    }
    let (state, msg) = ParticipantInitialState::new_with_secret(&host.0).next((
        params.points()?,
        params.threshold() as usize,
        random,
    ))?;
    let state = state.ok_or(Error::Parameters("missing backend continuation"))?;
    Ok((
        ParticipantState1 {
            params: params.clone(),
            id: state.idx as u32,
            pubnonce: compress_default(&state.pubnonce),
            commitment: compress_default(&state.com_to_secret),
        },
        encode_pmsg1(&msg),
    ))
}

pub fn participant_step2(
    host: &HostSecret,
    state: ParticipantState1,
    cmsg1: &[u8],
    aux: [u8; 32],
) -> Result<(ParticipantState2, [u8; 64])> {
    if state.params.seat_of(host.public_key())? != state.id as usize {
        return Err(Error::KeyMismatch);
    }
    let msg = decode_cmsg1(cmsg1, &state.params)?;
    let backend = ParticipantStep1State {
        idx: state.id as usize,
        t: state.params.threshold() as usize,
        s: *host.0,
        host_pubkeys: state.params.points()?,
        pubnonce: point(&state.pubnonce, false)?,
        com_to_secret: point(&state.commitment, false)?,
    };
    let (next, pmsg) = backend.next((msg, aux))?;
    let next = next.ok_or(Error::Parameters("missing backend continuation"))?;
    let info = ThresholdInfo::new(
        next.dkg_output.t as u32,
        compress_default(&next.dkg_output.threshold_pubkey),
        next.dkg_output
            .pubshares
            .iter()
            .map(compress_default)
            .collect(),
    )?;
    let share = SecretShare(Zeroizing::new(next.dkg_output.secshare));
    info.validate_public_share(next.dkg_output.idx as u32, share.public_share())?;
    Ok((ParticipantState2(next), pmsg.sig))
}

pub fn participant_finalize(state: ParticipantState2, cmsg2: &[u8]) -> Result<ParticipantOutput> {
    let cert = decode_certificate(cmsg2, state.0.transcript.n())?;
    let (_, (out, recovery)) = state.0.next(CoordinatorMsg2 { cert })?;
    let recovery = validated_recovery(recovery)?;
    output(out, recovery)
}

pub fn participant_recover(
    host: &HostSecret,
    recovery: &RecoveryData,
) -> Result<ParticipantOutput> {
    let out = chilldkg_rs::dkg::party::recovery::recover(&host.0, recovery.backend())?;
    output(out, recovery.clone())
}

fn output(out: DKGOutput, recovery: RecoveryData) -> Result<ParticipantOutput> {
    let share = SecretShare(Zeroizing::new(out.secshare));
    let info = recovery.threshold_info().clone();
    info.validate_public_share(out.idx as u32, share.public_share())?;
    if compress_default(&out.threshold_pubkey) != info.root() || out.t as u32 != info.threshold() {
        return Err(Error::KeyMismatch);
    }
    Ok(ParticipantOutput {
        participant_id: out.idx as u32,
        share,
        threshold_info: info,
        recovery,
    })
}

pub fn recovery_ack_sign(
    host: &HostSecret,
    recovery: &RecoveryData,
    aux: [u8; 32],
) -> Result<[u8; 64]> {
    let id = recovery.parameters().seat_of(host.public_key())? as u32;
    participant_recover(host, recovery)?;
    let sk = k256::schnorr::SigningKey::from_bytes(&host.0.to_bytes())
        .map_err(|_| Error::KeyMismatch)?;
    let ack = sk
        .sign_raw(&ack_message(recovery, id), &aux)
        .map_err(|_| Error::KeyMismatch)?;
    Ok(ack.to_bytes().into())
}
