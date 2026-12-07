//! ChillDKG's native wire protocol with bounded, versioned local continuations.
//!
//! Coordinator functions are public deterministic computations; every table
//! member may execute them. No coordinator identity or private coordinator key
//! exists in this API. Host secret and recovery data remain available after an
//! interrupted ceremony because another member may already hold a certificate.
use crate::spend_verification::frost::{
    wire::{point, scalar, Reader},
    Error, Result, ThresholdInfo, MAX_PARTICIPANTS,
};
use chilldkg_rs::{
    crypto::{
        certeq::CertEQTranscript,
        ec::{compress_default, eval_pub_share, tap_tweak_no_script},
        schnorr::SchnorrVerifier,
    },
    dkg::coordinator::{
        CoordinatorInitialState, CoordinatorState as BackendCoordinatorState, CoordinatorStep1State,
    },
    dkg::msg::{
        CoordinatorDKGOutput, CoordinatorMsg1, CoordinatorMsg2, DKGOutput, ParticipantMsg1,
        ParticipantMsg2, RecoveryData as BackendRecovery,
    },
    dkg::party::{
        ParticipantInitialState, ParticipantState, ParticipantStep1State, ParticipantStep2State,
    },
};
use k256::{ProjectivePoint, Scalar};
use zeroize::Zeroizing;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionParameters {
    threshold: u32,
    hosts: Vec<[u8; 33]>,
}
impl SessionParameters {
    /// Position in the agreed, ordered host roster.
    pub fn seat_of(&self, host: [u8; 33]) -> Result<usize> {
        self.hosts
            .iter()
            .position(|key| *key == host)
            .ok_or(Error::KeyMismatch)
    }

    pub fn new(threshold: u32, hosts: Vec<[u8; 33]>) -> Result<Self> {
        if threshold == 0 || threshold as usize > hosts.len() || hosts.len() > MAX_PARTICIPANTS {
            return Err(Error::Parameters("1 <= t <= n <= 128"));
        }
        for (i, key) in hosts.iter().enumerate() {
            point(key, false)?;
            if hosts[..i].contains(key) {
                return Err(Error::Parameters("duplicate host key"));
            }
        }
        Ok(Self { threshold, hosts })
    }
    pub fn threshold(&self) -> u32 {
        self.threshold
    }
    /// Normative ChillDKG parameter hash; the ordered host roster is preserved.
    pub fn native_hash(&self) -> [u8; 32] {
        let mut b = self.threshold.to_be_bytes().to_vec();
        for h in &self.hosts {
            b.extend_from_slice(h);
        }
        chilldkg_rs::crypto::tagged_hash("BIP DKG/params_hash", b)
    }
    pub fn host_public_keys(&self) -> &[[u8; 33]] {
        &self.hosts
    }
    pub fn participant_count(&self) -> usize {
        self.hosts.len()
    }
    pub fn points(&self) -> Result<Vec<ProjectivePoint>> {
        self.hosts.iter().map(|v| point(v, false)).collect()
    }
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.threshold.to_be_bytes());
        out.extend_from_slice(&(self.hosts.len() as u32).to_be_bytes());
        for p in &self.hosts {
            out.extend_from_slice(p);
        }
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let t = r.u32()?;
        let n = r.u32()? as usize;
        if n > MAX_PARTICIPANTS {
            return Err(Error::Parameters("too many hosts"));
        }
        let hosts = (0..n).map(|_| r.take()).collect::<Result<Vec<_>>>()?;
        Self::new(t, hosts)
    }
}

/// Public continuation of phase one. The host key is supplied again to step two.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParticipantState1 {
    pub params: SessionParameters,
    pub id: u32,
    pub pubnonce: [u8; 33],
    pub commitment: [u8; 33],
}
impl ParticipantState1 {
    pub fn participant_id(&self) -> u32 {
        self.id
    }
    pub fn parameters(&self) -> &SessionParameters {
        &self.params
    }
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = vec![1];
        self.params.encode(&mut b);
        b.extend_from_slice(&self.id.to_be_bytes());
        b.extend_from_slice(&self.pubnonce);
        b.extend_from_slice(&self.commitment);
        b
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        if r.take::<1>()? != [1] {
            return Err(Error::Encoding("state1 version"));
        }
        let params = SessionParameters::decode(&mut r)?;
        let id = r.u32()?;
        let pubnonce = r.take()?;
        let commitment = r.take()?;
        r.finish()?;
        if id as usize >= params.participant_count() {
            return Err(Error::Parameters("unknown seat"));
        }
        point(&pubnonce, false)?;
        point(&commitment, false)?;
        Ok(Self {
            params,
            id,
            pubnonce,
            commitment,
        })
    }
}
/// Secret-bearing continuation. Only its explicitly zeroizing encoding may be
/// persisted, encrypted and journal-bound by the caller.

/// Public deterministic coordinator continuation; safe to recompute at all seats.
#[derive(Clone)]
pub struct CoordinatorState(CoordinatorStep1State);
impl CoordinatorState {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = vec![1];
        b.extend_from_slice(&Vec::<u8>::from(&self.0.transcript));
        b
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.first() != Some(&1) {
            return Err(Error::Encoding("coordinator state version"));
        }
        let transcript = decode_transcript(&bytes[1..])?;
        let dkg_output = public_output(&transcript)?;
        Ok(Self(CoordinatorStep1State {
            t: transcript.t,
            host_pubkeys: transcript.host_pubkeys.clone(),
            transcript,
            dkg_output,
        }))
    }
}
/// A parsed and fully certificate-verified native RecoveryData byte string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryData {
    native: BackendRecovery,
    bytes: Vec<u8>,
    params: SessionParameters,
    info: ThresholdInfo,
}
impl RecoveryData {
    /// The verified public transcript, in the upstream library's representation.
    pub fn backend(&self) -> &BackendRecovery {
        &self.native
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 4 {
            return Err(Error::Encoding("recovery length"));
        }
        let t = u32::from_be_bytes(
            bytes[..4]
                .try_into()
                .map_err(|_| Error::Encoding("recovery"))?,
        ) as usize;
        if t == 0 || t > MAX_PARTICIPANTS {
            return Err(Error::Parameters("recovery threshold"));
        }
        let fixed = 4 + 33 * t;
        let tail = bytes
            .len()
            .checked_sub(fixed)
            .ok_or(Error::Encoding("recovery length"))?;
        if tail % 162 != 0 {
            return Err(Error::Encoding("recovery length"));
        }
        let n = tail / 162;
        if n == 0 || n > MAX_PARTICIPANTS {
            return Err(Error::Parameters("recovery count"));
        }
        let transcript_len = fixed + 98 * n;
        let transcript = decode_transcript(&bytes[..transcript_len])?;
        let cert = decode_certificate(&bytes[transcript_len..], n)?;
        let params = parameters(&transcript)?;
        let native = BackendRecovery { transcript, cert };
        let public = chilldkg_rs::dkg::coordinator::recovery::recover(&native)?;
        let info = threshold_info(&public)?;
        Ok(Self {
            native,
            bytes: bytes.to_vec(),
            params,
            info,
        })
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
    /// Canonical concatenated CertEQ signatures, in native participant order.
    /// Feeding these to `participant_finalize` checks a retained phase-two
    /// transcript independently of any subsequently equivocated public inputs.
    pub fn certificate(&self) -> &[u8] {
        &self.bytes[self.bytes.len() - 64 * self.params.participant_count()..]
    }
    pub fn parameters(&self) -> &SessionParameters {
        &self.params
    }
    pub fn threshold_info(&self) -> &ThresholdInfo {
        &self.info
    }
}

pub fn threshold_info(out: &CoordinatorDKGOutput) -> Result<ThresholdInfo> {
    ThresholdInfo::new(
        out.t as u32,
        compress_default(&out.threshold_pubkey),
        out.pubshares.iter().map(compress_default).collect(),
    )
}
fn parameters(t: &CertEQTranscript) -> Result<SessionParameters> {
    SessionParameters::new(
        t.t as u32,
        t.host_pubkeys.iter().map(compress_default).collect(),
    )
}
pub fn public_output(transcript: &CertEQTranscript) -> Result<CoordinatorDKGOutput> {
    parameters(transcript)?;
    let mut commitments = transcript.sum_commitment.clone();
    if commitments.len() != transcript.t {
        return Err(Error::Encoding("commitment count"));
    }
    let tweak = tap_tweak_no_script(&commitments[0])?.0;
    commitments[0] += tweak;
    let out = CoordinatorDKGOutput {
        t: transcript.t,
        threshold_pubkey: commitments[0],
        pubshares: (0..transcript.n())
            .map(|id| eval_pub_share(&commitments, id))
            .collect(),
    };
    threshold_info(&out)?;
    Ok(out)
}

pub fn coordinator_step1(
    params: &SessionParameters,
    pmsgs1: &[Vec<u8>],
) -> Result<(CoordinatorState, Vec<u8>)> {
    if pmsgs1.len() != params.participant_count() {
        return Err(Error::Parameters("message count"));
    }
    let msgs = pmsgs1
        .iter()
        .map(|m| decode_pmsg1(m, params))
        .collect::<Result<Vec<_>>>()?;
    let (next, msg) =
        CoordinatorInitialState::new(params.points()?, params.threshold as usize)?.next(msgs)?;
    let next = next.ok_or(Error::Parameters("missing backend continuation"))?;
    threshold_info(&next.dkg_output)?;
    Ok((CoordinatorState(next), encode_cmsg1(&msg)))
}
pub fn coordinator_finalize(
    state: CoordinatorState,
    pmsgs2: &[[u8; 64]],
) -> Result<(Vec<u8>, RecoveryData)> {
    let (_, (msg, _, recovery)) = state
        .0
        .next(pmsgs2.iter().map(|s| ParticipantMsg2 { sig: *s }).collect())?;
    let cert = msg.cert.concat();
    let recovery = validated_recovery(recovery)?;
    Ok((cert, recovery))
}

pub fn validated_recovery(native: BackendRecovery) -> Result<RecoveryData> {
    let mut bytes = Vec::<u8>::from(&native.transcript);
    for sig in native.cert {
        bytes.extend_from_slice(&sig);
    }
    RecoveryData::from_bytes(&bytes)
}
pub fn ack_message(recovery: &RecoveryData, id: u32) -> Vec<u8> {
    let mut msg = b"BIP DKG/recovery acknowledgment".to_vec();
    msg.resize(33, 0);
    msg.extend_from_slice(&id.to_be_bytes());
    msg.extend_from_slice(recovery.as_bytes());
    msg
}
/// Only accepts fully verified RecoveryData; caller persists it before releasing ACK.

pub fn recovery_acks_verify(recovery: &RecoveryData, acks: &[[u8; 64]]) -> Result<()> {
    if acks.len() != recovery.params.participant_count() {
        return Err(Error::Parameters("ACK count"));
    }
    for (id, signature) in acks.iter().enumerate() {
        recovery_ack_verify(recovery, id as u32, *signature)?;
    }
    Ok(())
}
/// Verify one participant's native ACK without implying that all ACKs exist.
pub fn recovery_ack_verify(recovery: &RecoveryData, id: u32, signature: [u8; 64]) -> Result<()> {
    struct Ack {
        key: ProjectivePoint,
        msg: Vec<u8>,
    }
    impl SchnorrVerifier for Ack {
        fn message(&self) -> &[u8] {
            &self.msg
        }
        fn pub_key(&self) -> ProjectivePoint {
            self.key
        }
    }
    let key = recovery
        .params
        .hosts
        .get(id as usize)
        .ok_or(Error::Parameters("ACK seat"))?;
    Ack {
        key: point(key, false)?,
        msg: ack_message(recovery, id),
    }
    .verify(signature)?;
    Ok(())
}

pub fn encode_pmsg1(msg: &ParticipantMsg1) -> Vec<u8> {
    let mut b = Vec::new();
    for p in &msg.commitment {
        b.extend_from_slice(&compress_default(p));
    }
    b.extend_from_slice(&msg.pop);
    b.extend_from_slice(&compress_default(&msg.pubnonce));
    for s in &msg.enc_shares {
        b.extend_from_slice(&s.to_bytes());
    }
    b
}
fn decode_pmsg1(bytes: &[u8], params: &SessionParameters) -> Result<ParticipantMsg1> {
    let t = params.threshold as usize;
    let n = params.participant_count();
    if bytes.len() != 33 * t + 32 * n + 97 {
        return Err(Error::Encoding("pmsg1 length"));
    }
    let mut r = Reader::new(bytes);
    let commitment = (0..t).map(|_| r.point(true)).collect::<Result<Vec<_>>>()?;
    let pop = r.take()?;
    let pubnonce = r.point(false)?;
    let enc_shares = (0..n)
        .map(|_| r.scalar(false))
        .collect::<Result<Vec<_>>>()?;
    r.finish()?;
    Ok(ParticipantMsg1 {
        commitment,
        pop,
        pubnonce,
        enc_shares,
    })
}
fn encode_cmsg1(msg: &CoordinatorMsg1) -> Vec<u8> {
    let mut b = Vec::new();
    for p in msg
        .coms_to_secrets
        .iter()
        .chain(&msg.sum_coms_to_nonconst_terms)
    {
        b.extend_from_slice(&compress_default(p));
    }
    for s in &msg.pops {
        b.extend_from_slice(s);
    }
    for p in &msg.pubnonces {
        b.extend_from_slice(&compress_default(p));
    }
    for s in &msg.enc_secshares {
        b.extend_from_slice(&s.to_bytes());
    }
    b
}
pub fn decode_cmsg1(bytes: &[u8], params: &SessionParameters) -> Result<CoordinatorMsg1> {
    let t = params.threshold as usize;
    let n = params.participant_count();
    if bytes.len() != 162 * n + 33 * (t - 1) {
        return Err(Error::Encoding("cmsg1 length"));
    }
    let mut r = Reader::new(bytes);
    let coms_to_secrets = (0..n).map(|_| r.point(true)).collect::<Result<Vec<_>>>()?;
    let sum_coms_to_nonconst_terms = (1..t).map(|_| r.point(true)).collect::<Result<Vec<_>>>()?;
    let pops = (0..n).map(|_| r.take()).collect::<Result<Vec<_>>>()?;
    let pubnonces = (0..n).map(|_| r.point(false)).collect::<Result<Vec<_>>>()?;
    let enc_secshares = (0..n)
        .map(|_| r.scalar(false))
        .collect::<Result<Vec<_>>>()?;
    r.finish()?;
    Ok(CoordinatorMsg1 {
        coms_to_secrets,
        sum_coms_to_nonconst_terms,
        pops,
        pubnonces,
        enc_secshares,
    })
}
pub fn decode_transcript(bytes: &[u8]) -> Result<CertEQTranscript> {
    if bytes.len() < 4 {
        return Err(Error::Encoding("transcript length"));
    }
    let mut r = Reader::new(bytes);
    let t = r.u32()? as usize;
    if t == 0 || t > MAX_PARTICIPANTS {
        return Err(Error::Parameters("threshold"));
    }
    let tail = bytes
        .len()
        .checked_sub(4 + 33 * t)
        .ok_or(Error::Encoding("transcript length"))?;
    if tail % 98 != 0 {
        return Err(Error::Encoding("transcript length"));
    }
    let n = tail / 98;
    if n < t || n > MAX_PARTICIPANTS {
        return Err(Error::Parameters("transcript count"));
    }
    let sum_commitment = (0..t).map(|_| r.point(true)).collect::<Result<Vec<_>>>()?;
    let host_pubkeys = (0..n).map(|_| r.point(false)).collect::<Result<Vec<_>>>()?;
    let pubnonces = (0..n).map(|_| r.point(false)).collect::<Result<Vec<_>>>()?;
    let enc_secshares = (0..n)
        .map(|_| r.scalar(false))
        .collect::<Result<Vec<_>>>()?;
    r.finish()?;
    let transcript = CertEQTranscript {
        t,
        sum_commitment,
        host_pubkeys,
        pubnonces,
        enc_secshares,
    };
    parameters(&transcript)?;
    Ok(transcript)
}
pub fn decode_certificate(bytes: &[u8], n: usize) -> Result<Vec<[u8; 64]>> {
    if bytes.len() != 64 * n {
        return Err(Error::Encoding("certificate length"));
    }
    bytes
        .chunks_exact(64)
        .map(|b| b.try_into().map_err(|_| Error::Encoding("certificate")))
        .collect()
}

#[cfg(any(test, feature = "test-support"))]
#[path = "../../../tests/support/dkg_participant.rs"]
mod fixture;
#[cfg(any(test, feature = "test-support"))]
pub use fixture::{
    participant_finalize, participant_recover, participant_step1, participant_step2,
    recovery_ack_sign, HostSecret, ParticipantOutput, ParticipantState2,
};
