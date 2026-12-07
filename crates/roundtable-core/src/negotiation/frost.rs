//! Pinned FROST formation, separated from pre-existing account-key negotiation.
use super::{
    codec::{a, b, encode, hash, t, u, Value},
    types::Cbor,
    *,
};
use crate::spend_verification::frost::{dkg, ThresholdInfo};
use crate::spend_verification::script::frost::RangedFrost;
use bitcoin::secp256k1::PublicKey;
use std::collections::{BTreeMap, BTreeSet};

/// Observable checkpoints in an all-seat FROST ceremony.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrostFormationStage {
    /// Waiting for every member's authenticated host key.
    CollectingMembers,
    /// Waiting for all members to accept the exact setup transcript.
    AgreeingSetup,
    /// Publishing native ChillDKG first-round contributions.
    GeneratingShares,
    /// Certifying the shared ChillDKG result.
    CertifyingShares,
    /// Validating and retaining the common recovery data.
    RetainingRecovery,
    /// Waiting for explicit human approval of the final wallet policy.
    ReviewingPolicy,
    /// Waiting for local recovery-file readback verification.
    SavingRecovery,
    /// All local activation gates are satisfied.
    Ready,
    /// Authenticated conflicting evidence stops formation.
    Conflict,
    /// A participant refused formation.
    Rejected,
}
/// Public formation progress; no private DKG state is exposed.
#[derive(Clone, Debug)]
pub struct FrostFormationReview {
    /// Current checkpoint.
    pub stage: FrostFormationStage,
    /// Required total member count.
    pub members: u8,
    /// Authenticated host-key offers received.
    pub offers: u8,
    /// Exact setup votes received.
    pub setup_approvals: u8,
    /// Native first-round messages received.
    pub round1: u8,
    /// Native certification messages received.
    pub round2: u8,
    /// Verified recovery acknowledgements received.
    pub recovery_acks: u8,
    /// Explicit final wallet approvals received.
    pub final_approvals: u8,
    /// This installation read back the exact validated recovery file.
    pub backup_verified: bool,
    /// This installation recovered and checked its own share.
    pub recovery_verified: bool,
    /// A native round2 escaped; retain this installation until certified recovery is saved.
    /// This is expected during active key generation and is independent of Conflict/Rejected.
    pub retirement_blocked: bool,
    /// Seats still needed at the current checkpoint.
    pub pending_seats: Vec<u8>,
    /// Exact setup digest for an out-of-band roster comparison.
    pub setup_digest: Option<Id>,
    /// Native ChillDKG parameters hash for independent comparison.
    pub params_hash: Option<Id>,
}
/// A typed authenticated action in the FROST formation channel.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FrostAction {
    /// Publish a full-parity host key and exact supported profile.
    HostOffer {
        /// Compressed native host public key.
        host: [u8; 33],
        /// Canonical pinned capability manifest.
        manifest: Vec<u8>,
    },
    /// Accept the exact all-seat setup transcript before DKG.
    SetupAccept {
        /// Exact setup transcript digest.
        setup_digest: Id,
    },
    /// Native ChillDKG first-round contribution.
    Round1 {
        /// Exact setup transcript digest.
        setup_digest: Id,
        /// Canonical native first-round message.
        message: Vec<u8>,
    },
    /// Native ChillDKG certificate contribution.
    Round2 {
        /// Exact setup transcript digest.
        setup_digest: Id,
        /// Exact recomputed coordinator first-round transcript.
        transcript: Id,
        /// Native certificate contribution.
        message: [u8; 64],
    },
    /// Publish a fully validated native recovery result.
    Recovery {
        /// Exact setup transcript digest.
        setup_digest: Id,
        /// Canonical native recovery data including certificate.
        data: Vec<u8>,
    },
    /// Native acknowledgement after durable local recovery validation.
    RecoveryAck {
        /// Exact setup transcript digest.
        setup_digest: Id,
        /// Digest of the exact native recovery data.
        recovery: Id,
        /// Native host signature acknowledging recovery data.
        signature: [u8; 64],
    },
    /// Final wallet policy and per-seat encrypted table roots.
    Candidate {
        /// Exact setup transcript digest.
        setup_digest: Id,
        /// Digest of the certified native recovery data.
        recovery: Id,
        /// Complete final policy and coordination roster.
        configuration: Configuration,
        /// Table-root ciphertext for every seat, including founder.
        root_boxes: Vec<Vec<u8>>,
    },
    /// Human approval of an exact final candidate, including root boxes.
    FinalApproval {
        /// Exact setup transcript digest.
        setup_digest: Id,
        /// Digest of certified recovery data.
        recovery: Id,
        /// Exact final configuration digest.
        configuration: Id,
        /// Semantic digest of the signed candidate and its root boxes.
        candidate: Id,
    },
}
/// Authenticated context common to every FROST formation action.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FrostCore {
    /// Immutable original intent identity.
    pub setup: Id,
    /// Zero-based authenticated seat.
    pub seat: u8,
    /// Semantic identity of that seat's original claim.
    pub claim: Id,
    /// Typed formation contribution.
    pub action: FrostAction,
}
impl FrostAction {
    /// Stable action discriminator within wire kind 8.
    pub fn kind(&self) -> u8 {
        match self {
            Self::HostOffer { .. } => 0,
            Self::SetupAccept { .. } => 1,
            Self::Round1 { .. } => 2,
            Self::Round2 { .. } => 3,
            Self::Recovery { .. } => 4,
            Self::RecoveryAck { .. } => 5,
            Self::Candidate { .. } => 6,
            Self::FinalApproval { .. } => 7,
        }
    }
    fn value(&self) -> Value {
        match self {
            Self::HostOffer { host, manifest } => a([u(0u8), b(host), b(manifest)]),
            Self::SetupAccept { setup_digest } => a([u(1u8), b(setup_digest)]),
            Self::Round1 {
                setup_digest,
                message,
            } => a([u(2u8), b(setup_digest), b(message)]),
            Self::Round2 {
                setup_digest,
                transcript,
                message,
            } => a([u(3u8), b(setup_digest), b(transcript), b(message)]),
            Self::Recovery { setup_digest, data } => a([u(4u8), b(setup_digest), b(data)]),
            Self::RecoveryAck {
                setup_digest,
                recovery,
                signature,
            } => a([u(5u8), b(setup_digest), b(recovery), b(signature)]),
            Self::Candidate {
                setup_digest,
                recovery,
                configuration,
                root_boxes,
            } => a([
                u(6u8),
                b(setup_digest),
                b(recovery),
                configuration.value(),
                a(root_boxes.iter().map(b)),
            ]),
            Self::FinalApproval {
                setup_digest,
                recovery,
                configuration,
                candidate,
            } => a([
                u(7u8),
                b(setup_digest),
                b(recovery),
                b(configuration),
                b(candidate),
            ]),
        }
    }
    fn parse(v: &Value) -> Result<Self, Error> {
        let l = v.list(5)?;
        let kind = l.first().ok_or(Error::Malformed)?.uint(0, 7)?;
        let f = v.array(match kind {
            1 => 2,
            0 | 2 | 4 => 3,
            3 | 5 => 4,
            _ => 5,
        })?;
        Ok(match kind {
            0 => {
                let host = f[1].fixed()?;
                PublicKey::from_slice(&host).map_err(|_| Error::Malformed)?;
                let manifest = f[2].bytes(1, 1024)?.to_vec();
                if manifest != capability_manifest() {
                    return Err(Error::Unsupported);
                }
                Self::HostOffer { host, manifest }
            }
            1 => Self::SetupAccept {
                setup_digest: f[1].fixed()?,
            },
            2 => Self::Round1 {
                setup_digest: f[1].fixed()?,
                message: f[2].bytes(1, 1024)?.to_vec(),
            },
            3 => Self::Round2 {
                setup_digest: f[1].fixed()?,
                transcript: f[2].fixed()?,
                message: f[3].fixed()?,
            },
            4 => Self::Recovery {
                setup_digest: f[1].fixed()?,
                data: f[2].bytes(1, 1024)?.to_vec(),
            },
            5 => Self::RecoveryAck {
                setup_digest: f[1].fixed()?,
                recovery: f[2].fixed()?,
                signature: f[3].fixed()?,
            },
            6 => Self::Candidate {
                setup_digest: f[1].fixed()?,
                recovery: f[2].fixed()?,
                configuration: Configuration::parse(&f[3])?,
                root_boxes: f[4]
                    .list(5)?
                    .iter()
                    .map(|v| v.bytes(99, 1024).map(Vec::from))
                    .collect::<Result<_, _>>()?,
            },
            _ => Self::FinalApproval {
                setup_digest: f[1].fixed()?,
                recovery: f[2].fixed()?,
                configuration: f[3].fixed()?,
                candidate: f[4].fixed()?,
            },
        })
    }
}
impl Cbor for FrostCore {
    fn value(&self) -> Value {
        a([
            u(1u8),
            b(self.setup),
            u(self.seat),
            b(self.claim),
            self.action.value(),
        ])
    }
    fn parse(v: &Value) -> Result<Self, Error> {
        let f = v.array(5)?;
        if f[0].uint(1, 1)? != 1 {
            return Err(Error::Malformed);
        }
        Ok(Self {
            setup: f[1].fixed()?,
            seat: f[2].uint(0, 4)? as u8,
            claim: f[3].fixed()?,
            action: FrostAction::parse(&f[4])?,
        })
    }
}
/// Canonical manifest binding both cryptographic pins and the wallet profile.
pub fn capability_manifest() -> Vec<u8> {
    encode(&a([
        u(1u8),
        t(crate::spend_verification::frost::PROFILE),
        t(crate::spend_verification::frost::BIP445_COMMIT),
        t(crate::spend_verification::frost::CHILLDKG_COMMIT),
        t("chilldkg-rs/0.7.0"),
        b(crate::spend_verification::frost::CHILLDKG_ARCHIVE),
        u(0u8),
        t("Roundtable/FROST/BIP445/HDChain/v1"),
        t("MDK/FROST/ChillHost/v1"),
        t("IntentCore.wallet"),
        u(1u8),
        a([u(5u8), u(32u8), u(32u8), u(16384u32)]),
    ]))
}
pub fn profile_id() -> Id {
    hash("FrostProfile/v1", &b(capability_manifest()))
}
pub fn check_intent(intent: &IntentCore) -> Result<(), Error> {
    if !intent.choice.frost()
        || !matches!((intent.threshold, intent.members), (2, 2) | (2, 3) | (3, 5))
        || !matches!(intent.chain.network, 2 | 3)
        || intent.minimums.inputs > 32
        || intent.minimums.outputs > 32
        || intent.minimums.psbt_bytes > 16384
    {
        return Err(Error::Unsupported);
    }
    Ok(())
}
pub fn setup_digest(intent: &Wire, claims: &[Wire], offers: &[Wire]) -> Result<Id, Error> {
    if claims.len() != intent.intent()?.members as usize || offers.len() != claims.len() {
        return Err(Error::Dependency);
    }
    Ok(hash(
        "FrostSetup/v1",
        &a([
            b(intent.intent()?.id()),
            b(capability_manifest()),
            a(claims
                .iter()
                .map(|w| b(w.subject().map(|s| s.id).unwrap_or([0; 32])))),
            a(offers
                .iter()
                .map(|w| b(w.subject().map(|s| s.id).unwrap_or([0; 32])))),
        ]),
    ))
}
pub fn recovery_id(data: &[u8]) -> Id {
    hash("FrostRecovery/v1", &b(data))
}
pub fn transcript_id(data: &[u8]) -> Id {
    hash("FrostDkgTranscript/v1", &b(data))
}
// Native validation checks the certificate and the complete public-share
// polynomial. Repeated UI snapshots must not redo that expensive operation.
// This bounded cache contains only public, fully validated recovery objects;
// exact raw-byte equality (including all host keys and native parameters) is
// required. Each caller still verifies its authenticated Roundtable bindings.
thread_local! {
    static VALIDATED_RECOVERY: std::cell::RefCell<Vec<(Vec<u8>,dkg::RecoveryData)>> = const { std::cell::RefCell::new(Vec::new()) };
}
#[doc(hidden)]
pub fn validated_recovery(data: &[u8]) -> Result<dkg::RecoveryData, Error> {
    if data.is_empty() || data.len() > 1024 {
        return Err(Error::Bounds);
    }
    if let Some(result) = VALIDATED_RECOVERY.with(|cache| {
        cache
            .borrow()
            .iter()
            .find(|(raw, _)| raw.as_slice() == data)
            .map(|(_, r)| r.clone())
    }) {
        return Ok(result);
    }
    let result = dkg::RecoveryData::from_bytes(data).map_err(|_| Error::Unauthorized)?;
    VALIDATED_RECOVERY.with(|cache| {
        let mut cache = cache.borrow_mut();
        if cache.len() == 8 {
            cache.remove(0);
        }
        cache.push((data.to_vec(), result.clone()));
    });
    Ok(result)
}
pub struct Evidence {
    pub claims: Vec<Wire>,
    pub stages: BTreeMap<(u8, u8), Wire>,
    pub params: Option<dkg::SessionParameters>,
    pub setup: Option<Id>,
    pub recovery: Option<dkg::RecoveryData>,
    pub candidate: Option<Wire>,
    pub configuration: Option<Configuration>,
}
impl Evidence {
    pub fn collect(intent: &Wire, originals: &[Wire]) -> Result<Self, Error> {
        let ic = intent.intent()?;
        check_intent(ic)?;
        // The intent and each claim are verified once here, and every message
        // after them only for itself.
        intent.verify(intent, &[])?;
        let n = ic.members as usize;
        let mut claims = BTreeMap::new();
        let mut stages = BTreeMap::new();
        let mut authorities = BTreeSet::new();
        for w in originals {
            if let Wire::Claim { core, .. } = w {
                w.verify_own(intent, &[])?;
                if let Some(old) = claims.insert(core.seat, w.clone()) {
                    if old.subject() != w.subject() {
                        return Err(Error::Conflict);
                    }
                }
            }
        }
        for claim in claims.values() {
            let Wire::Claim { core, .. } = claim else {
                unreachable!()
            };
            for k in [core.coordination, core.publisher] {
                if !authorities.insert(k) {
                    return Err(Error::Conflict);
                }
            }
        }
        let claims = claims.into_values().collect::<Vec<_>>();
        for w in originals {
            if let Wire::Frost { core, .. } = w {
                w.verify_own(intent, &claims)?;
                let slot = (core.action.kind(), core.seat);
                if let Some(old) = stages.insert(slot, w.clone()) {
                    if old.subject() != w.subject() {
                        return Err(Error::Conflict);
                    }
                }
            }
        }
        let mut out = Self {
            claims,
            stages,
            params: None,
            setup: None,
            recovery: None,
            candidate: None,
            configuration: None,
        };
        if out.claims.len() != n || out.count(0) != n {
            return Ok(out);
        }
        let offers = (0..n)
            .map(|i| {
                out.stages
                    .get(&(0, i as u8))
                    .cloned()
                    .ok_or(Error::Dependency)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let hosts = offers
            .iter()
            .map(|w| match w {
                Wire::Frost {
                    core:
                        FrostCore {
                            action: FrostAction::HostOffer { host, .. },
                            ..
                        },
                    ..
                } => Ok(*host),
                _ => Err(Error::Malformed),
            })
            .collect::<Result<Vec<_>, _>>()?;
        let params = dkg::SessionParameters::new(ic.threshold as u32, hosts)
            .map_err(|_| Error::Unauthorized)?;
        let setup = setup_digest(intent, &out.claims, &offers)?;
        out.params = Some(params.clone());
        out.setup = Some(setup);
        for w in out.stages.values() {
            let Wire::Frost { core, .. } = w else {
                unreachable!()
            };
            let bound = match &core.action {
                FrostAction::HostOffer { .. } => continue,
                FrostAction::SetupAccept { setup_digest }
                | FrostAction::Round1 { setup_digest, .. }
                | FrostAction::Round2 { setup_digest, .. }
                | FrostAction::Recovery { setup_digest, .. }
                | FrostAction::RecoveryAck { setup_digest, .. }
                | FrostAction::Candidate { setup_digest, .. }
                | FrostAction::FinalApproval { setup_digest, .. } => *setup_digest,
            };
            if bound != setup {
                return Err(Error::Unauthorized);
            }
        }
        for w in out.stages.values() {
            if let Wire::Frost {
                core:
                    FrostCore {
                        action: FrostAction::Recovery { data, .. },
                        ..
                    },
                ..
            } = w
            {
                if let Some(old) = out.recovery.as_ref() {
                    if old.as_bytes() != data {
                        return Err(Error::Conflict);
                    }
                    continue;
                }
                let r = validated_recovery(data)?;
                if r.parameters() != &params {
                    return Err(Error::Unauthorized);
                }
                out.recovery = Some(r);
            }
        }
        if let Some(recovery) = &out.recovery {
            let rid = recovery_id(recovery.as_bytes());
            for w in out.stages.values() {
                if let Wire::Frost {
                    core:
                        FrostCore {
                            action: FrostAction::RecoveryAck { recovery, .. },
                            ..
                        },
                    ..
                } = w
                {
                    if *recovery != rid {
                        return Err(Error::Unauthorized);
                    }
                }
            }
            if let Some(candidate) = out.stages.get(&(6, 0)) {
                let Wire::Frost {
                    core:
                        FrostCore {
                            action:
                                FrostAction::Candidate {
                                    configuration,
                                    root_boxes,
                                    recovery: bound,
                                    ..
                                },
                            ..
                        },
                    ..
                } = candidate
                else {
                    unreachable!()
                };
                let expected =
                    configuration_for(ic, &out.claims, &params, recovery.threshold_info())?;
                if configuration != &expected || *bound != rid || root_boxes.len() != n {
                    return Err(Error::Unauthorized);
                }
                out.configuration = Some(configuration.clone());
                out.candidate = Some(candidate.clone());
            }
        }
        Ok(out)
    }
    pub fn count(&self, kind: u8) -> usize {
        self.stages.keys().filter(|(k, _)| *k == kind).count()
    }
    pub fn get(&self, kind: u8, seat: u8) -> Option<&Wire> {
        self.stages.get(&(kind, seat))
    }
    pub fn all_acks(&self) -> Result<bool, Error> {
        let Some(r) = &self.recovery else {
            return Ok(false);
        };
        if self.count(5) != self.claims.len() {
            return Ok(false);
        }
        let signatures = (0..self.claims.len())
            .map(|i| match self.get(5, i as u8) {
                Some(Wire::Frost {
                    core:
                        FrostCore {
                            action: FrostAction::RecoveryAck { signature, .. },
                            ..
                        },
                    ..
                }) => Ok(*signature),
                _ => Err(Error::Dependency),
            })
            .collect::<Result<Vec<_>, _>>()?;
        dkg::recovery_acks_verify(r, &signatures).map_err(|_| Error::Unauthorized)?;
        Ok(true)
    }
}
pub fn configuration_for(
    ic: &IntentCore,
    claims: &[Wire],
    params: &dkg::SessionParameters,
    info: &ThresholdInfo,
) -> Result<Configuration, Error> {
    let mut members = Vec::new();
    for (seat, w) in claims.iter().enumerate() {
        let Wire::Claim { core, .. } = w else {
            return Err(Error::Malformed);
        };
        if core.seat as usize != seat {
            return Err(Error::Unauthorized);
        }
        members.push((
            core.clone(),
            KeyBinding::Frost {
                host: PublicKey::from_slice(&params.host_public_keys()[seat])
                    .map_err(|_| Error::Malformed)?,
                root: PublicKey::from_slice(&info.root()).map_err(|_| Error::Malformed)?,
                share: PublicKey::from_slice(&info.public_shares()[seat])
                    .map_err(|_| Error::Malformed)?,
            },
        ));
    }
    let mut limits = Limits::CEILINGS;
    limits.inputs = 32;
    limits.outputs = 32;
    limits.psbt_bytes = 16384;
    let c = Configuration {
        setup: ic.id(),
        choice: ic.choice,
        members,
        limits,
        recipients: vec![0, 1, 2, 3, 4],
        behaviors: ic.behaviors.clone(),
    };
    c.check(ic, ic.id())?;
    Ok(c)
}
pub fn project(intent: &IntentCore, configuration: &Configuration) -> Result<RangedFrost, Error> {
    check_intent(intent)?;
    configuration.check(intent, intent.id())?;
    if !configuration.choice.frost() {
        return Err(Error::Unsupported);
    }
    let mut root = None;
    let mut shares = Vec::new();
    let mut hosts = BTreeSet::new();
    for (_, binding) in &configuration.members {
        let KeyBinding::Frost {
            host,
            root: p,
            share,
        } = binding
        else {
            return Err(Error::Malformed);
        };
        if root.is_some_and(|old| old != p.serialize()) || !hosts.insert(host.serialize()) {
            return Err(Error::Malformed);
        }
        root = Some(p.serialize());
        shares.push(share.serialize());
    }
    let info = ThresholdInfo::new(
        intent.threshold as u32,
        root.ok_or(Error::Malformed)?,
        shares,
    )
    .map_err(|_| Error::Malformed)?;
    let network =
        crate::Network::from_negotiation_chain(&intent.chain).ok_or(Error::Unsupported)?;
    RangedFrost::new(network.bitcoin(), info).map_err(|_| Error::Malformed)
}
thread_local! {
    // At most 8 * 65,526 canonical public bytes; no secret shares or nonces.
    static VALIDATED_ARCHIVES: std::cell::RefCell<Vec<Vec<u8>>> = const { std::cell::RefCell::new(Vec::new()) };
}
pub(crate) fn verify_archive(
    intent: &Wire,
    configuration: &Configuration,
    claims: &[Wire],
    artifacts: &[Wire],
) -> Result<(), Error> {
    let raw = Wire::FrostAgreement {
        intent: Box::new(intent.clone()),
        configuration: configuration.clone(),
        claims: claims.to_vec(),
        artifacts: artifacts.to_vec(),
    }
    .encode();
    if raw.len() > 65526 {
        return Err(Error::Bounds);
    }
    if VALIDATED_ARCHIVES.with(|cache| cache.borrow().iter().any(|old| *old == raw)) {
        return Ok(());
    }
    verify_archive_uncached(intent, configuration, claims, artifacts)?;
    VALIDATED_ARCHIVES.with(|cache| {
        let mut cache = cache.borrow_mut();
        if cache.len() == 8 {
            cache.remove(0);
        }
        cache.push(raw);
    });
    Ok(())
}
fn verify_archive_uncached(
    intent: &Wire,
    configuration: &Configuration,
    claims: &[Wire],
    artifacts: &[Wire],
) -> Result<(), Error> {
    intent.verify(intent, &[])?;
    let mut originals = claims.to_vec();
    originals.extend_from_slice(artifacts);
    let e = Evidence::collect(intent, &originals)?;
    let n = intent.intent()?.members as usize;
    if e.claims.len() != n
        || e.count(1) != n
        || e.count(2) != n
        || e.count(3) != n
        || e.count(4) != n
        || !e.all_acks()?
        || e.configuration.as_ref() != Some(configuration)
        || e.count(7) != n
    {
        return Err(Error::Dependency);
    }
    if claims != e.claims.as_slice()
        || artifacts.len() != e.stages.len()
        || artifacts
            .iter()
            .map(Wire::subject)
            .ne(e.stages.values().map(Wire::subject))
    {
        return Err(Error::Malformed);
    }
    let setup = e.setup.ok_or(Error::Dependency)?;
    let params = e.params.as_ref().ok_or(Error::Dependency)?;
    let pmsgs = (0..n)
        .map(|i| match e.get(2, i as u8) {
            Some(Wire::Frost {
                core:
                    FrostCore {
                        action: FrostAction::Round1 { message, .. },
                        ..
                    },
                ..
            }) => Ok(message.clone()),
            _ => Err(Error::Dependency),
        })
        .collect::<Result<Vec<_>, _>>()?;
    let (cs, cmsg) = dkg::coordinator_step1(params, &pmsgs).map_err(|_| Error::Unauthorized)?;
    let td = transcript_id(&cmsg);
    let pmsgs = (0..n)
        .map(|i| match e.get(3, i as u8) {
            Some(Wire::Frost {
                core:
                    FrostCore {
                        action:
                            FrostAction::Round2 {
                                message,
                                transcript,
                                ..
                            },
                        ..
                    },
                ..
            }) if *transcript == td => Ok(*message),
            _ => Err(Error::Unauthorized),
        })
        .collect::<Result<Vec<_>, _>>()?;
    let (_, r) = dkg::coordinator_finalize(cs, &pmsgs).map_err(|_| Error::Unauthorized)?;
    if Some(r.as_bytes()) != e.recovery.as_ref().map(|r| r.as_bytes()) {
        return Err(Error::Unauthorized);
    }
    for i in 0..n {
        match e.get(7, i as u8) {
            Some(Wire::Frost {
                core:
                    FrostCore {
                        action:
                            FrostAction::FinalApproval {
                                setup_digest,
                                recovery,
                                configuration: id,
                                candidate,
                            },
                        ..
                    },
                ..
            }) if *setup_digest == setup
                && *recovery == recovery_id(r.as_bytes())
                && *id == configuration.id()
                && Some(*candidate)
                    == e.candidate.as_ref().and_then(Wire::subject).map(|s| s.id) => {}
            _ => return Err(Error::Unauthorized),
        }
    }
    project(intent.intent()?, configuration)?;
    Ok(())
}
pub fn assemble_archive(intent: &Wire, originals: &[Wire]) -> Result<Option<Wire>, Error> {
    let e = Evidence::collect(intent, originals)?;
    let Some(configuration) = e.configuration else {
        return Ok(None);
    };
    let artifacts = e.stages.into_values().collect::<Vec<_>>();
    match verify_archive(intent, &configuration, &e.claims, &artifacts) {
        Ok(()) => Ok(Some(Wire::FrostAgreement {
            intent: Box::new(intent.clone()),
            configuration,
            claims: e.claims,
            artifacts,
        })),
        Err(Error::Dependency) => Ok(None),
        Err(e) => Err(e),
    }
}
