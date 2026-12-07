use super::codec::{a, b, decode, encode, hash, u, Value};
use super::types::Cbor;
use super::*;
use bitcoin::secp256k1::{schnorr::Signature, Message as Digest, XOnlyPublicKey};

/// Signature bytes are BIP340 signatures over a role-separated tagged digest.
pub type SignatureBytes = [u8; 64];

/// An authenticated packet family; agreement archives are never transport packets.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Wire {
    #[cfg(feature = "experimental-frost")]
    /// Typed authenticated FROST formation contribution.
    Frost {
        /// Setup, seat, claim and typed native action.
        core: FrostCore,
        /// Coordination-key signature over the semantic action.
        signature: SignatureBytes,
    },
    #[cfg(feature = "experimental-frost")]
    /// Complete common FROST recovery archive for every seat.
    FrostAgreement {
        /// Original signed setup intent.
        intent: Box<Wire>,
        /// Unanimously approved final wallet policy.
        configuration: Configuration,
        /// Ordered authenticated membership claims.
        claims: Vec<Wire>,
        /// Canonical typed formation transcript and final approvals.
        artifacts: Vec<Wire>,
    },
    /// Founder-authenticated immutable intent.
    Intent {
        /// All committed intent fields.
        core: IntentCore,
        /// Founder coordination signature.
        signature: SignatureBytes,
    },
    /// Compact standalone seat authority proof.
    Claim {
        /// Public seat binding.
        core: ClaimCore,
        /// Invitation possession signature, absent only for founder.
        invitation: Option<SignatureBytes>,
        /// Coordination possession signature.
        coordination: SignatureBytes,
        /// Publisher possession signature.
        publisher: SignatureBytes,
    },
    /// Immutable capability offer under a verified claim.
    Offer {
        /// Public requirements and alternatives.
        core: OfferCore,
        /// Claimed coordination-key signature.
        signature: SignatureBytes,
    },
    /// Founder's one final candidate, without implicit approval.
    Candidate {
        /// Exact selected configuration.
        configuration: Configuration,
        /// Every original offer identity in seat order.
        offers: Vec<Id>,
        /// NIP44 binary table-root boxes in invitee seat order.
        root_boxes: Vec<Vec<u8>>,
        /// Founder signature binding the core and exact encrypted boxes.
        signature: SignatureBytes,
    },
    /// One seat's irreversible final configuration approval.
    Approval {
        /// Exact setup identity.
        setup: Id,
        /// Approving seat.
        seat: u8,
        /// Standalone authority claim identity.
        claim: Id,
        /// Exact approved configuration identity.
        configuration: Id,
        /// Coordination-key signature.
        signature: SignatureBytes,
    },
    /// A setup refusal, usable before enrollment.
    Reject {
        /// Invitation or coordination authority binding.
        authority: Authority,
        /// Bounded diagnostic; it does not condition veto authority.
        reason: RejectReason,
        /// Optional final candidate being refused.
        candidate: Option<Id>,
        /// Sorted distinct optional evidence references, at most four.
        references: Vec<Id>,
        /// Signature under the selected authority role.
        signature: SignatureBytes,
    },
    /// Acknowledgement of durable storage, never consent.
    Receipt {
        /// Receipt signer authority binding.
        authority: Authority,
        /// One to eight sorted distinct known semantic subjects.
        subjects: Vec<Subject>,
        /// Signature under the selected authority role.
        signature: SignatureBytes,
    },
    /// Portable self-contained unanimous public agreement, archive/export only.
    Agreement {
        /// Original signed intent.
        intent: Box<Wire>,
        /// Exact shared configuration.
        configuration: Configuration,
        /// Standalone signed claims in seat order.
        claims: Vec<Wire>,
        /// All final approvals in seat order.
        approvals: Vec<Wire>,
        /// Founder candidate, including every seat's table-root box.
        candidate: Box<Wire>,
    },
}

/// Bounded rejection diagnostics; authenticity alone determines refusal authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum RejectReason {
    /// Explicit user refusal.
    UserRefused = 0,
    /// A known offer lacks a mandatory operating behavior.
    NoCommonBehavior = 1,
    /// Frozen offers have no permitted common configuration.
    NoCommonOffer = 2,
    /// The final candidate failed exact local admission.
    CandidateAdmissionFailed = 3,
    /// A founder-authenticated candidate violates the committed rules.
    InvalidCandidate = 4,
    /// Local requirements cannot support the authenticated intent.
    UnsupportedIntent = 5,
    /// Incompatible authenticated statements were witnessed.
    AuthorityConflict = 6,
    /// A definite artifact/policy capacity is unsupported.
    ResourceLimit = 7,
}
impl RejectReason {
    fn parse(v: &Value) -> Result<Self, Error> {
        Ok(match v.uint(0, 7)? {
            0 => Self::UserRefused,
            1 => Self::NoCommonBehavior,
            2 => Self::NoCommonOffer,
            3 => Self::CandidateAdmissionFailed,
            4 => Self::InvalidCandidate,
            5 => Self::UnsupportedIntent,
            6 => Self::AuthorityConflict,
            _ => Self::ResourceLimit,
        })
    }
}

/// Invitation or claim-bound authority for early rejection and storage receipts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Authority {
    /// Exact setup identity.
    pub setup: Id,
    /// Authority's seat.
    pub seat: u8,
    /// True for invitation possession; false for coordination authority.
    pub invitation: bool,
    /// Claimed coordination binding; absent for invitation or early founder.
    pub claim: Option<Id>,
}
impl Authority {
    fn fields(&self) -> [Value; 4] {
        [
            b(self.setup),
            u(self.seat),
            u(if self.invitation { 0u8 } else { 1u8 }),
            optional(self.claim),
        ]
    }
    fn parse(f: &[Value]) -> Result<Self, Error> {
        let out = Self {
            setup: f[0].fixed()?,
            seat: f[1].uint(0, 19)? as u8,
            invitation: f[2].uint(0, 1)? == 0,
            claim: reference(&f[3])?,
        };
        if (out.invitation && (out.seat == 0 || out.claim.is_some()))
            || (!out.invitation && out.seat != 0 && out.claim.is_none())
        {
            return Err(Error::Malformed);
        }
        Ok(out)
    }
    #[doc(hidden)]
    pub fn role(&self) -> &'static str {
        if self.invitation {
            "invitation"
        } else {
            "coordination"
        }
    }
}

/// One bounded receipt subject. Rejection subjects use logical refusal IDs.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Subject {
    /// Wire kind 0..5 or 7; receipts cannot themselves be acknowledged.
    pub kind: u8,
    /// Semantic object ID, independent of signature/ciphertext randomness.
    pub id: Id,
}
fn optional(v: Option<Id>) -> Value {
    v.map_or_else(|| b([]), b)
}
fn reference(v: &Value) -> Result<Option<Id>, Error> {
    let b = v.bytes(0, 32)?;
    if b.is_empty() {
        Ok(None)
    } else {
        Ok(Some(v.fixed()?))
    }
}

fn check_signature(
    kind: &str,
    role: &str,
    value: &Value,
    key: Id,
    sig: SignatureBytes,
) -> Result<(), Error> {
    let public = XOnlyPublicKey::from_slice(&key).map_err(|_| Error::Unauthorized)?;
    let signature = Signature::from_slice(&sig).map_err(|_| Error::Unauthorized)?;
    crate::crypto::verifier()
        .verify_schnorr(
            &signature,
            &Digest::from_digest(hash(&format!("Sign/{kind}/{role}"), value)),
            &public,
        )
        .map_err(|_| Error::Unauthorized)
}
/// Commit a fresh shared private formation secret, never a password.
pub fn formation_commitment(secret: &[u8; 32]) -> Id {
    hash("FormationSecret", &b(secret))
}
/// Commit the independent later table root.
pub fn root_commitment(root: &[u8; 32]) -> Id {
    hash("TableRoot", &b(root))
}

impl IntentCore {
    /// Exact tagged identity of this immutable intent.
    pub fn id(&self) -> Id {
        hash("Intent", &self.value())
    }
}
impl ClaimCore {
    /// Exact identity of this standalone claim statement.
    pub fn id(&self) -> Id {
        hash("Claim", &self.value())
    }
}
impl OfferCore {
    /// Exact identity of this frozen offer.
    pub fn id(&self) -> Id {
        hash("Offer", &self.value())
    }
}
impl Configuration {
    /// Exact final shared-wallet commitment.
    pub fn id(&self) -> Id {
        hash("Configuration", &self.value())
    }
    /// Canonical public configuration bytes, without signatures or unused offers.
    pub fn encode(&self) -> Vec<u8> {
        encode(&self.value())
    }
}

/// Authenticated dependencies for a batch of public messages from one setup.
/// The references keep the exact verified intent and claims immutable for the batch.
pub struct VerifiedSetup<'a> {
    intent: &'a Wire,
    claims: &'a [Wire],
}

impl<'a> VerifiedSetup<'a> {
    pub fn new(intent: &'a Wire, claims: &'a [Wire]) -> Result<Self, Error> {
        intent.intent()?;
        intent.verify(intent, &[])?;
        for claim in claims {
            if !matches!(claim, Wire::Claim { .. }) {
                return Err(Error::Malformed);
            }
            claim.check(intent, &[], false)?;
        }
        Ok(Self { intent, claims })
    }

    pub fn verify(&self, wire: &Wire) -> Result<(), Error> {
        if wire == self.intent || (matches!(wire, Wire::Claim { .. }) && self.claims.contains(wire))
        {
            return Ok(());
        }
        wire.check(self.intent, self.claims, false)
    }
}

impl Wire {
    /// Closed wire discriminator.
    pub fn kind(&self) -> u8 {
        match self {
            #[cfg(feature = "experimental-frost")]
            Self::Frost { .. } => 8,
            #[cfg(feature = "experimental-frost")]
            Self::FrostAgreement { .. } => 9,
            Self::Intent { .. } => 0,
            Self::Claim { .. } => 1,
            Self::Offer { .. } => 2,
            Self::Candidate { .. } => 3,
            Self::Approval { .. } => 4,
            Self::Reject { .. } => 5,
            Self::Receipt { .. } => 6,
            Self::Agreement { .. } => 7,
        }
    }
    /// Maximum canonical byte count for this family.
    pub fn byte_limit(kind: u8) -> Result<usize, Error> {
        [8192, 512, 4096, 16384, 256, 512, 1024, 65536, 8192, 65526]
            .get(kind as usize)
            .copied()
            .ok_or(Error::Malformed)
    }
    #[doc(hidden)]
    pub fn core(&self) -> Value {
        match self {
            #[cfg(feature = "experimental-frost")]
            Self::Frost { core, .. } => core.value(),
            #[cfg(feature = "experimental-frost")]
            Self::FrostAgreement { configuration, .. } => configuration.value(),
            Self::Intent { core, .. } => core.value(),
            Self::Claim { core, .. } => core.value(),
            Self::Offer { core, .. } => core.value(),
            Self::Candidate {
                configuration,
                offers,
                ..
            } => a([
                b(configuration.setup),
                configuration.value(),
                a(offers.iter().map(b)),
            ]),
            Self::Approval {
                setup,
                seat,
                claim,
                configuration,
                ..
            } => a([b(setup), u(*seat), b(claim), b(configuration)]),
            Self::Reject {
                authority,
                reason,
                candidate,
                references,
                ..
            } => a(authority.fields().into_iter().chain([
                u(*reason as u8),
                optional(*candidate),
                a(references.iter().map(b)),
            ])),
            Self::Receipt {
                authority,
                subjects,
                ..
            } => a(authority
                .fields()
                .into_iter()
                .chain([a(subjects.iter().map(|s| a([u(s.kind), b(s.id)])))])),
            Self::Agreement { configuration, .. } => configuration.value(),
        }
    }
    #[doc(hidden)]
    pub fn value(&self) -> Value {
        match self {
            #[cfg(feature = "experimental-frost")]
            Self::Frost { signature, .. } => a([u(8u8), self.core(), b(signature)]),
            #[cfg(feature = "experimental-frost")]
            Self::FrostAgreement {
                intent,
                configuration,
                claims,
                artifacts,
            } => a([
                u(9u8),
                intent.value(),
                configuration.value(),
                a(claims.iter().map(Self::value)),
                a(artifacts.iter().map(Self::value)),
            ]),
            Self::Intent { signature, .. }
            | Self::Offer { signature, .. }
            | Self::Approval { signature, .. }
            | Self::Reject { signature, .. }
            | Self::Receipt { signature, .. } => a([u(self.kind()), self.core(), b(signature)]),
            Self::Claim {
                invitation,
                coordination,
                publisher,
                ..
            } => a([
                u(1u8),
                self.core(),
                invitation.map_or_else(|| b([]), b),
                b(coordination),
                b(publisher),
            ]),
            Self::Candidate {
                root_boxes,
                signature,
                ..
            } => a([
                u(3u8),
                self.core(),
                a(root_boxes.iter().map(b)),
                b(signature),
            ]),
            Self::Agreement {
                intent,
                configuration,
                claims,
                approvals,
                candidate,
            } => a([
                u(7u8),
                intent.value(),
                configuration.value(),
                a(claims.iter().map(Self::value)),
                a(approvals.iter().map(Self::value)),
                candidate.value(),
            ]),
        }
    }
    /// Exact canonical bytes; use `decode`/`verify` at untrusted boundaries.
    pub fn encode(&self) -> Vec<u8> {
        encode(&self.value())
    }
    /// Decode bounded canonical packet or archive bytes, without trusting signatures.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        Self::parse(&decode(bytes, 65536)?)
    }
    #[doc(hidden)]
    pub fn parse(value: &Value) -> Result<Self, Error> {
        let raw = value.list(6)?;
        let kind = raw.first().ok_or(Error::Malformed)?.uint(0, 9)? as u8;
        if encode(value).len() > Self::byte_limit(kind)? {
            return Err(Error::Bounds);
        }
        let f = value.array(match kind {
            1 => 5,
            7 => 6,
            9 => 5,
            3 => 4,
            _ => 3,
        })?;
        Ok(match kind {
            #[cfg(feature = "experimental-frost")]
            8 => Self::Frost {
                core: FrostCore::parse(&f[1])?,
                signature: f[2].fixed()?,
            },
            #[cfg(feature = "experimental-frost")]
            9 => {
                let intent = Box::new(Self::parse(&f[1])?);
                let configuration = Configuration::parse(&f[2])?;
                let claims = f[3]
                    .list(5)?
                    .iter()
                    .map(Self::parse)
                    .collect::<Result<Vec<_>, _>>()?;
                let artifacts = f[4]
                    .list(40)?
                    .iter()
                    .map(Self::parse)
                    .collect::<Result<Vec<_>, _>>()?;
                if !matches!(*intent, Self::Intent { .. })
                    || !claims.iter().all(|w| matches!(w, Self::Claim { .. }))
                    || !artifacts.iter().all(|w| matches!(w, Self::Frost { .. }))
                {
                    return Err(Error::Malformed);
                }
                Self::FrostAgreement {
                    intent,
                    configuration,
                    claims,
                    artifacts,
                }
            }
            #[cfg(not(feature = "experimental-frost"))]
            8 | 9 => return Err(Error::Unsupported),
            0 => Self::Intent {
                core: IntentCore::parse(&f[1])?,
                signature: f[2].fixed()?,
            },
            1 => {
                let signature = f[2].bytes(0, 64)?;
                Self::Claim {
                    core: ClaimCore::parse(&f[1])?,
                    invitation: if signature.is_empty() {
                        None
                    } else {
                        Some(f[2].fixed()?)
                    },
                    coordination: f[3].fixed()?,
                    publisher: f[4].fixed()?,
                }
            }
            2 => Self::Offer {
                core: OfferCore::parse(&f[1])?,
                signature: f[2].fixed()?,
            },
            3 => {
                let core = f[1].array(3)?;
                let configuration = Configuration::parse(&core[1])?;
                if core[0].fixed::<32>()? != configuration.setup {
                    return Err(Error::Malformed);
                }
                let n = configuration.members.len();
                Self::Candidate {
                    configuration,
                    offers: core[2]
                        .array(n)?
                        .iter()
                        .map(Value::fixed)
                        .collect::<Result<_, _>>()?,
                    root_boxes: f[2]
                        .array(n)?
                        .iter()
                        .map(|v| v.bytes(99, 1024).map(<[u8]>::to_vec))
                        .collect::<Result<_, _>>()?,
                    signature: f[3].fixed()?,
                }
            }
            4 => {
                let core = f[1].array(4)?;
                Self::Approval {
                    setup: core[0].fixed()?,
                    seat: core[1].uint(0, 19)? as u8,
                    claim: core[2].fixed()?,
                    configuration: core[3].fixed()?,
                    signature: f[2].fixed()?,
                }
            }
            5 => {
                let core = f[1].array(7)?;
                let references = core[6]
                    .list(4)?
                    .iter()
                    .map(Value::fixed)
                    .collect::<Result<Vec<Id>, _>>()?;
                if references.windows(2).any(|w| w[0] >= w[1]) {
                    return Err(Error::Malformed);
                }
                Self::Reject {
                    authority: Authority::parse(core)?,
                    reason: RejectReason::parse(&core[4])?,
                    candidate: reference(&core[5])?,
                    references,
                    signature: f[2].fixed()?,
                }
            }
            6 => {
                let core = f[1].array(5)?;
                let subjects = core[4]
                    .list(8)?
                    .iter()
                    .map(|s| {
                        let v = s.array(2)?;
                        let kind = v[0].uint(0, 9)? as u8;
                        if kind == 6 {
                            return Err(Error::Malformed);
                        }
                        Ok(Subject {
                            kind,
                            id: v[1].fixed()?,
                        })
                    })
                    .collect::<Result<Vec<_>, Error>>()?;
                if subjects.is_empty() || subjects.windows(2).any(|w| w[0] >= w[1]) {
                    return Err(Error::Malformed);
                }
                Self::Receipt {
                    authority: Authority::parse(core)?,
                    subjects,
                    signature: f[2].fixed()?,
                }
            }
            7 => {
                let intent = Box::new(Self::parse(&f[1])?);
                let configuration = Configuration::parse(&f[2])?;
                let n = configuration.members.len();
                if !matches!(*intent, Self::Intent { .. }) {
                    return Err(Error::Malformed);
                }
                let claims = f[3]
                    .array(n)?
                    .iter()
                    .map(Self::parse)
                    .collect::<Result<Vec<_>, _>>()?;
                let approvals = f[4]
                    .array(n)?
                    .iter()
                    .map(Self::parse)
                    .collect::<Result<Vec<_>, _>>()?;
                let candidate = Box::new(Self::parse(&f[5])?);
                if !claims.iter().all(|w| matches!(w, Self::Claim { .. }))
                    || !approvals.iter().all(|w| matches!(w, Self::Approval { .. }))
                    || !matches!(*candidate, Self::Candidate { .. })
                {
                    return Err(Error::Malformed);
                }
                if let Self::Candidate {
                    configuration: candidate_configuration,
                    ..
                } = candidate.as_ref()
                {
                    if candidate_configuration != &configuration {
                        return Err(Error::Malformed);
                    }
                }
                Self::Agreement {
                    intent,
                    configuration,
                    claims,
                    approvals,
                    candidate,
                }
            }
            _ => return Err(Error::Malformed),
        })
    }
    /// Semantic identity; receipts deliberately have no acknowledged identity.
    pub fn subject(&self) -> Option<Subject> {
        let id = match self {
            #[cfg(feature = "experimental-frost")]
            Self::Frost { core, .. } => hash("FrostFormation/v1", &core.value()),
            #[cfg(feature = "experimental-frost")]
            Self::FrostAgreement { configuration, .. } => configuration.id(),
            Self::Intent { core, .. } => core.id(),
            Self::Claim { core, .. } => core.id(),
            Self::Offer { core, .. } => core.id(),
            Self::Candidate { .. } => hash("Candidate", &self.core()),
            Self::Approval { .. } => hash("Approval", &self.core()),
            Self::Reject { authority, .. } => {
                hash("Refusal", &a([b(authority.setup), u(authority.seat)]))
            }
            Self::Receipt { .. } => return None,
            Self::Agreement { configuration, .. } => configuration.id(),
        };
        Some(Subject {
            kind: self.kind(),
            id,
        })
    }
    /// Authenticated intent fields, when this object is an Intent.
    pub fn intent(&self) -> Result<&IntentCore, Error> {
        match self {
            Self::Intent { core, .. } => Ok(core),
            _ => Err(Error::Malformed),
        }
    }
    /// Seat owning an original statement, if it has one.
    pub fn seat(&self) -> Option<u8> {
        match self {
            #[cfg(feature = "experimental-frost")]
            Self::Frost { core, .. } => Some(core.seat),
            #[cfg(feature = "experimental-frost")]
            Self::FrostAgreement { .. } => None,
            Self::Intent { .. } | Self::Candidate { .. } => Some(0),
            Self::Claim { core, .. } => Some(core.seat),
            Self::Offer { core, .. } => Some(core.seat),
            Self::Approval { seat, .. } => Some(*seat),
            Self::Reject { authority, .. } | Self::Receipt { authority, .. } => {
                Some(authority.seat)
            }
            Self::Agreement { .. } => None,
        }
    }
    /// Verify structural/context/signature authority, independently of arrival order.
    ///
    /// Selection, local admission and protected decisions remain separate gates.
    /// Supplied dependencies are authenticated here before their keys are trusted.
    pub fn verify(&self, intent: &Wire, claims: &[Wire]) -> Result<(), Error> {
        self.check(intent, claims, true)
    }
    /// Verify this message alone, for a caller that has already verified
    /// `intent` and each of `claims` with [`Wire::verify`]. A batch checks its
    /// shared dependencies once this way, not once per message.
    #[cfg(feature = "experimental-frost")]
    pub(crate) fn verify_own(&self, intent: &Wire, claims: &[Wire]) -> Result<(), Error> {
        self.check(intent, claims, false)
    }
    fn check(&self, intent: &Wire, claims: &[Wire], dependencies: bool) -> Result<(), Error> {
        Self::parse(&self.value())?;
        #[cfg(feature = "experimental-frost")]
        if let Self::FrostAgreement {
            intent,
            configuration,
            claims,
            artifacts,
        } = self
        {
            return frost::verify_archive(intent, configuration, claims, artifacts);
        }
        if let Self::Intent { core, signature } = self {
            return check_signature("Intent", "founder", &core.value(), core.founder, *signature);
        }
        if let Self::Agreement {
            intent,
            configuration,
            claims,
            approvals,
            candidate,
        } = self
        {
            intent.verify(intent, &[])?;
            let ic = intent.intent()?;
            configuration.check(ic, ic.id())?;
            candidate.verify(intent, &[])?;
            match candidate.as_ref() {
                Self::Candidate {
                    configuration: candidate_configuration,
                    ..
                } if candidate_configuration == configuration => {}
                _ => return Err(Error::Unauthorized),
            }
            for (seat, claim) in claims.iter().enumerate() {
                claim.verify(intent, &[])?;
                match claim {
                    Self::Claim { core, .. } if *core == configuration.members[seat].0 => {}
                    _ => return Err(Error::Unauthorized),
                }
            }
            for (seat, approval) in approvals.iter().enumerate() {
                approval.verify(intent, claims)?;
                match approval {
                    Self::Approval {
                        seat: s,
                        claim,
                        configuration: c,
                        ..
                    } if *s as usize == seat
                        && *claim == configuration.members[seat].0.id()
                        && *c == configuration.id() => {}
                    _ => return Err(Error::Unauthorized),
                }
            }
            return Ok(());
        }
        let ic = intent.intent()?;
        if dependencies {
            intent.verify(intent, &[])?;
        }
        let setup = ic.id();
        for claim in claims {
            if !matches!(claim, Self::Claim { .. }) {
                return Err(Error::Malformed);
            }
            if dependencies {
                claim.verify(intent, &[])?;
            }
        }
        let binding = |id: Id, seat: u8| -> Result<&ClaimCore, Error> {
            claims
                .iter()
                .find_map(|w| match w {
                    Self::Claim { core, .. }
                        if core.id() == id && core.setup == setup && core.seat == seat =>
                    {
                        Some(core)
                    }
                    _ => None,
                })
                .ok_or(Error::Dependency)
        };
        let seat = self.seat().ok_or(Error::Malformed)?;
        if seat >= ic.members {
            return Err(Error::Unauthorized);
        }
        let authority_key = |authority: &Authority| -> Result<Id, Error> {
            if authority.setup != setup {
                return Err(Error::Unauthorized);
            }
            if authority.invitation {
                Ok(ic.invitations[authority.seat as usize - 1])
            } else if authority.seat == 0 && authority.claim.is_none() {
                Ok(ic.founder)
            } else {
                Ok(
                    binding(authority.claim.ok_or(Error::Unauthorized)?, authority.seat)?
                        .coordination,
                )
            }
        };
        match self {
            #[cfg(feature = "experimental-frost")]
            Self::Frost { core, signature } => {
                // A FROST message on any other kind of table is simply not a
                // message for this setup. Reporting it as unsupported made the
                // page reader abort and fetch it again forever (tracker FR9).
                frost::check_intent(ic).map_err(|_| Error::Unauthorized)?;
                if core.setup != setup
                    || (matches!(core.action, FrostAction::Candidate { .. }) && core.seat != 0)
                {
                    return Err(Error::Unauthorized);
                }
                check_signature(
                    "FrostFormation/v1",
                    "coordination",
                    &core.value(),
                    binding(core.claim, seat)?.coordination,
                    *signature,
                )
            }
            Self::Claim {
                core,
                invitation,
                coordination,
                publisher,
            } => {
                if core.setup != setup
                    || ic.invitations.contains(&core.coordination)
                    || ic.invitations.contains(&core.publisher)
                {
                    return Err(Error::Unauthorized);
                }
                if seat == 0 {
                    if invitation.is_some() || core.coordination != ic.founder {
                        return Err(Error::Unauthorized);
                    }
                } else {
                    check_signature(
                        "Claim",
                        "invitation",
                        &core.value(),
                        ic.invitations[seat as usize - 1],
                        invitation.ok_or(Error::Unauthorized)?,
                    )?;
                }
                check_signature(
                    "Claim",
                    "coordination",
                    &core.value(),
                    core.coordination,
                    *coordination,
                )?;
                check_signature(
                    "Claim",
                    "publisher",
                    &core.value(),
                    core.publisher,
                    *publisher,
                )
            }
            Self::Offer { core, signature } => {
                if core.setup != setup {
                    return Err(Error::Unauthorized);
                }
                if let Some(option) = &core.option {
                    option.check(ic)?;
                }
                check_signature(
                    "Offer",
                    "coordination",
                    &core.value(),
                    binding(core.claim, seat)?.coordination,
                    *signature,
                )
            }
            Self::Candidate {
                configuration,
                root_boxes,
                signature,
                ..
            } => {
                configuration.check(ic, setup)?;
                check_signature(
                    "Candidate",
                    "founder",
                    &a([self.core(), a(root_boxes.iter().map(b))]),
                    ic.founder,
                    *signature,
                )
            }
            Self::Approval {
                setup: s,
                claim,
                signature,
                ..
            } => {
                if *s != setup {
                    return Err(Error::Unauthorized);
                }
                check_signature(
                    "Approval",
                    "coordination",
                    &self.core(),
                    binding(*claim, seat)?.coordination,
                    *signature,
                )
            }
            Self::Reject {
                authority,
                signature,
                ..
            } => check_signature(
                "Reject",
                authority.role(),
                &self.core(),
                authority_key(authority)?,
                *signature,
            ),
            Self::Receipt {
                authority,
                signature,
                ..
            } => check_signature(
                "Receipt",
                authority.role(),
                &self.core(),
                authority_key(authority)?,
                *signature,
            ),
            _ => Err(Error::Malformed),
        }
    }
}

impl Wire {
    /// Original intent contained in a public formation agreement.
    /// Read the original intent from a recovery archive; does not validate it.
    pub fn archive_intent(&self) -> Result<&IntentCore, Error> {
        match self {
            Self::Agreement { intent, .. } => intent.intent(),
            #[cfg(feature = "experimental-frost")]
            Self::FrostAgreement { intent, .. } => intent.intent(),
            _ => Err(Error::Malformed),
        }
    }
    /// Exact public configuration contained in a formation agreement.
    /// Read a recovery archive policy; callers must also verify its certificate.
    pub fn archive_configuration(&self) -> Result<&Configuration, Error> {
        match self {
            Self::Agreement { configuration, .. } => Ok(configuration),
            #[cfg(feature = "experimental-frost")]
            Self::FrostAgreement { configuration, .. } => Ok(configuration),
            _ => Err(Error::Malformed),
        }
    }
    /// Extract a FROST final approval seat and configuration digest, if present.
    /// Identify explicit final FROST approvals, excluding automatic DKG votes.
    pub fn frost_final_approval(&self) -> Option<(u8, Id)> {
        #[cfg(feature = "experimental-frost")]
        if let Self::Frost {
            core:
                FrostCore {
                    seat,
                    action: FrostAction::FinalApproval { configuration, .. },
                    ..
                },
            ..
        } = self
        {
            return Some((*seat, *configuration));
        }
        None
    }
    pub fn archive_only(&self) -> bool {
        matches!(self.kind(), 7 | 9)
    }
    pub fn control_lane(&self) -> bool {
        #[cfg(feature = "experimental-frost")]
        if let Self::Frost { core, .. } = self {
            return matches!(core.action.kind(), 1 | 3 | 5 | 7);
        }
        matches!(self.kind(), 5 | 6)
    }
    pub fn semantic_slot(&self) -> (u8, u8, Option<u8>) {
        #[cfg(feature = "experimental-frost")]
        if let Self::Frost { core, .. } = self {
            return (8, core.action.kind(), Some(core.seat));
        }
        (self.kind(), 0, self.seat())
    }
}
