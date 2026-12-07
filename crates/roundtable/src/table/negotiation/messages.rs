//! Native coordination signing and secret-bearing invitation adapter.
//! Public parsing, verification and policy selection are shared with the portable core.
use super::codec::{a, b, decode, encode, hash, u, Value};
use super::types::Cbor;
use super::*;
use bitcoin::secp256k1::{Keypair, Message as Digest, Secp256k1, SecretKey};
pub use roundtable_core::negotiation::messages::{
    formation_commitment, root_commitment, Authority, RejectReason, SignatureBytes, Subject, Wire,
};

pub(crate) fn signature(
    kind: &str,
    role: &str,
    value: &Value,
    secret: &SecretKey,
) -> SignatureBytes {
    let secp = Secp256k1::new();
    let pair = Keypair::from_secret_key(&secp, secret);
    secp.sign_schnorr_no_aux_rand(
        &Digest::from_digest(hash(&format!("Sign/{kind}/{role}"), value)),
        &pair,
    )
    .serialize()
}
/// Public BIP340 identity of a local setup secret.
pub fn public_key(secret: &SecretKey) -> Id {
    secret.x_only_public_key(&Secp256k1::new()).0.serialize()
}
/// Sign a structurally valid intent under its exact founder key.
pub fn sign_intent(core: IntentCore, key: &SecretKey) -> Result<Wire, Error> {
    IntentCore::parse(&core.value())?;
    if public_key(key) != core.founder {
        return Err(Error::Unauthorized);
    }
    let signature = signature("Intent", "founder", &core.value(), key);
    let wire = Wire::Intent { core, signature };
    Wire::decode(&wire.encode())
}
/// Prove a standalone seat binding without signing an account-node message.
pub fn sign_claim(
    intent: &Wire,
    seat: u8,
    coordination: &SecretKey,
    publisher: &SecretKey,
    invitation: Option<&SecretKey>,
) -> Result<Wire, Error> {
    let core = ClaimCore {
        setup: intent.intent()?.id(),
        seat,
        coordination: public_key(coordination),
        publisher: public_key(publisher),
    };
    let value = core.value();
    let wire = Wire::Claim {
        core,
        invitation: invitation.map(|k| signature("Claim", "invitation", &value, k)),
        coordination: signature("Claim", "coordination", &value, coordination),
        publisher: signature("Claim", "publisher", &value, publisher),
    };
    wire.verify(intent, &[])?;
    Ok(wire)
}
/// Sign a frozen offer after authenticating its standalone claim.
pub fn sign_offer(
    core: OfferCore,
    key: &SecretKey,
    intent: &Wire,
    claim: &Wire,
) -> Result<Wire, Error> {
    let signature = signature("Offer", "coordination", &core.value(), key);
    let wire = Wire::Offer { core, signature };
    wire.verify(intent, std::slice::from_ref(claim))?;
    Ok(wire)
}
/// Sign an already selected candidate; this does not issue final approval.
pub fn sign_candidate(
    configuration: Configuration,
    offers: Vec<Id>,
    root_boxes: Vec<Vec<u8>>,
    key: &SecretKey,
    intent: &Wire,
) -> Result<Wire, Error> {
    let mut wire = Wire::Candidate {
        configuration,
        offers,
        root_boxes,
        signature: [0; 64],
    };
    let payload = match &wire {
        Wire::Candidate { root_boxes, .. } => a([wire.core(), a(root_boxes.iter().map(b))]),
        _ => unreachable!(),
    };
    if let Wire::Candidate { signature: s, .. } = &mut wire {
        *s = signature("Candidate", "founder", &payload, key);
    }
    wire.verify(intent, &[])?;
    Ok(wire)
}
/// Construct a final approval; callers must first own its durable decision slot.
pub(crate) fn sign_approval(
    configuration: Id,
    intent: &Wire,
    claim: &Wire,
    key: &SecretKey,
) -> Result<Wire, Error> {
    let c = match claim {
        Wire::Claim { core, .. } => core,
        _ => return Err(Error::Malformed),
    };
    let mut wire = Wire::Approval {
        setup: c.setup,
        seat: c.seat,
        claim: c.id(),
        configuration,
        signature: [0; 64],
    };
    let sig = signature("Approval", "coordination", &wire.core(), key);
    if let Wire::Approval { signature, .. } = &mut wire {
        *signature = sig;
    }
    wire.verify(intent, std::slice::from_ref(claim))?;
    Ok(wire)
}
/// Construct a refusal inside the protected final-decision transaction.
pub(crate) fn sign_reject(
    authority: Authority,
    reason: RejectReason,
    candidate: Option<Id>,
    key: &SecretKey,
    intent: &Wire,
    claims: &[Wire],
) -> Result<Wire, Error> {
    let role = authority.role();
    let mut wire = Wire::Reject {
        authority,
        reason,
        candidate,
        references: Vec::new(),
        signature: [0; 64],
    };
    let sig = signature("Reject", role, &wire.core(), key);
    if let Wire::Reject { signature, .. } = &mut wire {
        *signature = sig;
    }
    wire.verify(intent, claims)?;
    Ok(wire)
}
/// Acknowledge only semantic subjects whose complete evidence is already durable.
pub(crate) fn sign_receipt(
    authority: Authority,
    subjects: Vec<Subject>,
    key: &SecretKey,
    intent: &Wire,
    claims: &[Wire],
) -> Result<Wire, Error> {
    let role = authority.role();
    let mut wire = Wire::Receipt {
        authority,
        subjects,
        signature: [0; 64],
    };
    let sig = signature("Receipt", role, &wire.core(), key);
    if let Wire::Receipt { signature, .. } = &mut wire {
        *signature = sig;
    }
    wire.verify(intent, claims)?;
    Ok(wire)
}

/// Secret-bearing private invitation. Debug formatting always redacts secrets.
#[derive(Clone, Eq, PartialEq)]
pub struct PrivateInvitation {
    /// Original founder-authenticated intent.
    pub intent: Wire,
    /// Invited seat, never zero.
    pub seat: u8,
    pub(crate) invitation_secret: SecretKey,
    pub(crate) formation_secret: Id,
}
impl core::fmt::Debug for PrivateInvitation {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PrivateInvitation")
            .field("seat", &self.seat)
            .finish_non_exhaustive()
    }
}
impl PrivateInvitation {
    /// Check an invitation against both its signature and exact private read/seat capabilities.
    pub fn new(
        intent: Wire,
        seat: u8,
        invitation_secret: SecretKey,
        formation_secret: Id,
    ) -> Result<Self, Error> {
        intent.verify(&intent, &[])?;
        let core = intent.intent()?;
        if seat == 0
            || seat >= core.members
            || core.invitations[seat as usize - 1] != public_key(&invitation_secret)
            || core.nonce != formation_commitment(&formation_secret)
        {
            return Err(Error::Unauthorized);
        }
        Ok(Self {
            intent,
            seat,
            invitation_secret,
            formation_secret,
        })
    }
    /// Encode confidential bytes; never include these in public evidence or diagnostics.
    pub fn encode(&self) -> Vec<u8> {
        encode(&a([
            self.intent.value(),
            u(self.seat),
            b(self.invitation_secret.secret_bytes()),
            b(self.formation_secret),
        ]))
    }
    /// Decode and authenticate a bounded confidential invitation file.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let v = decode(bytes, 8448)?;
        let f = v.array(4)?;
        Self::new(
            Wire::parse(&f[0])?,
            f[1].uint(1, 19)? as u8,
            SecretKey::from_slice(f[2].bytes(32, 32)?).map_err(|_| Error::Malformed)?,
            f[3].fixed()?,
        )
    }
}
