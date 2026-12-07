//! Negotiation framing over the existing authenticated double-NIP44 carrier.
use super::*;
use crate::crypto::{
    hkdf, nip44,
    stream::{Plane, StreamKey},
};
use crate::socket::{
    event::{mint, Minted},
    seams::{Entropy, StreamSigner},
};
use bitcoin::secp256k1::{SecretKey, XOnlyPublicKey};

/// Padding classes proven to fit the existing 64-KiB outer-event ceiling.
pub const FRAME_CLASSES: [usize; 3] = [5007, 10383, 21135];
/// Encode exactly one original packet, never an agreement archive.
pub fn encode_frame(wire: &Wire) -> Result<Vec<u8>, Error> {
    if wire.archive_only() {
        return Err(Error::Malformed);
    }
    let bytes = wire.encode();
    Wire::decode(&bytes)?;
    let size = FRAME_CLASSES
        .into_iter()
        .find(|size| bytes.len() + 4 <= *size)
        .ok_or(Error::Bounds)?;
    let mut frame = Vec::with_capacity(size);
    frame.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    frame.extend_from_slice(&bytes);
    frame.resize(size, 0);
    Ok(frame)
}
/// Reject nonminimal classes, dirty padding, concatenated packets and archives.
pub fn decode_frame(frame: &[u8]) -> Result<Wire, Error> {
    if !FRAME_CLASSES.contains(&frame.len()) {
        return Err(Error::Bounds);
    }
    let n = u32::from_be_bytes(frame[..4].try_into().map_err(|_| Error::Malformed)?) as usize;
    let end = n.checked_add(4).ok_or(Error::Bounds)?;
    if end > frame.len()
        || FRAME_CLASSES.into_iter().find(|size| end <= *size) != Some(frame.len())
        || frame[end..].iter().any(|b| *b != 0)
    {
        return Err(Error::Malformed);
    }
    let wire = Wire::decode(&frame[4..end])?;
    if wire.archive_only() {
        return Err(Error::Malformed);
    }
    Ok(wire)
}
/// The independent shared setup and control lanes, both on the formation routes.
pub struct Channels {
    formation: StreamKey,
    control: StreamKey,
    wallet: Id,
}
impl core::fmt::Debug for Channels {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Channels(..)")
    }
}
impl Channels {
    pub(crate) fn into_setup_stream(self) -> StreamKey {
        self.formation
    }
    /// Derive only from a verified intent and its committed secret.
    pub fn new(intent: &Wire, secret: &Id) -> Result<Self, Error> {
        intent.verify(intent, &[])?;
        let core = intent.intent()?;
        if formation_commitment(secret) != core.nonce {
            return Err(Error::Unauthorized);
        }
        let prk = hkdf::extract(&core.id(), secret);
        let mut formation = [0; 32];
        let mut control = [0; 32];
        hkdf::expand(&prk, b"Roundtable/FormationTransport", &mut formation);
        hkdf::expand(&prk, b"Roundtable/FormationControl", &mut control);
        Ok(Self {
            formation: StreamKey::derive(Plane::Formation, &formation, &core.wallet)
                .map_err(|_| Error::Malformed)?,
            control: StreamKey::derive(Plane::Formation, &control, &core.wallet)
                .map_err(|_| Error::Malformed)?,
            wallet: core.wallet,
        })
    }
    /// Select the control lane for reject/receipt and formation lane otherwise.
    pub fn stream(&self, control: bool) -> &StreamKey {
        if control {
            &self.control
        } else {
            &self.formation
        }
    }
    /// Mint a forwarding carrier. Original authority comes from Wire signatures.
    pub fn wrap(
        &self,
        wire: &Wire,
        member: &impl StreamSigner,
        now: u64,
        entropy: &mut impl Entropy,
    ) -> Result<Minted, Error> {
        let stream = self.stream(wire.control_lane());
        let frame = encode_frame(wire)?;
        let seal = crate::envelope::build::build_frame_seal(
            stream,
            member,
            &frame,
            &self.wallet,
            now,
            entropy,
        )
        .map_err(|_| Error::Malformed)?;
        let content = crate::envelope::build::encrypt(stream.conversation(), &seal, entropy)
            .map_err(|_| Error::Malformed)?;
        mint(stream, crate::ROUNDTABLE_KIND, "[]", &content, now).map_err(|_| Error::Malformed)
    }
    /// Open an outer content field after courier authentication and size admission.
    pub fn open(&self, control: bool, content: &str) -> Result<Wire, Error> {
        if content.len() > crate::socket::event::MAX_EVENT_BYTES {
            return Err(Error::Bounds);
        }
        let stream = self.stream(control);
        let seal = crate::envelope::open::decrypt(stream.conversation(), content)
            .map_err(|_| Error::Unauthorized)?;
        let (_, _, frame) =
            crate::envelope::open::open_frame_seal(stream, &self.wallet, seal.as_bytes())
                .map_err(|_| Error::Unauthorized)?;
        let wire = decode_frame(&frame)?;
        if (wire.control_lane()) != control {
            return Err(Error::Unauthorized);
        }
        Ok(wire)
    }
}
/// Encrypt the independent wallet root for every claimed seat; no group read key suffices.
pub(crate) fn root_boxes(
    intent: &Wire,
    claims: &[Wire],
    root: &Id,
    founder: &SecretKey,
    entropy: &mut impl Entropy,
) -> Result<Vec<Vec<u8>>, Error> {
    let core = intent.intent()?;
    if public_key(founder) != core.founder
        || root_commitment(root) != core.root_commitment
        || claims.len() != core.members as usize
    {
        return Err(Error::Unauthorized);
    }
    let mut boxes = Vec::new();
    for (seat, claim) in claims.iter().enumerate() {
        claim.verify(intent, &[])?;
        let c = match claim {
            Wire::Claim { core, .. } if core.seat as usize == seat => core,
            _ => return Err(Error::Unauthorized),
        };
        let peer = XOnlyPublicKey::from_slice(&c.coordination).map_err(|_| Error::Unauthorized)?;
        let conversation =
            nip44::ConversationKey::with_x_only(founder, &peer).map_err(|_| Error::Unauthorized)?;
        let mut nonce = [0; 32];
        entropy.fill(&mut nonce).ok_or(Error::Unsupported)?;
        boxes.push(nip44::encrypt(&conversation, root, &nonce).map_err(|_| Error::Malformed)?);
    }
    Ok(boxes)
}
pub(crate) fn open_root(
    intent: &Wire,
    candidate: &Wire,
    seat: u8,
    key: &SecretKey,
) -> Result<Id, Error> {
    candidate.verify(intent, &[])?;
    let core = intent.intent()?;
    let (configuration, boxes) = match candidate {
        Wire::Candidate {
            configuration,
            root_boxes,
            ..
        } => (configuration, root_boxes),
        _ => return Err(Error::Malformed),
    };
    if seat >= core.members
        || configuration.members[seat as usize].0.coordination != public_key(key)
    {
        return Err(Error::Unauthorized);
    }
    let conversation = nip44::ConversationKey::with_x_only(
        key,
        &XOnlyPublicKey::from_slice(&core.founder).map_err(|_| Error::Unauthorized)?,
    )
    .map_err(|_| Error::Unauthorized)?;
    let root: Id = nip44::decrypt(&conversation, &boxes[seat as usize])
        .map_err(|_| Error::Unauthorized)?
        .try_into()
        .map_err(|_| Error::Malformed)?;
    if root_commitment(&root) != core.root_commitment {
        return Err(Error::Unauthorized);
    }
    Ok(root)
}
