//! Only this verified original class can become checkpoint authority in P3.
//! Ordinary retained/forwarded seals remain public evidence, never permits.
//!
//! The carrier itself, [`mint_indexed`] and [`open_indexed`], is shared with a Post-quantum
//! table's state checkpoints (`crate::table::p2mr_relays`): an ordinary table event under one
//! `["c", slot]` tag, whose seal time and `created_at` are equal.
use super::{build, open, payload::Payload};
use crate::{
    addressing::{Addressing, CheckpointSlot},
    crypto::stream::StreamKey,
    motion::{
        sign_protocol, tally_checkpoint::Checkpoint, tally_codec::Error, tally_policy::Policy,
    },
    socket::{
        event::{self, Minted, Window},
        seams::{Entropy, StreamSigner},
    },
};
use bitcoin::{hashes::Hash, Txid};

pub(crate) fn build_original(
    stream: &StreamKey,
    policy: &Policy,
    owner: u8,
    member: &impl StreamSigner,
    publisher: &(impl StreamSigner + ?Sized),
    checkpoint: &Checkpoint,
    entropy: &mut impl Entropy,
) -> Result<Minted, Error> {
    checkpoint.validate_for(policy, owner)?;
    let pair = policy.roster.get(owner as usize).ok_or(Error::Binding)?;
    if *pair != (member.public().serialize(), publisher.public().serialize()) {
        return Err(Error::Binding);
    }
    let payload = Payload::FixedSigning {
        wallet_id: policy.wallet,
        unsigned_txid: Txid::all_zeros(),
        body: sign_protocol::encode_checkpoint(checkpoint).map_err(|_| Error::Encoding)?,
    };
    let at = u64::from(checkpoint.timestamp);
    let slot = CheckpointSlot::new(policy, owner, publisher.public())?;
    mint_indexed(
        stream,
        member,
        publisher,
        &slot,
        &payload,
        &policy.wallet,
        at,
        Some(owner),
        entropy,
    )
}

/// Seal `payload` at `at` and carry it as an ordinary table event at `slot`: the table's
/// encrypted envelope and size classes, the one `["c", slot]` tag, signed by `publisher`, and
/// `created_at` equal to the seal time.
#[expect(
    clippy::too_many_arguments,
    reason = "The stream, both signers, the slot and the payload are separate."
)]
pub(crate) fn mint_indexed(
    stream: &StreamKey,
    member: &impl StreamSigner,
    publisher: &(impl StreamSigner + ?Sized),
    slot: &CheckpointSlot,
    payload: &Payload,
    wallet: &[u8; 32],
    at: u64,
    original_seat: Option<u8>,
    entropy: &mut impl Entropy,
) -> Result<Minted, Error> {
    let seal = build::build_seal(stream, member, payload, wallet, at, entropy)
        .map_err(|_| Error::Encoding)?;
    let content =
        build::encrypt(stream.conversation(), &seal, entropy).map_err(|_| Error::Encoding)?;
    let event = event::mint(
        publisher,
        crate::ROUNDTABLE_KIND,
        &slot.event_tags(),
        &content,
        at,
    )
    .map_err(|_| Error::Proof)?;
    if event.event.len() > event::MAX_EVENT_BYTES {
        return Err(Error::Bounds);
    }
    #[cfg(any(test, feature = "test-support"))]
    super::publication_observer::record(stream, wallet, &event, original_seat);
    #[cfg(not(any(test, feature = "test-support")))]
    let _ = original_seat;
    // The developer log learns what this message is, as it does for one built in build.rs.
    crate::socket::observation::emit_built(&event.id, &seal, payload);
    Ok(event)
}

/// Admit an event at `slot` and open its envelope: the admitted outer event, its exact stored
/// bytes and the opened seal. What the payload says, and that the seal time equals the
/// event's `created_at`, are the caller's to check.
pub(crate) fn open_indexed(
    event: &[u8],
    stream: &StreamKey,
    wallet: &[u8; 32],
    slot: &CheckpointSlot,
    window: Window,
) -> Result<(event::Admitted, Vec<u8>, open::Opened), Error> {
    let (admitted, wire) =
        event::admit_for_storage(event, slot, window).map_err(|_| Error::Proof)?;
    // The event is in hand here and not on its way through the socket, so name it for the log.
    crate::socket::observation::note_event(&admitted.id, &admitted.content);
    let opened = open::open_wrap(stream, wallet, &admitted.content).map_err(|_| Error::Proof)?;
    Ok((admitted, wire, opened))
}

/// Carries authenticated public state and an original EVENT identity only.
pub(crate) struct Original {
    id: [u8; 32],
    checkpoint: Checkpoint,
    event: Vec<u8>,
    seal: Vec<u8>,
}
impl Original {
    pub(crate) fn id(&self) -> [u8; 32] {
        self.id
    }
    pub(crate) fn checkpoint(&self) -> &Checkpoint {
        &self.checkpoint
    }
    pub(crate) fn seal(&self) -> &[u8] {
        &self.seal
    }
    pub(crate) fn event(&self) -> &[u8] {
        &self.event
    }
}
pub(crate) fn open_original(
    event: &[u8],
    stream: &StreamKey,
    policy: &Policy,
    owner: u8,
    local_publisher: bitcoin::secp256k1::XOnlyPublicKey,
    window: Window,
) -> Result<Original, Error> {
    let slot = CheckpointSlot::new(policy, owner, local_publisher)?;
    let (admitted, wire, opened) = open_indexed(event, stream, &policy.wallet, &slot, window)?;
    let Payload::FixedSigning {
        wallet_id,
        unsigned_txid,
        body,
    } = opened.payload
    else {
        return Err(Error::Binding);
    };
    if wallet_id != policy.wallet || unsigned_txid != Txid::all_zeros() {
        return Err(Error::Binding);
    }
    let checkpoint = sign_protocol::decode_checkpoint(&body).map_err(|_| Error::Encoding)?;
    checkpoint.validate_for(policy, owner)?;
    if opened.author.serialize() != checkpoint.owner
        || opened.sealed_at != u64::from(checkpoint.timestamp)
        || admitted.created_at != opened.sealed_at
    {
        return Err(Error::Binding);
    }
    Ok(Original {
        id: admitted.id,
        checkpoint,
        event: wire,
        seal: opened.seal_json,
    })
}
