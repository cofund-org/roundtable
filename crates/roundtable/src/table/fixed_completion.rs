//! Public final-payment publication. This path never authorizes private work.
use super::fixed_signing::Error;
use crate::{
    crypto::stream::StreamKey,
    envelope::{build, open, payload::Payload},
    motion::signing_context::Context,
    socket::seams::{Entropy, StreamSigner},
    store::orderings::{Ledger, OutboxRow, RetainedArtifact},
};
use bitcoin::Txid;

pub(crate) struct Publication {
    txid: Txid,
    witness: [u8; 32],
    artifact: RetainedArtifact,
    size_class: u32,
}
impl Publication {
    pub(crate) fn txid(&self) -> Txid {
        self.txid
    }
    pub(crate) fn witness(&self) -> [u8; 32] {
        self.witness
    }
    pub(crate) fn artifact(&self) -> &RetainedArtifact {
        &self.artifact
    }
}

pub(crate) fn prepare_publication(
    ledger: &mut Ledger,
    context: &Context,
    txid: &Txid,
    stream: &StreamKey,
    member: &impl StreamSigner,
    now: u64,
    entropy: &mut impl Entropy,
) -> Result<Publication, Error> {
    let p = ledger.fixed_payment(txid)?.ok_or(Error::Binding)?;
    let profile = context.profile();
    if profile.wallet != p.wallet
        || profile.configuration != p.configuration
        || profile.owners.get(p.seat as usize) != Some(&member.public().serialize())
    {
        return Err(Error::Binding);
    }
    let mut payload = ledger.fixed_completion_payload(txid)?;
    let Payload::PsbtWithTerms { psbt, memo, .. } = &mut payload else {
        return Err(Error::Binding);
    };
    let psbt = bitcoin::Psbt::deserialize(psbt).map_err(|_| Error::Binding)?;
    let verified = context
        .verify_completion(&psbt)
        .map_err(|_| Error::Crypto)?;
    if verified.baseline() != p.baseline {
        return Err(Error::Binding);
    }
    // Forwarding completion must not repeat the proposer's words as this
    // member's own note. The protected local header retains its original memo.
    memo.clear();
    let retained = p
        .publication
        .as_ref()
        .and_then(|reference| ledger.fixed_read(reference).ok());
    let retained = match retained {
        Some(seal) => Some(seal),
        None => ledger.fixed_retained_completion_original(txid)?,
    };
    let seal = match retained {
        Some(seal) => seal,
        None => build::build_seal(stream, member, &payload, &p.wallet, now, entropy)
            .map_err(|_| Error::Envelope)?,
    };
    let opened = open::open_seal(stream, &p.wallet, &seal).map_err(|_| Error::Envelope)?;
    if opened.author != member.public() || opened.payload != payload {
        return Err(Error::Binding);
    }
    let publication = Publication {
        txid: *txid,
        witness: p.completion.as_ref().ok_or(Error::Binding)?.digest,
        artifact: RetainedArtifact::from_opened(&opened).ok_or(Error::Binding)?,
        size_class: payload.encode().map_err(|_| Error::Envelope)?.len() as u32,
    };
    ledger.fixed_save_completion_publication(&publication)?;
    Ok(publication)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn queue(
    ledger: &mut Ledger,
    context: &Context,
    txid: &Txid,
    stream: &StreamKey,
    member: &impl StreamSigner,
    publisher: &(impl StreamSigner + ?Sized),
    relays: &[u8; 32],
    now: u64,
    entropy: &mut impl Entropy,
) -> Result<[u8; 32], Error> {
    ledger.fixed_project_completion(txid)?;
    let state = ledger.proposal_lifecycle(txid)?.ok_or(Error::Closed)?;
    if !state.permits_dispatch() || state.chain_suppressed {
        return Err(Error::Closed);
    }
    if !ledger.musig2_chain_fresh(txid) {
        return Err(Error::Chain);
    }
    let publication = prepare_publication(ledger, context, txid, stream, member, now, entropy)?;
    let artifact = publication.artifact();
    if ledger.fixed_completion_delivery_projected(txid)? {
        return Ok(artifact.logical_id);
    }
    // Completed history releases its unused SQL allowance. Rebuilding public
    // delivery reacquires bounded capacity, never private signing authority.
    ledger.fixed_reserve_public_delivery(txid)?;
    let p = ledger.fixed_payment(txid)?.ok_or(Error::Binding)?;
    let minted = build::wrap_retained_seal(
        stream,
        publisher,
        &p.wallet,
        &artifact.seal_json,
        now,
        entropy,
    )
    .map_err(|_| Error::Envelope)?;
    ledger.fixed_release_completion(txid, state.generation)?;
    ledger.fixed_enqueue_completion(
        txid,
        OutboxRow {
            event_id: &minted.id,
            event_json: &minted.event,
            created_at: now,
            size_class: publication.size_class,
            relay_list_hash: relays,
        },
        artifact,
        now,
    )?;
    Ok(artifact.logical_id)
}
