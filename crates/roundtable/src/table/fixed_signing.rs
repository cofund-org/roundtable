//! The single durable boundary for fixed-session approval signing.
use super::{nonce_marker::NonceMarker, nonce_windows};
use crate::motion::{
    sign_protocol::Plan,
    signing_context::{Checked, Preprocessor},
};
use crate::store::{
    fixed_acts::Act,
    nonce_windows::Claim,
    orderings::{Ledger, LedgerError},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Error {
    Store(LedgerError),
    Window(nonce_windows::Error),
    Binding,
    Chain,
    Closed,
    Complete,
    Crypto,
    Envelope,
}

/// Only a verified original whose plaintext equals the saved approval can be
/// made into this capability. Neither callers nor the store can invent one.
pub(crate) struct Publication {
    act: [u8; 32],
    artifact: crate::store::orderings::RetainedArtifact,
    size_class: u32,
}

/// Constructed only from an authenticated original and verified full vector.
/// It carries public evidence, not a permission to derive or claim nonces.
pub(crate) struct RecoveredApproval {
    plan: Plan,
    body: Vec<u8>,
    artifact: crate::store::orderings::RetainedArtifact,
}
impl RecoveredApproval {
    pub(crate) fn plan(&self) -> &Plan {
        &self.plan
    }
    pub(crate) fn body(&self) -> &[u8] {
        &self.body
    }
    pub(crate) fn artifact(&self) -> &crate::store::orderings::RetainedArtifact {
        &self.artifact
    }
}

pub(crate) fn authenticate_approval(
    checked: &Checked,
    author: u8,
    stream: &crate::crypto::stream::StreamKey,
    original: &[u8],
) -> Result<RecoveredApproval, Error> {
    authenticate_approval_with(checked, author, stream, original, |approval| {
        checked
            .verify_approval(approval, author)
            .map(|verified| verified.approval().selected())
            .map_err(|_| Error::Crypto)
    })
}

/// Reuse only the public mathematics for this exact vector and signing context.
/// The current original is still authenticated, decoded and bound to its full
/// group selection here. This proof grants no storage or private authority.
pub(crate) fn authenticate_verified_approval(
    checked: &Checked,
    author: u8,
    stream: &crate::crypto::stream::StreamKey,
    original: &[u8],
    verified: &crate::motion::signing_context::VerifiedApproval,
) -> Result<RecoveredApproval, Error> {
    authenticate_approval_with(checked, author, stream, original, |approval| {
        if verified.facts() != checked.facts()
            || verified.approval() != &approval
            || approval.manifest != checked.id()
            || approval.author != author
        {
            return Err(Error::Binding);
        }
        Ok(approval.selected())
    })
}

fn authenticate_approval_with(
    checked: &Checked,
    author: u8,
    stream: &crate::crypto::stream::StreamKey,
    original: &[u8],
    verify: impl FnOnce(crate::motion::sign_protocol::Approval) -> Result<Vec<u32>, Error>,
) -> Result<RecoveredApproval, Error> {
    use crate::envelope::{open, payload::Payload};
    use crate::motion::sign_protocol::Approval;
    let opened = open::open_seal(stream, &checked.profile().wallet, original)
        .map_err(|_| Error::Envelope)?;
    if checked.profile().owners.get(usize::from(author)) != Some(&opened.author.serialize()) {
        return Err(Error::Binding);
    }
    let Payload::FixedSigning {
        wallet_id,
        unsigned_txid,
        body,
    } = &opened.payload
    else {
        return Err(Error::Binding);
    };
    if *wallet_id != checked.profile().wallet
        || *unsigned_txid
            != checked
                .manifest()
                .proposal
                .txid()
                .map_err(|_| Error::Binding)?
    {
        return Err(Error::Binding);
    }
    let selected = verify(Approval::decode(body).map_err(|_| Error::Binding)?)?;
    let groups = checked
        .manifest()
        .groups
        .iter()
        .filter(|g| g.mask & (1u32 << author) != 0)
        .map(|g| g.mask)
        .collect::<Vec<_>>();
    if selected != groups {
        return Err(Error::Binding);
    }
    let plan = checked.plan(author, &groups).map_err(|_| Error::Binding)?;
    let artifact =
        crate::store::orderings::RetainedArtifact::from_opened(&opened).ok_or(Error::Binding)?;
    Ok(RecoveredApproval {
        plan,
        body: body.clone(),
        artifact,
    })
}

pub(crate) fn recover_approval(
    ledger: &mut Ledger,
    checked: &Checked,
    author: u8,
    stream: &crate::crypto::stream::StreamKey,
    original: &[u8],
) -> Result<Act, Error> {
    let recovery = authenticate_approval(checked, author, stream, original)?;
    Ok(ledger.fixed_recover_approval(checked, &recovery)?)
}
impl Publication {
    pub(crate) fn act(&self) -> [u8; 32] {
        self.act
    }
    pub(crate) fn artifact(&self) -> &crate::store::orderings::RetainedArtifact {
        &self.artifact
    }
}

pub(crate) fn prepare_approval_publication(
    ledger: &mut Ledger,
    checked: &Checked,
    id: [u8; 32],
    stream: &crate::crypto::stream::StreamKey,
    member: &impl crate::socket::seams::StreamSigner,
    now: u64,
    entropy: &mut impl crate::socket::seams::Entropy,
) -> Result<Publication, Error> {
    prepare_approval_publication_with(
        ledger,
        checked,
        id,
        stream,
        member,
        now,
        entropy,
        |approval, author| {
            checked
                .verify_approval(approval, author)
                .map(|_| ())
                .map_err(|_| Error::Crypto)
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn prepare_approval_publication_with(
    ledger: &mut Ledger,
    checked: &Checked,
    id: [u8; 32],
    stream: &crate::crypto::stream::StreamKey,
    member: &impl crate::socket::seams::StreamSigner,
    now: u64,
    entropy: &mut impl crate::socket::seams::Entropy,
    verify: impl FnOnce(crate::motion::sign_protocol::Approval, u8) -> Result<(), Error>,
) -> Result<Publication, Error> {
    use crate::envelope::{build, open, payload::Payload};
    use crate::motion::sign_protocol::Approval;
    use crate::store::orderings::RetainedArtifact;
    use bitcoin::hashes::Hash;
    let act = ledger.fixed_act(id)?;
    authority(ledger, &act)?;
    let profile = checked.profile();
    if checked
        .plan(act.plan.author, &act.plan.groups)
        .map_err(|_| Error::Binding)?
        != act.plan
        || profile.owners.get(usize::from(act.plan.author)) != Some(&member.public().serialize())
    {
        return Err(Error::Binding);
    }
    let body = ledger.fixed_read(act.result.as_ref().ok_or(Error::Binding)?)?;
    let approval = Approval::decode(&body).map_err(|_| Error::Binding)?;
    if approval.selected() != act.plan.groups {
        return Err(Error::Binding);
    }
    verify(approval, act.plan.author)?;
    let txid = bitcoin::Txid::from_byte_array(act.txid);
    let payload = Payload::FixedSigning {
        wallet_id: profile.wallet,
        unsigned_txid: txid,
        body,
    };
    let seal = if let Some(reference) = &act.publication {
        ledger.fixed_read(reference)?
    } else {
        build::build_seal(stream, member, &payload, &profile.wallet, now, entropy)
            .map_err(|_| Error::Envelope)?
    };
    let opened = open::open_seal(stream, &profile.wallet, &seal).map_err(|_| Error::Envelope)?;
    if opened.author != member.public() || opened.payload != payload {
        return Err(Error::Binding);
    }
    let artifact = RetainedArtifact::from_opened(&opened).ok_or(Error::Binding)?;
    let publication = Publication {
        act: id,
        artifact,
        size_class: payload.encode().map_err(|_| Error::Envelope)?.len() as u32,
    };
    ledger.fixed_save_publication(&publication)?;
    Ok(publication)
}

/// Retain and queue the original approval only after matching it against the
/// immutable saved result. Retries reuse that original; a new outer envelope
/// is not a new contribution and never consumes another nonce.
#[allow(clippy::too_many_arguments)]
pub(crate) fn queue_approval(
    ledger: &mut Ledger,
    checked: &Checked,
    id: [u8; 32],
    stream: &crate::crypto::stream::StreamKey,
    member: &impl crate::socket::seams::StreamSigner,
    publisher: &(impl crate::socket::seams::StreamSigner + ?Sized),
    relays: &[u8; 32],
    now: u64,
    entropy: &mut impl crate::socket::seams::Entropy,
) -> Result<[u8; 32], Error> {
    let publication =
        prepare_approval_publication(ledger, checked, id, stream, member, now, entropy)?;
    queue_publication(
        ledger,
        checked,
        id,
        stream,
        publisher,
        relays,
        now,
        entropy,
        publication,
    )
}

/// An exact public proof saves repeated mathematics, never current authority.
#[allow(clippy::too_many_arguments)]
pub(crate) fn queue_verified_approval(
    ledger: &mut Ledger,
    checked: &Checked,
    id: [u8; 32],
    stream: &crate::crypto::stream::StreamKey,
    member: &impl crate::socket::seams::StreamSigner,
    publisher: &(impl crate::socket::seams::StreamSigner + ?Sized),
    relays: &[u8; 32],
    now: u64,
    entropy: &mut impl crate::socket::seams::Entropy,
    proof: &crate::motion::signing_context::VerifiedApproval,
) -> Result<[u8; 32], Error> {
    let publication = prepare_approval_publication_with(
        ledger,
        checked,
        id,
        stream,
        member,
        now,
        entropy,
        |approval, author| {
            if proof.facts() != checked.facts()
                || proof.approval() != &approval
                || approval.author != author
                || approval.manifest != checked.id()
            {
                return Err(Error::Binding);
            }
            Ok(())
        },
    )?;
    queue_publication(
        ledger,
        checked,
        id,
        stream,
        publisher,
        relays,
        now,
        entropy,
        publication,
    )
}

#[allow(clippy::too_many_arguments)]
fn queue_publication(
    ledger: &mut Ledger,
    checked: &Checked,
    id: [u8; 32],
    stream: &crate::crypto::stream::StreamKey,
    publisher: &(impl crate::socket::seams::StreamSigner + ?Sized),
    relays: &[u8; 32],
    now: u64,
    entropy: &mut impl crate::socket::seams::Entropy,
    publication: Publication,
) -> Result<[u8; 32], Error> {
    use crate::envelope::build;
    use crate::store::orderings::OutboxRow;
    #[cfg(any(test, feature = "test-support"))]
    crate::table::cut::Cut::FixedPublicationSaved.reached();
    let artifact = publication.artifact();
    // The receipt remains after acknowledgement, so repeated calls cannot
    // create unbounded new envelopes or spend the delivery reserve twice.
    if ledger.fixed_delivery_projected(id)? {
        return Ok(artifact.logical_id);
    }
    let minted = build::wrap_retained_seal(
        stream,
        publisher,
        &checked.profile().wallet,
        &artifact.seal_json,
        now,
        entropy,
    )
    .map_err(|_| Error::Envelope)?;
    let act = ledger.fixed_act(id)?;
    authority(ledger, &act)?;
    let state = ledger
        .proposal_lifecycle(&artifact.txid)?
        .ok_or(Error::Closed)?;
    if act.released.is_none() {
        ledger.fixed_release(id, state.generation)?;
        #[cfg(any(test, feature = "test-support"))]
        crate::table::cut::Cut::FixedApprovalReleased.reached();
    }
    ledger.fixed_enqueue_approval(
        id,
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
    #[cfg(any(test, feature = "test-support"))]
    crate::table::cut::Cut::FixedApprovalQueued.reached();
    // Keep the protected promise while this payment can still need this
    // contribution. SQL accounts for its converted bytes; a restored older
    // database automatically regains the missing projection's reserve.
    Ok(artifact.logical_id)
}
impl From<LedgerError> for Error {
    fn from(e: LedgerError) -> Self {
        Self::Store(e)
    }
}
impl From<nonce_windows::Error> for Error {
    fn from(e: nonce_windows::Error) -> Self {
        Self::Window(e)
    }
}

/// Ephemeral authority, created only below after all exact claim receipts exist.
/// No Clone, serialization, public constructor, or externally mutable fields.
pub(crate) struct Permit {
    plan: Plan,
}
impl Permit {
    pub(crate) fn plan(&self) -> &Plan {
        &self.plan
    }
}

pub(super) fn authority(ledger: &Ledger, act: &Act) -> Result<(), Error> {
    use bitcoin::hashes::Hash;
    let txid = bitcoin::Txid::from_byte_array(act.txid);
    let read = ledger.signing_read(&txid)?;
    authority_facts(ledger, act, read.current(ledger)?)
}

/// Consume facts validated against the current store revision in this same
/// owner turn. Tally supplies its combined component/checkpoint/policy read.
pub(super) fn authority_facts(
    ledger: &Ledger,
    act: &Act,
    facts: &roundtable_core::store::signing_read::SigningRead,
) -> Result<(), Error> {
    use bitcoin::{hashes::Hash, Txid};
    use roundtable_core::store::signing_read::Refusal;
    facts.check(act).map_err(|error| match error {
        Refusal::WorkClosed => Error::Store(LedgerError::ProposalClosed),
        Refusal::Binding => Error::Store(LedgerError::ContextMismatch),
        Refusal::Closed => Error::Closed,
        Refusal::Complete => Error::Complete,
    })?;
    // Freshness is deliberately not captured in the durable read. It must
    // still hold after the last storage check, immediately before the caller's
    // remaining exact-plan/live-authority gates.
    if !ledger.musig2_chain_fresh(&Txid::from_byte_array(act.txid)) {
        return Err(Error::Chain);
    }
    Ok(())
}

/// Save -> claim -> sign -> verify -> save. Sending is a later operation on the
/// exact saved result. A replay reads the saved approval, never re-signs it.
pub(crate) fn approve(
    ledger: &mut Ledger,
    marker: &dyn NonceMarker,
    checked: &Checked,
    author: u8,
    groups: &[u32],
    evidence: &[u8],
    source: &Preprocessor<'_>,
) -> Result<Act, Error> {
    if checked.manifest().version().map_err(|_| Error::Binding)? != 1 {
        return Err(Error::Binding);
    }
    let act = ledger.fixed_prepare_act(checked, author, groups, evidence)?;
    if let Some(result) = &act.result {
        ledger.fixed_read(result)?;
        return Ok(act);
    }
    authority(ledger, &act)?;
    let id = act.plan.id().map_err(|_| Error::Binding)?;
    let mut descriptors = Vec::new();
    // Check all windows before consuming any: an already unavailable last
    // window must not needlessly burn the first window's otherwise usable pairs.
    for (window, mask) in &act.plan.claims {
        let descriptor = checked
            .manifest()
            .offers
            .iter()
            .find(|o| o.id().ok() == Some(*window))
            .ok_or(Error::Binding)?
            .legacy_descriptor()
            .map_err(|_| Error::Binding)?
            .clone();
        let state =
            nonce_windows::reconcile_in_act(ledger, marker, *window, &descriptor.scope, id)?;
        if state.descriptor != descriptor {
            return Err(Error::Binding);
        }
        let claim = Claim {
            mask: *mask,
            owner: act.plan.manifest,
            transcript: id,
        };
        if state.used() & mask != 0 && !state.claimed_by(claim) {
            return Err(Error::Window(nonce_windows::Error::Used));
        }
        descriptors.push((descriptor, claim));
    }
    for (descriptor, claim) in &descriptors {
        if !nonce_windows::can_resume_in_act(
            ledger,
            marker,
            descriptor.id(),
            &descriptor.scope,
            *claim,
            id,
        )? {
            nonce_windows::claim_in_act(
                ledger,
                marker,
                descriptor.id(),
                &descriptor.scope,
                *claim,
                id,
            )?;
        }
    }
    // Every claim is rechecked together. An uncertain write, another process,
    // or a partial multi-window claim never creates an approval capability.
    for (descriptor, claim) in &descriptors {
        if !nonce_windows::can_resume_in_act(
            ledger,
            marker,
            descriptor.id(),
            &descriptor.scope,
            *claim,
            id,
        )? {
            return Err(Error::Binding);
        }
    }
    authority(ledger, &act)?;
    if !ledger.fixed_plan_is_current(&act.plan)? {
        return Err(Error::Binding);
    }
    let permit = Permit {
        plan: act.plan.clone(),
    };
    let approval = checked
        .sign_claimed(&permit, source)
        .map_err(|_| Error::Crypto)?;
    #[cfg(any(test, feature = "test-support"))]
    crate::table::cut::Cut::FixedBeforeApprovalSave.reached();
    // Persist the complete public result even if chain freshness elapsed while
    // computing it. Further private work and eventual egress have their own
    // current-authority checks; discarding a finished result would only force
    // an unnecessary deterministic re-sign on the next visit.
    let saved = ledger.fixed_save_approval(id, &approval)?;
    #[cfg(any(test, feature = "test-support"))]
    crate::table::cut::Cut::FixedAfterApprovalSaved.reached();
    Ok(saved)
}
