//! Durable proposer production; callers receive only the one saved manifest.
use super::fixed_signing::Error;
use crate::{
    motion::{
        sign_protocol::Manifest,
        signing_context::{Checked, Context, PreparedProposal, Secret},
    },
    socket::seams::Entropy,
    store::orderings::Ledger,
};

/// The protected local engine choice, never the incoming wire version, chooses
/// public validation and exact template restoration.
#[derive(Clone, PartialEq, Eq)]
#[expect(
    clippy::large_enum_variant,
    reason = "Retain the one protected policy snapshot by value through original-message validation."
)]
pub(crate) enum PublicPolicy {
    Legacy,
    Tally(crate::motion::tally_policy::Policy),
}
impl PublicPolicy {
    pub(crate) fn load(ledger: &Ledger, manifest: &Manifest) -> Result<Self, Error> {
        if ledger.tally_policy()?.is_some() {
            return Ok(Self::Tally(ledger.tally_policy_for_manifest(manifest)?));
        }
        let _ = (ledger, manifest);
        Ok(Self::Legacy)
    }
    pub(crate) fn begin_check(
        &self,
        context: &Context,
        manifest: Manifest,
        author: u8,
    ) -> Result<crate::motion::signing_context::ManifestCheck, Error> {
        match self {
            Self::Legacy => context.begin_check(manifest, author),
            Self::Tally(policy) => context.begin_check_tally(manifest, author, policy),
        }
        .map_err(|_| Error::Crypto)
    }
    pub(crate) fn check(
        &self,
        context: &Context,
        manifest: Manifest,
        author: u8,
    ) -> Result<Checked, Error> {
        match self {
            Self::Legacy => context.check(manifest, author),
            Self::Tally(policy) => context.check_tally(manifest, author, policy),
        }
        .map_err(|_| Error::Crypto)
    }
}

pub(crate) fn check_manifest(
    ledger: &Ledger,
    context: &Context,
    manifest: Manifest,
    author: u8,
) -> Result<Checked, Error> {
    PublicPolicy::load(ledger, &manifest)?.check(context, manifest, author)
}
pub(crate) fn restore_plan(
    ledger: &Ledger,
    context: &Context,
    bytes: &[u8],
) -> Result<PreparedProposal, Error> {
    if ledger.tally_policy()?.is_some() {
        let policy = ledger
            .tally_policy_for_manifest(&Manifest::decode(bytes).map_err(|_| Error::Binding)?)?;
        return context
            .restore_tally_proposal(bytes, &policy)
            .map_err(|_| Error::Binding);
    }
    let _ = ledger;
    context.restore_proposal(bytes).map_err(|_| Error::Binding)
}
pub(crate) fn template_from_checked(
    ledger: &Ledger,
    context: &Context,
    checked: &Checked,
) -> Result<PreparedProposal, Error> {
    let mut template = checked.manifest().clone();
    for group in &mut template.groups {
        for input in &mut group.inputs {
            input.proposer_nonce = [0; 66];
            input.proposer_partial = [0; 32];
        }
    }
    restore_plan(
        ledger,
        context,
        &template.encode().map_err(|_| Error::Binding)?,
    )
}

pub(crate) struct Permit {
    plan: PreparedProposal,
}

/// Only a successful host-side immutable digest binding creates this proof.
/// It is deliberately neither constructible by callers nor serializable.
pub(crate) struct BoundManifest {
    plan: [u8; 32],
    manifest: [u8; 32],
    host: [u8; 32],
}
impl BoundManifest {
    pub(crate) fn matches(&self, plan: [u8; 32], manifest: [u8; 32], host: [u8; 32]) -> bool {
        self.plan == plan && self.manifest == manifest && self.host == host
    }
}
fn marker_error(error: super::nonce_marker::MarkerError) -> Error {
    Error::Window(super::nonce_windows::Error::Marker(error))
}
fn host_binding(ledger: &Ledger) -> Result<[u8; 32], Error> {
    host_binding_with_marker(ledger, super::nonce_marker::installed().as_deref())
}
pub(crate) fn host_binding_with_marker(
    ledger: &Ledger,
    marker: Option<&dyn super::nonce_marker::NonceMarker>,
) -> Result<[u8; 32], Error> {
    let marker =
        marker.ok_or_else(|| marker_error(super::nonce_marker::MarkerError::Unavailable))?;
    let binding = marker
        .installation_binding(ledger.history_identity())
        .map_err(marker_error)?;
    if binding == [0; 32] {
        return Err(marker_error(super::nonce_marker::MarkerError::Unavailable));
    }
    Ok(crate::motion::nonce_window::installation(
        ledger.history_identity(),
        binding,
    ))
}
pub(crate) fn prepare(
    ledger: &mut Ledger,
    plan: &PreparedProposal,
) -> Result<crate::store::fixed_proposals::Proposal, Error> {
    let binding = match ledger.fixed_proposer_for_payment(
        &plan.txid().map_err(|_| Error::Binding)?,
        plan.profile().proposer,
    )? {
        Some(p) => p.host_binding,
        None => {
            let expected = ledger
                .fixed_payment(&plan.txid().map_err(|_| Error::Binding)?)?
                .and_then(|p| p.proposer_host)
                .ok_or(Error::Binding)?;
            if host_binding(ledger)? != expected {
                return Err(marker_error(super::nonce_marker::MarkerError::Refused));
            }
            expected
        }
    };
    Ok(ledger.fixed_prepare_proposer(plan, binding)?)
}
pub(crate) fn authorize(
    ledger: &mut Ledger,
    plan: &PreparedProposal,
    authorization: &crate::store::proposals::ExactAuthorization,
) -> Result<crate::store::fixed_proposals::Proposal, Error> {
    let binding = approval_host(ledger, &authorization.txid)?;
    match host_binding(ledger) {
        Ok(current) if current == binding => {
            Ok(ledger.fixed_authorize_proposer(plan, authorization, binding)?)
        }
        unavailable => {
            ledger.fixed_prepare_signing_payment(
                authorization.txid,
                plan.profile(),
                plan.baseline(),
                plan.profile().proposer,
            )?;
            ledger.fixed_authorize_payment(authorization, binding)?;
            Err(match unavailable {
                Err(error) => error,
                Ok(_) => marker_error(super::nonce_marker::MarkerError::Refused),
            })
        }
    }
}
fn approval_host(ledger: &Ledger, txid: &bitcoin::Txid) -> Result<[u8; 32], Error> {
    approval_host_with_marker(ledger, txid, super::nonce_marker::installed().as_deref())
}
/// Preserve positive journal identity during a host outage. An owned job passes
/// its original marker, never a replacement global service after a yield.
pub(crate) fn approval_host_with_marker(
    ledger: &Ledger,
    txid: &bitcoin::Txid,
    marker: Option<&dyn super::nonce_marker::NonceMarker>,
) -> Result<[u8; 32], Error> {
    if let Some(binding) = ledger
        .fixed_payment(txid)?
        .and_then(|p| p.proposer_host)
        .or(ledger.nonce_windows()?.host_installation)
    {
        return Ok(binding);
    }
    let marker =
        marker.ok_or_else(|| marker_error(super::nonce_marker::MarkerError::Unavailable))?;
    let binding = marker
        .installation_binding(ledger.history_identity())
        .map_err(marker_error)?;
    if binding == [0; 32] {
        return Err(marker_error(super::nonce_marker::MarkerError::Unavailable));
    }
    Ok(crate::motion::nonce_window::installation(
        ledger.history_identity(),
        binding,
    ))
}
pub(crate) fn authorize_payment(
    ledger: &mut Ledger,
    authorization: &crate::store::proposals::ExactAuthorization,
) -> Result<(), Error> {
    let binding = approval_host(ledger, &authorization.txid)?;
    Ok(ledger.fixed_authorize_payment(authorization, binding)?)
}
fn bind(
    ledger: &Ledger,
    plan: &PreparedProposal,
    signed: &Checked,
) -> Result<BoundManifest, Error> {
    bind_on_host(ledger, plan, signed, false)
}
fn bind_on_host(
    ledger: &Ledger,
    plan: &PreparedProposal,
    signed: &Checked,
    authenticated_recovery: bool,
) -> Result<BoundManifest, Error> {
    bind_on_marker(
        ledger,
        plan,
        signed,
        authenticated_recovery,
        super::nonce_marker::installed().as_deref(),
    )
}
pub(crate) fn bind_with_marker(
    ledger: &Ledger,
    plan: &PreparedProposal,
    signed: &Checked,
    marker: Option<&dyn super::nonce_marker::NonceMarker>,
) -> Result<BoundManifest, Error> {
    bind_on_marker(ledger, plan, signed, false, marker)
}
fn bind_on_marker(
    ledger: &Ledger,
    plan: &PreparedProposal,
    signed: &Checked,
    authenticated_recovery: bool,
    marker: Option<&dyn super::nonce_marker::NonceMarker>,
) -> Result<BoundManifest, Error> {
    use bitcoin::hashes::Hash;
    let id = plan.id().map_err(|_| Error::Binding)?;
    let expected = match ledger.fixed_proposer_for_payment(
        &plan.txid().map_err(|_| Error::Binding)?,
        plan.profile().proposer,
    )? {
        Some(p) if p.id == id => p.host_binding,
        Some(_) => return Err(Error::Binding),
        None if authenticated_recovery => ledger.fixed_waiting_proposer_host(plan)?,
        None => return Err(Error::Binding),
    };
    let marker =
        marker.ok_or_else(|| marker_error(super::nonce_marker::MarkerError::Unavailable))?;
    let raw = marker
        .installation_binding(ledger.history_identity())
        .map_err(marker_error)?;
    if raw == [0; 32] {
        return Err(marker_error(super::nonce_marker::MarkerError::Unavailable));
    }
    let current = crate::motion::nonce_window::installation(ledger.history_identity(), raw);
    if !authenticated_recovery && current != expected {
        return Err(marker_error(super::nonce_marker::MarkerError::Refused));
    }
    let mut scope = plan.profile().wallet.to_vec();
    scope.extend(plan.profile().configuration);
    scope.extend(plan.txid().map_err(|_| Error::Binding)?.to_byte_array());
    scope.push(plan.profile().proposer);
    let key = super::nonce_marker::MarkerKey {
        history: crate::motion::sign_protocol::digest(
            b"proposer-publication-history",
            &ledger.history_identity(),
        ),
        stream: crate::motion::sign_protocol::digest(b"proposer-publication-payment", &scope)[..16]
            .try_into()
            .unwrap(),
    };
    marker
        .bind_proposal(key, signed.id())
        .map_err(marker_error)?;
    #[cfg(any(test, feature = "test-support"))]
    super::cut::Cut::FixedProposerBound.reached();
    Ok(BoundManifest {
        plan: id,
        manifest: signed.id(),
        host: current,
    })
}

pub(crate) fn saved(
    ledger: &Ledger,
    context: &Context,
    plan: &PreparedProposal,
) -> Result<Option<Checked>, Error> {
    let Some(p) = ledger.fixed_proposer_for_payment(
        &plan.txid().map_err(|_| Error::Binding)?,
        plan.profile().proposer,
    )?
    else {
        return Ok(None);
    };
    ledger.fixed_check_proposer(&p)?;
    if p.id != plan.id().map_err(|_| Error::Binding)?
        || ledger.fixed_read(&p.plan)? != plan.encode().map_err(|_| Error::Binding)?
    {
        return Err(Error::Binding);
    }
    let Some(reference) = p.manifest else {
        return Ok(None);
    };
    let checked = check_manifest(
        ledger,
        context,
        Manifest::decode(&ledger.fixed_read(&reference)?).map_err(|_| Error::Binding)?,
        p.seat,
    )?;
    if !plan.matches(&checked) {
        return Err(Error::Binding);
    }
    Ok(Some(checked))
}

/// A complete set of the proposer's authenticated original seals, matching
/// the already-approved immutable template and the current host's digest fence.
pub(crate) struct RecoveredPublication {
    publication: Publication,
    binding: BoundManifest,
}
impl RecoveredPublication {
    pub(crate) fn matches(&self, id: [u8; 32], manifest: [u8; 32]) -> bool {
        self.publication.id == id
            && self.binding.plan == id
            && self.binding.manifest == manifest
            && self.binding.host != [0; 32]
    }
    pub(crate) fn encode(&self) -> Vec<u8> {
        self.publication.encode()
    }
}

pub(crate) fn recover_originals(
    ledger: &mut Ledger,
    context: &Context,
    plan: &PreparedProposal,
    checked: &Checked,
    stream: &crate::crypto::stream::StreamKey,
    originals: &[Vec<u8>],
) -> Result<(), Error> {
    use crate::envelope::{open, payload::Payload};
    use crate::motion::sign_protocol::Fragment;
    let id = plan.id().map_err(|_| Error::Binding)?;
    let p = ledger.fixed_proposer_for_payment(
        &plan.txid().map_err(|_| Error::Binding)?,
        plan.profile().proposer,
    )?;
    let expected_host = if let Some(p) = &p {
        ledger.fixed_check_proposer(p)?;
        if p.id != id || ledger.fixed_read(&p.plan)? != plan.encode().map_err(|_| Error::Binding)? {
            return Err(Error::Binding);
        }
        p.host_binding
    } else {
        ledger.fixed_waiting_proposer_host(plan)?
    };
    if !plan.matches(checked)
        || context.facts() != plan.facts()
        || context.profile() != plan.profile()
        || originals.is_empty()
        || originals.len() > crate::motion::sign_protocol::MAX_FRAGMENTS
    {
        return Err(Error::Binding);
    }
    // Checked proves the Bitcoin shares. Independently authenticate who
    // published the entire manifest before creating this recovery capability.
    let body = checked.manifest().encode().map_err(|_| Error::Binding)?;
    let mut parts = Vec::new();
    for seal in originals {
        let opened =
            open::open_seal(stream, &plan.profile().wallet, seal).map_err(|_| Error::Envelope)?;
        if opened.author.serialize() != plan.profile().owners[usize::from(plan.profile().proposer)]
        {
            return Err(Error::Binding);
        }
        let Payload::FixedSigning {
            wallet_id,
            unsigned_txid,
            body: fragment,
        } = &opened.payload
        else {
            return Err(Error::Binding);
        };
        if *wallet_id != plan.profile().wallet
            || *unsigned_txid != plan.txid().map_err(|_| Error::Binding)?
        {
            return Err(Error::Binding);
        }
        let fragment = Fragment::decode(fragment).map_err(|_| Error::Binding)?;
        let class = opened.payload.encode().map_err(|_| Error::Envelope)?.len() as u32;
        let artifact = crate::store::orderings::RetainedArtifact::from_opened(&opened)
            .ok_or(Error::Binding)?;
        parts.push((fragment, artifact, class));
    }
    parts.sort_by_key(|p| p.0.index);
    let fragments = parts.iter().map(|p| p.0.clone()).collect::<Vec<_>>();
    if Fragment::assemble(plan.profile().proposer, &fragments).map_err(|_| Error::Binding)? != body
    {
        return Err(Error::Binding);
    }
    let publication = Publication {
        id,
        originals: parts.iter().map(|p| p.1.clone()).collect(),
        classes: parts.iter().map(|p| p.2).collect(),
    };
    // Both public objects are durable before the host write. Recovery after a
    // torn record can reverify the exact originals, without a spending key.
    if p.is_some() {
        ledger.fixed_stage_recovered_proposal(plan, checked, &publication.encode())?;
    } else {
        ledger.fixed_stage_waiting_recovery(plan, checked, &publication.encode())?;
    }
    let binding = bind_on_host(ledger, plan, checked, true)?;
    if p.is_none() {
        ledger.fixed_prepare_proposer(plan, expected_host)?;
        #[cfg(any(test, feature = "test-support"))]
        super::cut::Cut::FixedRecoveredPlan.reached();
    }
    ledger.fixed_recover_proposed(
        plan,
        checked,
        &RecoveredPublication {
            publication,
            binding,
        },
    )?;
    Ok(())
}
impl Permit {
    pub(crate) fn plan(&self) -> &PreparedProposal {
        &self.plan
    }
}

/// Inspect public recovery before invoking the private callback. The callback
/// runs in this same original-owner turn, after all existing private gates.
pub(crate) fn output(
    ledger: &Ledger,
    context: &Context,
    plan: &PreparedProposal,
    marker: Option<&dyn super::nonce_marker::NonceMarker>,
    compute: impl FnOnce(&Permit) -> Result<Checked, Error>,
) -> Result<(PreparedProposal, Checked), Error> {
    let p = ledger
        .fixed_proposer_for_payment(
            &plan.txid().map_err(|_| Error::Binding)?,
            plan.profile().proposer,
        )?
        .ok_or(Error::Binding)?;
    ledger.fixed_check_proposer(&p)?;
    if p.id != plan.id().map_err(|_| Error::Binding)?
        || ledger.fixed_read(&p.plan)? != plan.encode().map_err(|_| Error::Binding)?
    {
        return Err(Error::Binding);
    }
    let id = p.id;
    let restored = restore_plan(ledger, context, &ledger.fixed_read(&p.plan)?)?;
    if restored.id().map_err(|_| Error::Binding)? != id {
        return Err(Error::Binding);
    }
    if let Some(reference) = &p.manifest {
        let signed = check_manifest(
            ledger,
            context,
            Manifest::decode(&ledger.fixed_read(reference)?).map_err(|_| Error::Binding)?,
            p.seat,
        )?;
        if !restored.matches(&signed) {
            return Err(Error::Binding);
        }
        return Ok((restored, signed));
    }
    // A copied old preparation cannot create fresh private results on another
    // host. Public results already protected above remain replayable offline.
    if host_binding_with_marker(ledger, marker)? != p.host_binding {
        return Err(marker_error(super::nonce_marker::MarkerError::Refused));
    }
    for (reference, staged) in ledger.fixed_proposed_candidates(id)? {
        let Ok(bytes) = ledger.fixed_read_proposed_candidate(&reference, staged) else {
            continue;
        };
        let Ok(manifest) = Manifest::decode(&bytes) else {
            continue;
        };
        let Ok(signed) = check_manifest(ledger, context, manifest, p.seat) else {
            continue;
        };
        if !restored.matches(&signed) {
            continue;
        }
        return Ok((restored, signed));
    }
    let txid = plan.txid().map_err(|_| Error::Binding)?;
    ledger.fixed_check_proposer(&p)?;
    let state = ledger.proposal_lifecycle(&txid)?.ok_or(Error::Closed)?;
    if state.quorum_complete
        || ledger
            .fixed_payment(&txid)?
            .is_some_and(|p| p.completion.is_some())
    {
        return Err(Error::Complete);
    }
    if !state.permits_dispatch() || state.chain_suppressed {
        return Err(Error::Closed);
    }
    if !ledger.musig2_chain_fresh(&txid) {
        return Err(Error::Chain);
    }
    if ledger.tally_policy()?.is_some() {
        let policy = ledger.tally_policy_for_manifest(
            &Manifest::decode(&restored.encode().map_err(|_| Error::Binding)?)
                .map_err(|_| Error::Binding)?,
        )?;
        if !ledger.tally_private_policy_allowed(policy.id().map_err(|_| Error::Binding)?)? {
            return Err(Error::Closed);
        }
    }
    let signed = compute(&Permit {
        plan: restored.clone(),
    })?;
    if !restored.matches(&signed) {
        return Err(Error::Binding);
    }
    #[cfg(any(test, feature = "test-support"))]
    super::cut::Cut::FixedProposerComputed.reached();
    Ok((restored, signed))
}

pub(crate) fn produce(
    ledger: &mut Ledger,
    context: &Context,
    plan: &PreparedProposal,
    secret: Secret<'_>,
    entropy: &mut impl Entropy,
) -> Result<Checked, Error> {
    prepare(ledger, plan)?;
    if let Some(signed) = saved(ledger, context, plan)? {
        return Ok(signed);
    }
    let marker = super::nonce_marker::installed();
    let (restored, signed) = output(ledger, context, plan, marker.as_deref(), |permit| {
        context
            .sign_proposal(permit, secret, entropy)
            .map_err(|_| Error::Crypto)
    })?;
    ledger.fixed_stage_proposed(&restored, &signed)?;
    #[cfg(any(test, feature = "test-support"))]
    super::cut::Cut::FixedProposerStaged.reached();
    let binding = bind(ledger, &restored, &signed)?;
    ledger.fixed_save_proposed(&restored, &signed, &binding)?;
    #[cfg(any(test, feature = "test-support"))]
    super::cut::Cut::FixedProposerSaved.reached();
    Ok(signed)
}

pub(crate) struct Publication {
    id: [u8; 32],
    originals: Vec<crate::store::orderings::RetainedArtifact>,
    classes: Vec<u32>,
}
impl Publication {
    pub(crate) fn id(&self) -> [u8; 32] {
        self.id
    }
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut bytes = b"RTFP1".to_vec();
        bytes.push(self.originals.len() as u8);
        for a in &self.originals {
            bytes.extend((a.seal_json.len() as u32).to_be_bytes());
            bytes.extend(&a.seal_json);
        }
        bytes
    }
}
pub(crate) fn decode_originals(bytes: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
    if bytes.len() > crate::store::signing_blobs::Kind::FixedProposerOriginals.limit()
        || bytes.get(..5) != Some(b"RTFP1")
    {
        return Err(Error::Binding);
    }
    let count = usize::from(*bytes.get(5).ok_or(Error::Binding)?);
    if count == 0 || count > crate::motion::sign_protocol::MAX_FRAGMENTS {
        return Err(Error::Binding);
    }
    let mut at = 6;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let len = u32::from_be_bytes(
            bytes
                .get(at..at + 4)
                .ok_or(Error::Binding)?
                .try_into()
                .map_err(|_| Error::Binding)?,
        ) as usize;
        at += 4;
        if len == 0 || len > crate::socket::event::MAX_EVENT_BYTES {
            return Err(Error::Binding);
        }
        out.push(bytes.get(at..at + len).ok_or(Error::Binding)?.to_vec());
        at += len;
    }
    if at != bytes.len() {
        return Err(Error::Binding);
    }
    Ok(out)
}
pub(crate) fn publication(
    ledger: &Ledger,
    signed: &Checked,
    id: [u8; 32],
    stream: &crate::crypto::stream::StreamKey,
    member: &impl crate::socket::seams::StreamSigner,
    now: u64,
    entropy: &mut impl Entropy,
) -> Result<Publication, Error> {
    use crate::envelope::{build, open, payload::Payload};
    use crate::motion::sign_protocol::Fragment;
    use bitcoin::hashes::Hash;
    let p = ledger.fixed_proposer(id)?;
    ledger.fixed_check_proposer(&p)?;
    let body = signed.manifest().encode().map_err(|_| Error::Binding)?;
    if p.facts != signed.facts()
        || p.authority.baseline != signed.baseline()
        || ledger.fixed_read(p.manifest.as_ref().ok_or(Error::Binding)?)? != body
        || signed.profile().owners.get(p.seat as usize) != Some(&member.public().serialize())
    {
        return Err(Error::Binding);
    }
    let fragments = Fragment::split(p.seat, &body).map_err(|_| Error::Binding)?;
    // Authenticate every original against the exact saved signature vector.
    // Recover installed or staged originals before any fresh sealing entropy.
    let assemble = |saved: Option<Vec<Vec<u8>>>, entropy: &mut _| -> Result<Publication, Error> {
        if saved.as_ref().is_some_and(|s| s.len() != fragments.len()) {
            return Err(Error::Binding);
        }
        let mut originals = Vec::new();
        let mut classes = Vec::new();
        for (index, fragment) in fragments.iter().enumerate() {
            let payload = Payload::FixedSigning {
                wallet_id: signed.profile().wallet,
                unsigned_txid: bitcoin::Txid::from_byte_array(p.txid),
                body: fragment.encode().map_err(|_| Error::Binding)?,
            };
            let seal = match &saved {
                Some(s) => s[index].clone(),
                None => build::build_seal(
                    stream,
                    member,
                    &payload,
                    &signed.profile().wallet,
                    now,
                    entropy,
                )
                .map_err(|_| Error::Envelope)?,
            };
            let opened = open::open_seal(stream, &signed.profile().wallet, &seal)
                .map_err(|_| Error::Envelope)?;
            if opened.author != member.public() || opened.payload != payload {
                return Err(Error::Binding);
            }
            originals.push(
                crate::store::orderings::RetainedArtifact::from_opened(&opened)
                    .ok_or(Error::Binding)?,
            );
            classes.push(payload.encode().map_err(|_| Error::Envelope)?.len() as u32);
        }
        Ok(Publication {
            id,
            originals,
            classes,
        })
    };
    if let Some(reference) = &p.originals {
        return assemble(
            Some(decode_originals(&ledger.fixed_read(reference)?)?),
            entropy,
        );
    }
    for (reference, staged) in ledger.fixed_publication_candidates(id)? {
        let Ok(bytes) = ledger.fixed_read_publication_candidate(&reference, staged) else {
            continue;
        };
        let Ok(originals) = decode_originals(&bytes) else {
            continue;
        };
        if let Ok(publication) = assemble(Some(originals), entropy) {
            return Ok(publication);
        }
    }
    assemble(None, entropy)
}
pub(crate) fn prepare_publication(
    ledger: &mut Ledger,
    signed: &Checked,
    id: [u8; 32],
    stream: &crate::crypto::stream::StreamKey,
    member: &impl crate::socket::seams::StreamSigner,
    now: u64,
    entropy: &mut impl Entropy,
) -> Result<Publication, Error> {
    let publication = publication(ledger, signed, id, stream, member, now, entropy)?;
    ledger.fixed_save_proposer_publication(&publication)?;
    #[cfg(any(test, feature = "test-support"))]
    super::cut::Cut::FixedProposerOriginals.reached();
    Ok(publication)
}

/// Bounded public work: no spending key is needed to finish queued fragments.
#[allow(clippy::too_many_arguments)]
pub(crate) fn queue(
    ledger: &mut Ledger,
    signed: &Checked,
    id: [u8; 32],
    stream: &crate::crypto::stream::StreamKey,
    member: &impl crate::socket::seams::StreamSigner,
    publisher: &(impl crate::socket::seams::StreamSigner + ?Sized),
    relays: &[u8; 32],
    now: u64,
    limit: usize,
    entropy: &mut impl Entropy,
) -> Result<usize, Error> {
    use bitcoin::hashes::Hash;
    if !(1..=8).contains(&limit) {
        return Err(Error::Binding);
    }
    let p = ledger.fixed_proposer(id)?;
    let txid = bitcoin::Txid::from_byte_array(p.txid);
    let state = ledger.proposal_lifecycle(&txid)?.ok_or(Error::Closed)?;
    if !state.permits_dispatch() || state.chain_suppressed {
        return Err(Error::Closed);
    }
    if !ledger.musig2_chain_fresh(&txid) {
        return Err(Error::Chain);
    }
    let publication = prepare_publication(ledger, signed, id, stream, member, now, entropy)?;
    ledger.fixed_release_proposer(id, state.generation)?;
    #[cfg(any(test, feature = "test-support"))]
    super::cut::Cut::FixedProposerReleased.reached();
    let mut queued = 0;
    for (a, class) in publication.originals.iter().zip(publication.classes) {
        if ledger.fixed_proposer_artifact_projected(id, a.logical_id)? {
            continue;
        }
        if queued == limit {
            break;
        }
        let minted = crate::envelope::build::wrap_retained_seal(
            stream,
            publisher,
            &signed.profile().wallet,
            &a.seal_json,
            now,
            entropy,
        )
        .map_err(|_| Error::Envelope)?;
        ledger.fixed_enqueue_proposer(
            id,
            crate::store::orderings::OutboxRow {
                event_id: &minted.id,
                event_json: &minted.event,
                created_at: now,
                size_class: class,
                relay_list_hash: relays,
            },
            a,
            now,
        )?;
        queued += 1;
        #[cfg(any(test, feature = "test-support"))]
        super::cut::Cut::FixedProposerFragmentQueued.reached();
    }
    Ok(queued)
}

/// Select one unprojected original and retain its exact wrapper before any SQL.
#[expect(
    clippy::too_many_arguments,
    reason = "Exact original signers, relay policy, time and entropy stay supplied by the owning operation."
)]
pub(crate) fn next_queue_input(
    ledger: &Ledger,
    signed: &Checked,
    id: [u8; 32],
    stream: &crate::crypto::stream::StreamKey,
    member: &impl crate::socket::seams::StreamSigner,
    publisher: &(impl crate::socket::seams::StreamSigner + ?Sized),
    relays: &[u8; 32],
    now: u64,
    entropy: &mut impl Entropy,
) -> Result<Option<crate::store::orderings::proposer_queue::Input>, Error> {
    use bitcoin::hashes::Hash;
    let p = ledger.fixed_proposer(id)?;
    let life = ledger
        .proposal_lifecycle(&bitcoin::Txid::from_byte_array(p.txid))?
        .ok_or(Error::Closed)?;
    if !life.permits_dispatch() || life.chain_suppressed {
        return Err(Error::Closed);
    }
    if !ledger.musig2_chain_fresh(&bitcoin::Txid::from_byte_array(p.txid)) {
        return Err(Error::Chain);
    }
    if p.originals.is_none() || p.released.is_none() {
        return Err(Error::Binding);
    }
    let publication = publication(ledger, signed, id, stream, member, now, entropy)?;
    let mut fragments = publication.originals.into_iter().zip(publication.classes);
    while let Some((artifact, size_class)) = fragments.next() {
        if ledger.fixed_proposer_artifact_projected(id, artifact.logical_id)? {
            continue;
        }
        let minted = crate::envelope::build::wrap_retained_seal(
            stream,
            publisher,
            &signed.profile().wallet,
            &artifact.seal_json,
            now,
            entropy,
        )
        .map_err(|_| Error::Envelope)?;
        return Ok(Some(crate::store::orderings::proposer_queue::Input {
            has_following_fragment: fragments.len() != 0,
            proposal: id,
            generation: life.generation,
            artifact,
            event: minted.id,
            body: minted.event,
            routes: *relays,
            size_class,
            created_at: now,
            retained_at: now,
        }));
    }
    Ok(None)
}
