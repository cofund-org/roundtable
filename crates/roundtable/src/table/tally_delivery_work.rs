//! Cooperative public dependency preparation. The original approval owns this
//! work; no prefix is a bundle, consent receipt or private signing capability.
use super::*;
use crate::{
    crypto::stream::Plane,
    motion::signing_context::{ApprovalCursor, PublicContext},
    store::orderings::fixed_inbox::Object,
};
use std::{collections::VecDeque, task::Poll};

pub(crate) struct Preparation {
    context: PublicContext,
    author: u8,
    stream: Id,
    plane: Plane,
    publisher: XOnlyPublicKey,
    id: Id,
    evidence: BlobRef,
    dependency: Option<BlobRef>,
    owners: Vec<XOnlyPublicKey>,
    manifest_slots: VecDeque<Id>,
    approval_slots: VecDeque<Id>,
    sources: Vec<Object>,
    seals: Vec<Vec<u8>>,
    now: u64,
    state: Option<State>,
}

enum State {
    Manifest,
    ManifestOrigins(Object, Vec<Vec<u8>>),
    Approval,
    ApprovalOrigins(Object, Vec<Vec<u8>>),
    ApprovalPartials(Object, ApprovalCursor),
    Seals(SealCheck),
    Wrap(VecDeque<AuthenticatedSeal>, Vec<Item>),
    Verify(Bundle, usize, Option<SealCheck>),
}

impl Preparation {
    pub(crate) fn new(
        ledger: &Ledger,
        checked: &Checked,
        author: u8,
        stream: &StreamKey,
        publisher: XOnlyPublicKey,
        now: u64,
    ) -> Result<Self, LedgerError> {
        if usize::from(author) >= checked.profile().owners.len() {
            return Err(invalid());
        }
        let groups = checked
            .manifest()
            .groups
            .iter()
            .filter(|g| g.mask & (1 << author) != 0)
            .map(|g| g.mask)
            .collect::<Vec<_>>();
        let id = checked
            .plan(author, &groups)
            .map_err(|_| invalid())?
            .id()
            .map_err(|_| invalid())?;
        let act = ledger.fixed_act(id)?;
        let txid = Txid::from_byte_array(act.txid);
        let owners = checked
            .profile()
            .owners
            .iter()
            .map(|key| XOnlyPublicKey::from_slice(key).map_err(|_| invalid()))
            .collect::<Result<Vec<_>, _>>()?;
        let (state, seals, manifest_slots, approval_slots) = if let Some(reference) =
            &act.dependencies
        {
            let bundle = Bundle::decode(&ledger.fixed_read(reference)?)?;
            if bundle.act != id {
                return Err(invalid());
            }
            (
                State::Verify(bundle, 0, None),
                Vec::new(),
                VecDeque::new(),
                VecDeque::new(),
            )
        } else {
            let originals =
                crate::table::fixed_proposing::decode_originals(&ledger.fixed_read(&act.evidence)?)
                    .ok();
            let manifest_slots = if originals.is_none() {
                ledger.fixed_payment_objects(&txid, 2)?.into()
            } else {
                VecDeque::new()
            };
            let state = if originals.is_some() {
                State::Approval
            } else {
                State::Manifest
            };
            (
                state,
                originals.unwrap_or_default(),
                manifest_slots,
                ledger.fixed_session_approvals(&txid, checked.id())?.into(),
            )
        };
        check_seal_budget(&seals)?;
        Ok(Self {
            context: PublicContext::new(checked),
            author,
            stream: stream.commitment(),
            plane: stream.plane(),
            publisher,
            id,
            evidence: act.evidence,
            dependency: act.dependencies,
            owners,
            manifest_slots,
            approval_slots,
            sources: Vec::new(),
            seals,
            now,
            state: Some(state),
        })
    }

    /// Each turn authenticates at most one original/outer envelope, checks one
    /// approval partial, or creates one wrapper. Finite lists are captured once;
    /// later arrivals cannot extend this approval's work or change its timestamp.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn step(
        &mut self,
        ledger: &Ledger,
        checked: &Checked,
        author: u8,
        stream: &StreamKey,
        publisher: &impl StreamSigner,
        entropy: &mut impl Entropy,
    ) -> Result<Poll<Bundle>, LedgerError> {
        // Consume on every error, including an altered context before the next
        // public unit. The member separately rechecks its original live owner,
        // exact consent and current protected manifest on every invocation.
        let state = self.state.take().ok_or_else(invalid)?;
        if !self.context.matches(checked)
            || self.author != author
            || self.stream != stream.commitment()
            || self.plane != stream.plane()
            || self.publisher != publisher.public()
        {
            return Err(invalid());
        }
        let current = ledger.fixed_act(self.id)?;
        if current.evidence != self.evidence || current.dependencies != self.dependency {
            return Err(invalid());
        }
        // Public bytes held across a yield do not stand in for current storage.
        // A stored complete closure is its own source. Replaying it must not
        // acquire a dependency on an older, unused evidence file.
        ledger.fixed_read(self.dependency.as_ref().unwrap_or(&self.evidence))?;
        let table = Table {
            wallet: checked.profile().wallet,
            configuration: checked.profile().configuration,
            scheme: checked.profile().scheme,
            owners: &self.owners,
            local: Some(author),
        };
        let next = match state {
            State::Manifest => {
                let slot = self.manifest_slots.pop_front().ok_or_else(invalid)?;
                match ledger.fixed_read_object(slot) {
                    Ok(object)
                        if object.author == checked.profile().proposer
                            && object.body == checked.manifest_bytes() =>
                    {
                        State::ManifestOrigins(object, Vec::new())
                    }
                    Ok(_) | Err(LedgerError::ContextMismatch) => State::Manifest,
                    Err(error) => return Err(error),
                }
            }
            State::ManifestOrigins(object, mut frames) => {
                if frames.len() < object.originals.len() {
                    match object.verify_origin(frames.len(), stream, &table) {
                        Ok(frame) => {
                            frames.push(frame);
                            State::ManifestOrigins(object, frames)
                        }
                        Err(_) => State::Manifest,
                    }
                } else if object.verify_original_bodies(frames).is_ok() {
                    self.seals = object.originals.clone();
                    check_seal_budget(&self.seals)?;
                    self.sources.push(object);
                    State::Approval
                } else {
                    State::Manifest
                }
            }
            State::Approval => {
                if let Some(slot) = self.approval_slots.pop_front() {
                    match ledger.fixed_read_object(slot) {
                        Ok(object)
                            if object.author != author
                                && object.author != checked.profile().proposer =>
                        {
                            State::ApprovalOrigins(object, Vec::new())
                        }
                        Ok(_) | Err(LedgerError::ContextMismatch) => State::Approval,
                        Err(error) => return Err(error),
                    }
                } else {
                    State::Seals(SealCheck::new(std::mem::take(&mut self.seals))?)
                }
            }
            State::ApprovalOrigins(object, mut frames) => {
                if frames.len() < object.originals.len() {
                    match object.verify_origin(frames.len(), stream, &table) {
                        Ok(frame) => {
                            frames.push(frame);
                            State::ApprovalOrigins(object, frames)
                        }
                        Err(_) => State::Approval,
                    }
                } else if object.verify_original_bodies(frames).is_ok() {
                    let approval = Approval::decode(&object.body).map_err(|_| invalid())?;
                    // The present original and its complete body were just
                    // authenticated. Reuse only this exact context's public
                    // mathematics; source presence is checked again at return.
                    if checked
                        .cached_public_approval(&approval, object.author)
                        .is_some()
                    {
                        self.retain_approval(object)?
                    } else {
                        match ApprovalCursor::new(checked, approval, object.author) {
                            Ok(cursor) => State::ApprovalPartials(object, cursor),
                            Err(_) => State::Approval,
                        }
                    }
                } else {
                    State::Approval
                }
            }
            State::ApprovalPartials(object, mut cursor) => match cursor.step(checked) {
                Ok(Poll::Pending) => State::ApprovalPartials(object, cursor),
                Ok(Poll::Ready(proof)) => {
                    checked.remember_public_approval(&proof);
                    self.retain_approval(object)?
                }
                Err(_) => State::Approval,
            },
            State::Seals(mut work) => match work.step(checked, author, stream)? {
                Poll::Pending => State::Seals(work),
                Poll::Ready(artifacts) => {
                    let sorted = artifacts
                        .into_iter()
                        .map(|a| (a.artifact.logical_id, a))
                        .collect::<BTreeMap<_, _>>();
                    State::Wrap(sorted.into_values().collect(), Vec::new())
                }
            },
            State::Wrap(mut artifacts, mut items) => {
                if let Some(AuthenticatedSeal { artifact, class }) = artifacts.pop_front() {
                    let minted = build::wrap_retained_seal(
                        stream,
                        publisher,
                        &checked.profile().wallet,
                        &artifact.seal_json,
                        self.now,
                        entropy,
                    )
                    .map_err(|_| invalid())?;
                    items.push(Item {
                        id: minted.id,
                        logical: artifact.logical_id,
                        event: minted.event,
                        seal: artifact.seal_json,
                        at: self.now,
                        class,
                    });
                    // Enforce the existing complete bundle limit while growing,
                    // not after retaining an oversized set of wrappers.
                    Bundle {
                        act: self.id,
                        items,
                    }
                    .into_checked_items()
                    .map(|items| State::Wrap(artifacts, items))?
                } else {
                    State::Verify(
                        Bundle {
                            act: self.id,
                            items,
                        },
                        0,
                        None,
                    )
                }
            }
            State::Verify(bundle, index, mut seals) => {
                if index < bundle.items.len() {
                    bundle.artifact(index, stream, checked.profile().wallet, self.publisher)?;
                    State::Verify(bundle, index + 1, seals)
                } else if let Some(work) = seals.as_mut() {
                    match work.step(checked, author, stream)? {
                        Poll::Pending => State::Verify(bundle, index, seals),
                        Poll::Ready(_) => {
                            // Authentication of every original has finished.
                            // Require the exact selected sources still exist;
                            // unrelated appends do not invalidate public proof.
                            for source in &self.sources {
                                if ledger.fixed_read_object(source.slot)? != *source {
                                    return Err(invalid());
                                }
                            }
                            bundle.encode()?;
                            return Ok(Poll::Ready(bundle));
                        }
                    }
                } else {
                    let work =
                        SealCheck::new(bundle.items.iter().map(|i| i.seal.clone()).collect())?;
                    State::Verify(bundle, index, Some(work))
                }
            }
        };
        self.state = Some(next);
        Ok(Poll::Pending)
    }

    // Called only after current origin authentication and a complete public
    // proof. Retaining these bytes never retains permission to sign.
    fn retain_approval(&mut self, object: Object) -> Result<State, LedgerError> {
        self.seals.extend(object.originals.iter().cloned());
        check_seal_budget(&self.seals)?;
        self.sources.push(object);
        Ok(State::Approval)
    }
}

fn check_seal_budget(seals: &[Vec<u8>]) -> Result<(), LedgerError> {
    if seals.len() > MAX_ITEMS
        || seals
            .iter()
            .any(|s| s.is_empty() || s.len() > event::MAX_EVENT_BYTES)
    {
        return Err(invalid());
    }
    let bytes = seals
        .iter()
        .try_fold(0usize, |n, s| n.checked_add(s.len()))
        .ok_or(LedgerError::Capacity)?;
    if bytes > Kind::TallyDependencies.limit() {
        return Err(LedgerError::Capacity);
    }
    Ok(())
}

struct AuthenticatedSeal {
    artifact: RetainedArtifact,
    class: u32,
}
struct SealCheck {
    seals: Vec<Vec<u8>>,
    next: usize,
    fragments: Vec<Fragment>,
    approvals: BTreeSet<u8>,
    logical: BTreeSet<Id>,
    artifacts: Vec<AuthenticatedSeal>,
    partials: Option<ApprovalCursor>,
}
impl SealCheck {
    fn new(seals: Vec<Vec<u8>>) -> Result<Self, LedgerError> {
        check_seal_budget(&seals)?;
        Ok(Self {
            seals,
            next: 0,
            fragments: Vec::new(),
            approvals: BTreeSet::new(),
            logical: BTreeSet::new(),
            artifacts: Vec::new(),
            partials: None,
        })
    }
    fn step(
        &mut self,
        checked: &Checked,
        author: u8,
        stream: &StreamKey,
    ) -> Result<Poll<Vec<AuthenticatedSeal>>, LedgerError> {
        if let Some(partials) = &mut self.partials {
            if let Poll::Ready(proof) = partials.step(checked).map_err(|_| invalid())? {
                checked.remember_public_approval(&proof);
                self.partials = None;
            }
            return Ok(Poll::Pending);
        }
        let profile = checked.profile();
        if let Some(seal) = self.seals.get(self.next) {
            let opened = open::open_seal(stream, &profile.wallet, seal).map_err(|_| invalid())?;
            let seat = profile
                .owners
                .iter()
                .position(|key| *key == opened.author.serialize())
                .ok_or_else(invalid)? as u8;
            let Payload::FixedSigning {
                wallet_id,
                unsigned_txid,
                body,
            } = &opened.payload
            else {
                return Err(invalid());
            };
            if *wallet_id != profile.wallet
                || *unsigned_txid != checked.manifest().proposal.txid().map_err(|_| invalid())?
                || !self.logical.insert(opened.logical_id)
            {
                return Err(invalid());
            }
            if seat == profile.proposer {
                self.fragments
                    .push(Fragment::decode(body).map_err(|_| invalid())?);
            } else {
                if seat == author || !self.approvals.insert(seat) {
                    return Err(invalid());
                }
                let approval = Approval::decode(body).map_err(|_| invalid())?;
                // open_seal above authenticates this current seal and author.
                // A changed vector cannot hit the exact public proof cache.
                if checked.cached_public_approval(&approval, seat).is_none() {
                    self.partials =
                        Some(ApprovalCursor::new(checked, approval, seat).map_err(|_| invalid())?);
                }
            }
            self.artifacts.push(AuthenticatedSeal {
                artifact: RetainedArtifact::from_opened(&opened).ok_or_else(invalid)?,
                class: opened.payload.encode().map_err(|_| invalid())?.len() as u32,
            });
            self.next += 1;
            return Ok(Poll::Pending);
        }
        self.fragments.sort_by_key(|f| f.index);
        if Fragment::assemble(profile.proposer, &self.fragments).map_err(|_| invalid())?
            != checked.manifest_bytes()
        {
            return Err(invalid());
        }
        Ok(Poll::Ready(std::mem::take(&mut self.artifacts)))
    }
}

impl Bundle {
    fn into_checked_items(self) -> Result<Vec<Item>, LedgerError> {
        self.encode()?;
        Ok(self.items)
    }
}
