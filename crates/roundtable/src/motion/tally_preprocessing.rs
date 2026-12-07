//! Actual native backends under the Tally pre-derivation binding.
use super::*;
use crate::motion::{
    nonce_domain,
    tally_codec::tagged,
    tally_nonce::{Header, Offer as TallyOffer},
    tally_policy::Policy,
};
use bitcoin::secp256k1::{Keypair, Message, Secp256k1};

impl Preprocessor<'_> {
    pub(crate) fn tally_scheme(&self) -> Scheme {
        match &self.backend {
            KeyPathPolicy::Musig2(_) => Scheme::Musig2,
            KeyPathPolicy::Frost(_) => Scheme::Frost,
        }
    }
    pub(super) fn tally_nonce(
        &self,
        header: &Header,
        policy: &Policy,
        domain: &nonce_domain::Secret,
        index: u8,
    ) -> Result<Nonce, Error> {
        let members = match &self.backend {
            KeyPathPolicy::Musig2(p) => p.signer_count(),
            KeyPathPolicy::Frost(p) => p.signer_count(),
        };
        if header.owner != self.author
            || header.scheme != self.tally_scheme()
            || policy.roster.len() != members
        {
            return Err(Error::Binding);
        }
        let seed = domain
            .nonce_seed(self.seal, header, policy, index)
            .map_err(|_| Error::Binding)?;
        let mut extra = b"Roundtable/Tally/v2/backend\0".to_vec();
        extra.extend(header.id().map_err(|_| Error::Binding)?);
        extra.extend(u32::from(index).to_be_bytes());
        self.backend_nonce(header.scheme, header.proposer, &seed, &extra)
    }
    pub(crate) fn tally_offer(
        &self,
        header: Header,
        policy: &Policy,
        domain: &nonce_domain::Secret,
    ) -> Result<TallyOffer, Error> {
        header.validate_for(policy).map_err(|_| Error::Binding)?;
        let mut pairs = Vec::with_capacity(header.count as usize);
        let mut tags = Vec::with_capacity(header.count as usize);
        for index in 0..header.count {
            pairs.push(self.tally_nonce(&header, policy, domain, index)?.public());
            tags.push(
                domain
                    .resource_tag(self.seal, &header, policy, index)
                    .map_err(|_| Error::Binding)?,
            );
        }
        let mut offer = TallyOffer {
            header,
            pairs,
            tags,
            signature: [0; 64],
        };
        let digest = tagged(
            b"Roundtable/Tally/v2/offer",
            &offer.unsigned().map_err(|_| Error::Encoding)?,
        );
        let secp = Secp256k1::new();
        offer.signature = secp
            .sign_schnorr_no_aux_rand(
                &Message::from_digest(digest),
                &Keypair::from_secret_key(&secp, self.seal),
            )
            .serialize();
        offer.verify().map_err(|_| Error::Proof)?;
        Ok(offer)
    }
    /// Authenticate public bytes and recompute every actual owned pair/tag.
    /// A valid owner signature alone cannot authorize relabelled preprocessing.
    pub(crate) fn validate_tally_offer(
        &self,
        offer: &TallyOffer,
        policy: &Policy,
        domain: &nonce_domain::Secret,
    ) -> Result<(), Error> {
        offer.verify().map_err(|_| Error::Proof)?;
        for index in 0..offer.header.count {
            if self
                .tally_nonce(&offer.header, policy, domain, index)?
                .public()
                != offer.pairs[index as usize]
                || domain
                    .resource_tag(self.seal, &offer.header, policy, index)
                    .map_err(|_| Error::Binding)?
                    != offer.tags[index as usize]
            {
                return Err(Error::Binding);
            }
        }
        Ok(())
    }
}

impl Context {
    fn tally_plan_policy(
        &self,
        offers: &[sign_protocol::ManifestOffer],
        policy: &Policy,
    ) -> Result<(), Error> {
        policy.validate().map_err(|_| Error::Binding)?;
        if policy.wallet != self.profile.wallet
            || policy.configuration != self.profile.configuration
            || policy.roster.iter().map(|pair| pair.0).collect::<Vec<_>>() != self.profile.owners
        {
            return Err(Error::Binding);
        }
        for offer in offers {
            let sign_protocol::ManifestOffer::Tally(offer) = offer else {
                return Err(Error::Binding);
            };
            offer
                .header
                .validate_for(policy)
                .map_err(|_| Error::Binding)?;
            if offer.header.scheme != self.profile.scheme
                || offer.header.proposer != self.profile.proposer
            {
                return Err(Error::Binding);
            }
        }
        Ok(())
    }
    /// First binding of a plan checks naming margin under its exact policy.
    pub(crate) fn prepare_tally_proposal(
        &self,
        proposal: Proposal,
        offers: Vec<TallyOffer>,
        layout: Vec<LayoutGroup>,
        policy: &Policy,
        view: &crate::table::tally_chain::View,
    ) -> Result<PreparedProposal, Error> {
        for offer in &offers {
            view.naming_eligible(&offer.header, policy)
                .map_err(|_| Error::Binding)?;
        }
        let offers = offers
            .into_iter()
            .map(sign_protocol::ManifestOffer::Tally)
            .collect::<Vec<_>>();
        self.tally_plan_policy(&offers, policy)?;
        self.prepare_plan(proposal, offers, layout)
    }
    /// Restore only the exact previously bound public template. This creates
    /// no private permission and does not replace its offers with newer supply.
    pub(crate) fn restore_tally_proposal(
        &self,
        bytes: &[u8],
        policy: &Policy,
    ) -> Result<PreparedProposal, Error> {
        let template = Manifest::decode(bytes).map_err(|_| Error::Encoding)?;
        if template.version().map_err(|_| Error::Binding)? != 2
            || template
                .groups
                .iter()
                .flat_map(|g| &g.inputs)
                .any(|i| i.proposer_nonce != [0; 66] || i.proposer_partial != [0; 32])
        {
            return Err(Error::Binding);
        }
        self.tally_plan_policy(&template.offers, policy)?;
        let layout = template.layout();
        self.prepare_plan(template.proposal, template.offers, layout)
    }
    /// Public payment/contribution verification is independent of nonce expiry;
    /// the later private gate checks each owner's remaining live resources.
    pub(crate) fn check_tally(
        &self,
        manifest: Manifest,
        author: u8,
        policy: &Policy,
    ) -> Result<Checked, Error> {
        self.begin_check_tally(manifest, author, policy)?.finish()
    }

    /// Own the original public interpretation across yields. Policy and local
    /// facts are captured, not a live chain/approval or nonce-use capability.
    pub(crate) fn begin_check_tally(
        &self,
        manifest: Manifest,
        author: u8,
        policy: &Policy,
    ) -> Result<ManifestCheck, Error> {
        if manifest.version().map_err(|_| Error::Binding)? != 2 {
            return Err(Error::Binding);
        }
        self.tally_plan_policy(&manifest.offers, policy)?;
        Ok(ManifestCheck::new(self.clone(), manifest, author))
    }
}

/// Public output verified against one exact immutable native session.
pub(crate) struct VerifiedTallyComponent {
    act: Id,
    ordinal: u8,
    component: crate::store::tally_private::Component,
    partial: Id,
}
impl VerifiedTallyComponent {
    pub(crate) fn act(&self) -> Id {
        self.act
    }
    pub(crate) fn ordinal(&self) -> u8 {
        self.ordinal
    }
    pub(crate) fn component(&self) -> crate::store::tally_private::Component {
        self.component
    }
    pub(crate) fn partial(&self) -> Id {
        self.partial
    }
}
impl Checked {
    pub(crate) fn tally_components(
        &self,
        plan: &sign_protocol::Plan,
        bindings: &[crate::store::tally_private::Binding],
    ) -> Result<Vec<crate::store::tally_private::Component>, Error> {
        if self.manifest.version().map_err(|_| Error::Binding)? != 2
            || self.plan(plan.author, &plan.groups)? != *plan
        {
            return Err(Error::Binding);
        }
        let mut components = Vec::new();
        for mask in &plan.groups {
            let group = self
                .manifest
                .groups
                .iter()
                .find(|g| g.mask == *mask)
                .ok_or(Error::Binding)?;
            let position = (0..plan.author)
                .filter(|s| *s != self.profile.proposer && mask & (1 << s) != 0)
                .count();
            for (input, row) in group.inputs.iter().enumerate() {
                let r = row.others.get(position).ok_or(Error::Binding)?;
                let sign_protocol::ManifestOffer::Tally(offer) = self
                    .manifest
                    .offers
                    .get(r.offer as usize)
                    .ok_or(Error::Binding)?
                else {
                    return Err(Error::Binding);
                };
                let header = offer.header.id().map_err(|_| Error::Binding)?;
                let binding = bindings
                    .iter()
                    .position(|b| b.header == header && b.mask & (1 << r.index) != 0)
                    .ok_or(Error::Binding)?;
                components.push(crate::store::tally_private::Component {
                    group: *mask,
                    input: input as u8,
                    binding: binding as u8,
                    index: r.index,
                });
            }
        }
        Ok(components)
    }
    pub(crate) fn tally_component_offer(
        &self,
        plan: &sign_protocol::Plan,
        state: &crate::store::tally_private::State,
        ordinal: u8,
    ) -> Result<&TallyOffer, Error> {
        if !state.valid(plan) || self.tally_components(plan, &state.bindings)? != state.components {
            return Err(Error::Binding);
        }
        let c = state
            .components
            .get(ordinal as usize)
            .ok_or(Error::Binding)?;
        let group = self
            .manifest
            .groups
            .iter()
            .find(|g| g.mask == c.group)
            .ok_or(Error::Binding)?;
        let position = (0..plan.author)
            .filter(|s| *s != self.profile.proposer && c.group & (1 << s) != 0)
            .count();
        let r = group
            .inputs
            .get(c.input as usize)
            .and_then(|i| i.others.get(position))
            .ok_or(Error::Binding)?;
        let sign_protocol::ManifestOffer::Tally(offer) = self
            .manifest
            .offers
            .get(r.offer as usize)
            .ok_or(Error::Binding)?
        else {
            return Err(Error::Binding);
        };
        Ok(offer)
    }
    /// The permit is moved, never borrowed or reconstructed from a journal.
    pub(crate) fn sign_tally_component<L: crate::socket::seams::RelayLink>(
        &self,
        permit: crate::table::tally_signing::ComponentPermit<'_, L>,
        source: &Preprocessor<'_>,
        domain: &nonce_domain::Secret,
    ) -> Result<VerifiedTallyComponent, Error> {
        let (plan, state, ordinal, policy) = permit.binding();
        if source.author != plan.author {
            return Err(Error::Binding);
        }
        let offer = self.tally_component_offer(plan, state, ordinal)?;
        let component = state.components[ordinal as usize];
        permit.trace_phase("private-derive");
        let nonce = source.tally_nonce(&offer.header, policy, domain, component.index)?;
        if nonce.public() != offer.pairs[component.index as usize]
            || domain
                .resource_tag(source.seal, &offer.header, policy, component.index)
                .map_err(|_| Error::Binding)?
                != offer.tags[component.index as usize]
        {
            return Err(Error::Binding);
        }
        let session = self
            .sessions
            .get(&(component.group, component.input))
            .ok_or(Error::Binding)?;
        let act = plan.id().map_err(|_| Error::Binding)?;
        let author = plan.author;
        #[cfg(any(test, feature = "test-support"))]
        let observed = crate::table::cut::nonce_resources::Component {
            author,
            manifest: plan.manifest,
            plan: act,
            ordinal,
            group: component.group,
            input: component.input,
            header: state.bindings[component.binding as usize].header,
            index: component.index,
            tag: offer.tags[component.index as usize],
            policy: state.policy,
            owner: state.owner,
        };
        permit.trace_phase("private-derived");
        let partial = permit.invoke(&offer.header, || {
            session.sign_observed(
                author,
                nonce,
                #[cfg(any(test, feature = "test-support"))]
                None,
                #[cfg(any(test, feature = "test-support"))]
                Some(observed),
            )
        })?;
        Ok(VerifiedTallyComponent {
            act,
            ordinal,
            component,
            partial,
        })
    }
    /// Rebuilding a complete public vector never calls a nonce or signer API.
    pub(crate) fn tally_saved_approval(
        &self,
        plan: &sign_protocol::Plan,
        state: &crate::store::tally_private::State,
    ) -> Result<VerifiedApproval, Error> {
        self.verify_approval(self.tally_saved_approval_body(plan, state)?, plan.author)
    }

    /// Assemble public Saved components without draining their verification.
    pub(crate) fn tally_saved_approval_body(
        &self,
        plan: &sign_protocol::Plan,
        state: &crate::store::tally_private::State,
    ) -> Result<Approval, Error> {
        if !state.complete() || self.tally_components(plan, &state.bindings)? != state.components {
            return Err(Error::Binding);
        }
        let mut contributions = Vec::<sign_protocol::Contribution>::new();
        for (component, partial) in state.components.iter().zip(&state.saved) {
            if contributions
                .last()
                .is_none_or(|c| c.group != component.group)
            {
                contributions.push(sign_protocol::Contribution {
                    group: component.group,
                    partials: vec![],
                });
            }
            contributions
                .last_mut()
                .ok_or(Error::Binding)?
                .partials
                .push(*partial);
        }
        Ok(Approval {
            manifest: plan.manifest,
            author: plan.author,
            contributions,
        })
    }
}
