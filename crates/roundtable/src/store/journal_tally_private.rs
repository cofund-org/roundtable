//! Fold-time checks for native allocations behind public Tally references.
use super::*;
use crate::store::{
    nonce_windows::Claim,
    tally_private::{Record as T, State},
};
use bitcoin::hashes::Hash;

impl JournalIndex {
    /// Public recovery may still need these exact allocation/claim facts.
    pub(crate) fn tally_allocation_needed(&self, window: [u8; 16]) -> bool {
        self.fixed_acts.acts.values().any(|a| {
            a.tally_profile
                && !self.fixed_acts.closed.contains(&a.txid)
                && (a
                    .native_claims()
                    .is_some_and(|claims| claims.iter().any(|(id, _)| *id == window))
                    || a.plan.claims.iter().any(|(handle, _)| {
                        self.tally_supply
                            .windows
                            .iter()
                            .any(|(header, w)| header[..16] == *handle && w.allocation == window)
                    }))
        })
    }

    /// Resolve a public plan's handles only against locally authenticated full
    /// headers. A missing/ambiguous mapping can never authorize private work.
    pub(crate) fn tally_plan_allocations(
        &self,
        plan: &crate::motion::sign_protocol::Plan,
        proposer: u8,
        wallet: [u8; 32],
        configuration: [u8; 32],
        require_all: bool,
    ) -> Option<Vec<([u8; 16], u32)>> {
        let mut result = Vec::new();
        for (id, mask) in &plan.claims {
            let mut candidates = self
                .tally_supply
                .windows
                .iter()
                .filter(|(h, _)| h[..16] == id[..]);
            let Some((header, window)) = candidates.next() else {
                if require_all {
                    return None;
                } else {
                    continue;
                }
            };
            if candidates.next().is_some() {
                return None;
            }
            let offer = window.decoded().ok()?;
            let h = &offer.header;
            if h.id().ok()? != *header
                || h.owner != plan.author
                || h.proposer != proposer
                || h.wallet != wallet
                || h.configuration != configuration
                || mask & !crate::motion::tally_checkpoint::full_mask(h.count).ok()? != 0
            {
                return None;
            }
            result.push((window.allocation, *mask));
        }
        Some(result)
    }
    fn tally_binding_valid(
        &self,
        act: &super::super::fixed_acts::Act,
        state: &State,
    ) -> Option<()> {
        if !act.tally_profile
            || !state.valid(&act.plan)
            || self.tally_checkpoints.holds_owner(state.owner)
        {
            return None;
        }
        let capacity = self.fixed_acts.capacity.get(&act.txid)?;
        for binding in &state.bindings {
            let stored = self.tally_supply.windows.get(&binding.header)?;
            let h = stored.decoded().ok()?.header;
            let local = self.nonce_windows.windows.get(&binding.allocation)?;
            if h.id().ok()? != binding.header
                || h.policy != state.policy
                || h.owner_seal != state.owner
                || h.owner != act.plan.author
                || h.proposer != act.proposer
                || h.wallet != capacity.wallet
                || h.configuration != capacity.configuration
                || stored.allocation != binding.allocation
                || stored.activated.is_none()
                || stored.retired
                || local.descriptor != stored.descriptor().ok()?
                || local.retired.is_some()
                || local.used() & binding.mask != 0
            {
                return None;
            }
        }
        Some(())
    }
    pub(crate) fn tally_result_claims_stand(
        &self,
        act: &crate::store::fixed_acts::Act,
        id: [u8; 32],
    ) -> bool {
        if act
            .tally
            .as_ref()
            .is_some_and(|s| self.tally_checkpoints.holds_owner(s.owner))
        {
            return false;
        }
        let claims = if let Some(claims) = act.native_claims() {
            claims
        } else if act.tally_profile && act.result.is_some() && act.publication.is_some() {
            let Some(capacity) = self.fixed_acts.capacity.get(&act.txid) else {
                return false;
            };
            let Some(claims) = self.tally_plan_allocations(
                &act.plan,
                act.proposer,
                capacity.wallet,
                capacity.configuration,
                false,
            ) else {
                return false;
            };
            claims
        } else {
            return false;
        };
        self.nonce_windows.stand_for(&claims, act.plan.manifest, id)
    }
    pub(crate) fn absorb_tally_private(&mut self, value: &T, bytes: usize) -> Option<()> {
        let id = value.act();
        let act = self.fixed_acts.acts.get(&id)?;
        let auth = self.authorization(&bitcoin::Txid::from_byte_array(act.txid))?;
        if !act.tally_profile
            || act.result.is_some()
            || self.fixed_acts.closed.contains(&act.txid)
            || self
                .fixed_acts
                .payments
                .payments
                .get(&act.txid)?
                .completion
                .is_some()
            || auth.recovered
            || auth.state == super::super::latch::LatchState::Released
            || auth.baseline_commitment != act.authority.baseline
            || auth.review_commitment != act.authority.review
            || auth.incarnation != act.authority.incarnation
        {
            return None;
        }
        // Archived policies authorize public validation only. The durable
        // transition intent also fences old Bound/Confirmed/Entering records.
        if !matches!(value, T::Saved { .. }) {
            if let Some(current) = &self.tally_policy {
                let policy = crate::motion::tally_policy::Policy::decode(current)
                    .ok()?
                    .id()
                    .ok()?;
                let selected = match value {
                    T::Bound { state, .. } => state.policy,
                    _ => act.tally.as_ref()?.policy,
                };
                if selected != policy {
                    return None;
                }
            }
        }
        let next = match value {
            T::Bound { state, .. } => {
                if act.tally.is_some() || act.consumed {
                    return None;
                }
                self.tally_binding_valid(act, state)?;
                state.as_ref().clone()
            }
            _ => {
                let mut state = act.tally.clone()?;
                if !matches!(value, T::Saved { .. })
                    && self.tally_checkpoints.holds_owner(state.owner)
                {
                    return None;
                }
                if let T::Confirmed { event, .. } = value {
                    let slot = self
                        .tally_checkpoints
                        .slots
                        .get(&(state.policy, state.owner))?;
                    if slot.conflict.is_some()
                        || slot.confirmed.as_ref()?.event() != *event
                        || slot.latest().ok()??.event() != *event
                    {
                        return None;
                    }
                    let c = slot.confirmed.as_ref()?.checkpoint().ok()?;
                    if c.runtime != state.runtime
                        || c.attempt != state.attempt
                        || c.context != act.plan.manifest
                        || c.plan != id
                        || c.delta.len() != state.bindings.len()
                    {
                        return None;
                    }
                    for (delta, binding) in c.delta.iter().zip(&state.bindings) {
                        let local = self.nonce_windows.windows.get(&binding.allocation)?;
                        if delta.header != binding.header
                            || delta.mask != binding.mask
                            || !c.windows.iter().any(|w| {
                                w.header == binding.header
                                    && w.count == local.descriptor.count
                                    && w.unavailable & binding.mask == binding.mask
                            })
                        {
                            return None;
                        }
                    }
                }
                if matches!(value, T::Confirmed { .. } | T::Entering { .. }) {
                    for (window, mask) in state.native_claims() {
                        if !self.nonce_windows.windows.get(&window)?.claimed_by(Claim {
                            mask,
                            owner: act.plan.manifest,
                            transcript: id,
                        }) {
                            return None;
                        }
                    }
                }
                state.apply(value)?;
                state
            }
        };
        if !next.valid(&act.plan) {
            return None;
        }
        self.fixed_acts.tally_effect(id, next, bytes)
    }
}
