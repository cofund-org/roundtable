//! Local labels and authenticated seat identities from the negotiated roster.
use super::*;

impl Member {
    /// Authenticated partial or complete membership facts in original seat order.
    pub fn member_names(&self) -> Vec<MemberNameSnapshot> {
        (0..self.identity.members)
            .map(|index| {
                let slot = index as u8;
                let name = self
                    .initial_name
                    .as_ref()
                    .filter(|record| record.slot() == slot);
                let negotiated_claim = self.negotiation.as_ref().and_then(|_| {
                    self.joins
                        .get(&slot)
                        .and_then(|(_, raw)| super::super::negotiation::Wire::decode(raw).ok())
                        .and_then(|wire| {
                            if let super::super::negotiation::Wire::Claim { core, .. } = wire {
                                Some(core)
                            } else {
                                None
                            }
                        })
                });
                MemberNameSnapshot {
                    slot,
                    seal_public: self
                        .joins
                        .get(&slot)
                        .map(|(key, _)| *key)
                        .or_else(|| (slot == 0).then_some(self.context.founder)),
                    publisher_public: negotiated_claim
                        .as_ref()
                        .and_then(|claim| XOnlyPublicKey::from_slice(&claim.publisher).ok()),
                    claimed: negotiated_claim.is_some(),
                    name: name.map(|record| record.name().to_owned()),
                    name_conflict: false,
                }
            })
            .collect()
    }
}
