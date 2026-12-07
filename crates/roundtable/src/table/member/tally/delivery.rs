use super::*;
use crate::table::tally_delivery;
#[cfg(test)]
use crate::{motion::signing_context::Checked, store::fixed_acts::Act};
impl Member {
    #[cfg(test)]
    pub(in crate::table::member) fn tally_dependency_bundle(
        &mut self,
        checked: &Checked,
        act: &Act,
        now: u64,
    ) -> Result<tally_delivery::Bundle, SpendError> {
        let id = act.plan.id().map_err(|_| SpendError::InvalidPayment)?;
        let bundle = match self.ledger.tally_dependencies(id)? {
            Some(bundle) => bundle,
            None => tally_delivery::prepare(
                &self.ledger,
                checked,
                self.identity.my_slot,
                &self.stream,
                &self.publisher,
                now,
                &mut self.runtime,
            )?,
        };
        bundle.verify(
            checked,
            self.identity.my_slot,
            &self.stream,
            self.publisher.public(),
        )?;
        Ok(bundle)
    }
    pub(in crate::table::member) fn tally_queue_dependency(
        &mut self,
        id: [u8; 32],
        now: u64,
    ) -> Result<bool, SpendError> {
        let act = self.ledger.fixed_act(id)?;
        if act.released.is_none() {
            return Err(SpendError::Signing);
        }
        let bundle = self
            .ledger
            .tally_dependencies(id)?
            .ok_or(SpendError::Signing)?;
        // Preparation verified the whole closure before private entry, and
        // tally_dependencies freshly authenticates its protected file above.
        // Metadata here only selects work; each emitted envelope is checked
        // below. No SQL projection grants publication or signing authority.
        for (index, item) in bundle.items().iter().enumerate() {
            if self.ledger.tally_dependency_projected(
                id,
                item.id,
                item.logical,
                self.relay_list_hash,
            )? {
                continue;
            }
            let artifact = bundle.artifact(
                index,
                &self.stream,
                self.identity.wallet_id,
                self.publisher.public(),
            )?;
            // Existing exact projections need no new publication authority.
            // Check current authority only when enqueueing a missing message,
            // so a stale chain view cannot block a completed public handoff.
            crate::table::fixed_signing::authority(&self.ledger, &act)
                .map_err(|_| SpendError::Signing)?;
            self.ledger.enqueue_contribution_wrap_scoped(
                &artifact.txid,
                OutboxRow {
                    event_id: &item.id,
                    event_json: &item.event,
                    created_at: item.at,
                    size_class: item.class,
                    relay_list_hash: &self.relay_list_hash,
                },
                &artifact,
                now,
                Some(tally_delivery::scope(id)),
            )?;
            self.courier.publish(item.id, item.event.clone(), 0);
            return Ok(true);
        }
        Ok(false)
    }
}

impl Member {
    pub(in crate::table::member) fn tally_progress_dependencies(
        &mut self,
        txid: &Txid,
        now: u64,
    ) -> Result<(), SpendError> {
        for id in self.ledger.tally_released_dependency_acts(txid)? {
            if self.tally_queue_dependency(id, now)? {
                break;
            }
        }
        Ok(())
    }
}
