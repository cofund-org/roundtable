use super::*;
use crate::{
    store::{
        fixed_acts::Record, proposal_journal::Record as Journal, resource_budget::Charge,
        signing_blobs::Kind,
    },
    table::tally_delivery::{self, Bundle, BundleFingerprint},
};
/// Physical dependency files verified during one delivery assessment. Only
/// the store constructs these facts; event receipts are still read live.
pub(crate) struct DeliveryDependencies {
    txid: Txid,
    pub(crate) seals: Vec<Vec<u8>>,
    events: Vec<([u8; 32], [u8; 32])>,
}

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS tally_delivery_receipts (
 event BLOB NOT NULL CHECK(length(event)=32),
 relay_hash BLOB NOT NULL CHECK(length(relay_hash)=32),
 txid BLOB NOT NULL CHECK(length(txid)=32),
 acknowledged INTEGER NOT NULL CHECK(acknowledged BETWEEN 0 AND 255),
 all_accepted INTEGER NOT NULL CHECK(all_accepted IN (0,1)),
 PRIMARY KEY(event,relay_hash)
) STRICT;
";
impl Ledger {
    /// Controlled fault state: settle only the reservation while retaining the
    /// original act/consent, to prove public metadata cannot replace live budget.
    #[cfg(test)]
    pub(crate) fn tally_test_settle_dependency_capacity(
        &mut self,
        act: [u8; 32],
    ) -> Result<(), LedgerError> {
        let scope = tally_delivery::scope(act);
        let generation = self.with_journal_index(|i| {
            i.admission
                .local_actions
                .get(&scope)
                .map(|a| a.generation)
                .ok_or(LedgerError::ContextMismatch)
        })?;
        let record = Journal::Admission(super::admission::Record::LocalActionSqlSettled {
            scope,
            generation,
            retained_bytes: 0,
        });
        self.reserve_journal_records(std::slice::from_ref(&record))?;
        self.append_journal_payload(&record.encode().ok_or(LedgerError::Capacity)?)
    }
    #[cfg(test)]
    pub(crate) fn save_tally_dependencies(&mut self, bundle: &Bundle) -> Result<(), LedgerError> {
        let Some((record, blobs, bytes)) = self.tally_dependency_preparation(bundle)? else {
            return Ok(());
        };
        let Journal::FixedAct(Record::Dependencies {
            bundle: reference, ..
        }) = &record
        else {
            return Err(LedgerError::ContextMismatch);
        };
        if blobs
            .install(reference, &bytes)
            .and_then(|()| {
                self.append_journal_payload(&record.encode().ok_or(LedgerError::Capacity)?)
            })
            .is_err()
        {
            self.require_reopen();
            return Err(LedgerError::ReopenRequired);
        }
        Ok(())
    }
    pub(in crate::store) fn tally_dependency_preparation(
        &self,
        bundle: &Bundle,
    ) -> Result<Option<(Journal, crate::store::signing_blobs::Blobs, Vec<u8>)>, LedgerError> {
        let act = self.fixed_act(bundle.act())?;
        if !act.tally_profile {
            return Err(LedgerError::ContextMismatch);
        }
        let body = bundle.encode()?;
        let blobs = self.signing_blobs(true)?;
        let (reference, bytes) = blobs.encode(
            tally_delivery::scope(bundle.act()),
            Kind::TallyDependencies,
            &body,
        )?;
        if let Some(existing) = act.dependencies {
            return if existing == reference && self.fixed_read(&existing)? == body {
                Ok(None)
            } else {
                Err(LedgerError::ContextMismatch)
            };
        }
        let record = Journal::FixedAct(Record::Dependencies {
            act: bundle.act(),
            bundle: reference.clone(),
        });
        self.preflight_local_resources(
            self.local_resource_members()?,
            Charge {
                blob_bytes: bytes.len() as u64,
                blob_files: 1,
                journal_bytes: record.encode().ok_or(LedgerError::Capacity)?.len() as u64 + 82,
                ..Charge::default()
            },
        )?;
        self.reserve_journal_records(std::slice::from_ref(&record))?;
        Ok(Some((record, blobs, bytes)))
    }
    pub(crate) fn tally_dependencies(&self, act: [u8; 32]) -> Result<Option<Bundle>, LedgerError> {
        self.fixed_act(act)?
            .dependencies
            .map(|r| Bundle::decode(&self.fixed_read(&r)?))
            .transpose()
    }
    pub(crate) fn tally_dependency_ready(&self, act: [u8; 32]) -> Result<bool, LedgerError> {
        let Some(bundle) = self.tally_dependencies(act)? else {
            return Ok(false);
        };
        let bytes = bundle.sql_bytes()?;
        let txid = self.fixed_act(act)?.txid;
        self.tally_dependency_capacity(act, txid, bytes)
    }
    /// Expected content identity only. This does not observe or authorize storage.
    pub(crate) fn tally_dependency_fingerprint(
        &self,
        bundle: &Bundle,
    ) -> Result<BundleFingerprint, LedgerError> {
        bundle.fingerprint(self.store.install)
    }
    /// Authenticate the current object once, matching immutable encoding facts,
    /// then inspect the current reservation. Neither observation survives a yield.
    pub(crate) fn tally_dependency_matches(
        &self,
        act: [u8; 32],
        fingerprint: &BundleFingerprint,
    ) -> Result<bool, LedgerError> {
        let current = self.fixed_act(act)?;
        let Some(reference) = current.dependencies.as_ref() else {
            return Ok(false);
        };
        // Read the complete current file on every turn, retaining all native
        // path, owner, length and protected-reference checks. Exact canonical
        // bytes authenticate this observation without hashing them again.
        self.signing_blobs(false)?
            .matches(reference, fingerprint.encoded())?;
        let bytes = fingerprint.matching_sql_bytes(act, reference)?;
        self.tally_dependency_capacity(act, current.txid, bytes)
    }
    fn tally_dependency_capacity(
        &self,
        act: [u8; 32],
        txid: [u8; 32],
        bytes: u64,
    ) -> Result<bool, LedgerError> {
        self.with_journal_index(|i| {
            Ok(i.admission
                .local_actions
                .get(&tally_delivery::scope(act))
                .is_some_and(|a| a.txid == txid && a.generation == 1 && a.active_bytes >= bytes))
        })
    }
    pub(crate) fn tally_dependency_projected(
        &self,
        act: [u8; 32],
        event: [u8; 32],
        logical: [u8; 32],
        relay_hash: [u8; 32],
    ) -> Result<bool, LedgerError> {
        self.store.connection.query_row("SELECT EXISTS(SELECT 1 FROM local_delivery_consumption c JOIN musig2_delivery d ON d.event=c.event_id JOIN retained_artifacts r ON r.logical_id=d.logical WHERE c.scope=?1 AND c.generation=1 AND c.event_id=?2 AND d.logical=?3 AND (EXISTS(SELECT 1 FROM outbox o WHERE o.event_id=c.event_id AND o.relay_list_hash=?4) OR EXISTS(SELECT 1 FROM tally_delivery_receipts r WHERE r.event=c.event_id AND r.relay_hash=?4 AND r.all_accepted=1)))",
            rusqlite::params![tally_delivery::scope(act).as_slice(),event.as_slice(),logical.as_slice(),relay_hash.as_slice()],|r|r.get(0)).map_err(|_|LedgerError::Io)
    }
    pub(crate) fn tally_dependency_released(
        &self,
        artifact: &RetainedArtifact,
    ) -> Result<bool, LedgerError> {
        let refs = self.with_journal_index(|i| {
            Ok(i.fixed_acts
                .acts
                .values()
                .filter(|a| a.txid == artifact.txid.to_byte_array() && a.released.is_some())
                .filter_map(|a| a.dependencies.clone())
                .collect::<Vec<_>>())
        })?;
        for r in refs {
            let b = Bundle::decode(&self.fixed_read(&r)?)?;
            if b.items().iter().any(|i| i.seal == artifact.seal_json) {
                return Ok(true);
            }
        }
        Ok(false)
    }
    pub(crate) fn read_tally_delivery_dependencies(
        &self,
        txid: &Txid,
    ) -> Result<Option<DeliveryDependencies>, LedgerError> {
        let acts = self.with_journal_index(|index| {
            Ok(index
                .fixed_acts
                .acts
                .values()
                .filter(|act| act.txid == txid.to_byte_array() && act.result.is_some())
                .map(|act| (act.tally_profile, act.dependencies.clone()))
                .collect::<Vec<_>>())
        })?;
        let mut observation = DeliveryDependencies {
            txid: *txid,
            seals: Vec::new(),
            events: Vec::new(),
        };
        for (tally, reference) in acts {
            let Some(reference) = reference else {
                if tally {
                    return Ok(None);
                }
                continue;
            };
            let bundle = Bundle::decode(&self.fixed_read(&reference)?)?;
            for item in bundle.items() {
                if tally {
                    observation.seals.push(item.seal.clone());
                }
                observation.events.push((item.logical, item.id));
            }
        }
        Ok(Some(observation))
    }
    pub(crate) fn tally_dependency_scope_closed(
        &self,
        scope: [u8; 32],
        txid: [u8; 32],
    ) -> Result<Option<bool>, LedgerError> {
        self.with_journal_index(|i| {
            Ok(i.fixed_acts
                .acts
                .iter()
                .find(|(id, a)| {
                    a.txid == txid && a.tally_profile && tally_delivery::scope(**id) == scope
                })
                .map(|_| {
                    i.fixed_acts.closed.contains(&txid)
                        || i.fixed_acts
                            .payments
                            .payments
                            .get(&txid)
                            .is_some_and(|p| p.completion.is_some())
                }))
        })
    }
    pub(crate) fn settle_tally_dependency_scopes(
        &mut self,
        txid: &Txid,
    ) -> Result<(), LedgerError> {
        let scopes = self.with_journal_index(|i| {
            Ok(i.fixed_acts
                .acts
                .iter()
                .filter(|(_, a)| a.txid == txid.to_byte_array() && a.tally_profile)
                .map(|(id, _)| tally_delivery::scope(*id))
                .collect::<Vec<_>>())
        })?;
        for scope in scopes {
            self.settle_local_sql_scope(scope)?;
        }
        Ok(())
    }
}

impl Ledger {
    pub(crate) fn tally_released_dependency_acts(
        &self,
        txid: &Txid,
    ) -> Result<Vec<[u8; 32]>, LedgerError> {
        self.with_journal_index(|i| {
            Ok(i.fixed_acts
                .acts
                .iter()
                .filter(|(_, a)| {
                    a.txid == txid.to_byte_array()
                        && a.released.is_some()
                        && a.dependencies.is_some()
                })
                .map(|(id, _)| *id)
                .collect())
        })
    }
    pub(crate) fn tally_event_acknowledgements(
        &self,
        event: [u8; 32],
        relay_hash: [u8; 32],
        routes: u8,
    ) -> Result<u8, LedgerError> {
        self.store.connection.query_row(
            "SELECT acknowledged,all_accepted FROM tally_delivery_receipts WHERE event=?1 AND relay_hash=?2",
            rusqlite::params![event.as_slice(),relay_hash.as_slice()],
            |r|Ok((r.get::<_,u8>(0)?,r.get::<_,bool>(1)?))).optional().map_err(|_|LedgerError::Io)
            .map(|receipt|receipt.map_or(0,|(mask,all)| if all {routes.count_ones() as u8} else {(mask & routes).count_ones() as u8}))
    }
    pub(crate) fn tally_dependency_acknowledgements(
        &self,
        txid: &Txid,
        relay_hash: [u8; 32],
        routes: u8,
        observed: Option<&DeliveryDependencies>,
    ) -> Result<std::collections::BTreeMap<[u8; 32], u8>, LedgerError> {
        let mut result = std::collections::BTreeMap::new();
        let mut count_event = |logical, event| -> Result<(), LedgerError> {
            let count = self.tally_event_acknowledgements(event, relay_hash, routes)?;
            let old = result.entry(logical).or_insert(count);
            *old = (*old).min(count);
            Ok(())
        };
        if let Some(observed) = observed {
            if observed.txid != *txid {
                return Err(LedgerError::ContextMismatch);
            }
            for &(logical, event) in &observed.events {
                count_event(logical, event)?;
            }
        } else {
            // Decline and standalone receipt reads have no preceding seal
            // observation. Retain their original streaming read and filters.
            let references = self.with_journal_index(|index| {
                Ok(index
                    .fixed_acts
                    .acts
                    .values()
                    .filter(|act| act.txid == txid.to_byte_array() && act.result.is_some())
                    .filter_map(|act| act.dependencies.clone())
                    .collect::<Vec<_>>())
            })?;
            for reference in references {
                let bundle = Bundle::decode(&self.fixed_read(&reference)?)?;
                for item in bundle.items() {
                    count_event(item.logical, item.id)?;
                }
            }
        }
        Ok(result)
    }
}
