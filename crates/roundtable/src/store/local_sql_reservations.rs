//! Protected SQL promise before a local F1 signer or device request.
//!
//! A peer admission can already carry the first local action allowance.
//! Locally authored payments and later local actions use their own protected
//! record so optional peer work cannot spend the gap between F1 and F2.

use std::ops::Bound::{Excluded, Unbounded};

use bitcoin::hashes::{sha256, Hash as _, HashEngine as _};
use bitcoin::Txid;
use rusqlite::OptionalExtension as _;

use super::admission::{
    LocalActionSql, Phase, Record, FRAME_CREDIT, LOCAL_ACTION_SQL_RESERVE, LOCAL_SQL_CREDIT,
};
use super::{Ledger, LedgerError};
use crate::store::proposal_journal::Record as JournalRecord;
use crate::store::resource_budget::Charge;

pub(crate) fn software_sql_scope(txid: &Txid) -> [u8; 32] {
    let mut engine = sha256::Hash::engine();
    engine.input(b"Roundtable/LocalSqlSoftware/v1");
    engine.input(&txid.to_byte_array());
    sha256::Hash::from_engine(engine).to_byte_array()
}

fn durable_local_result(
    ledger: &Ledger,
    scope: [u8; 32],
    txid: [u8; 32],
) -> Result<bool, LedgerError> {
    if let Some(closed) = ledger.tally_dependency_scope_closed(scope, txid)? {
        return Ok(closed);
    }
    if ledger
        .fixed_payment(&Txid::from_byte_array(txid))?
        .is_some_and(|p| p.owner == scope)
    {
        if ledger.fixed_work_closed(&Txid::from_byte_array(txid))? {
            return ledger.fixed_closed_completion_projected(&Txid::from_byte_array(txid));
        }
        return ledger.fixed_completion_delivery_projected(&Txid::from_byte_array(txid));
    }
    if scope == software_sql_scope(&Txid::from_byte_array(txid)) {
        let generation = ledger.with_journal_index(|i| {
            Ok(i.admission.local_actions.get(&scope).map(|a| a.generation))
        })?;
        let Some(generation) = generation else {
            return Ok(false);
        };
        let applied:bool=ledger.store.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM local_action_sql_applications WHERE scope=?1 AND generation=?2 AND txid=?3)",
            rusqlite::params![scope.as_slice(),generation,txid.as_slice()],|r|r.get(0))?;
        if !applied {
            return Ok(false);
        }
        let signed: bool = ledger
            .store
            .connection
            .query_row(
                "SELECT signed_by_me_at IS NOT NULL FROM motions WHERE txid=?1",
                [txid.as_slice()],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or(false);
        let decline: bool = ledger
            .store
            .connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM proposal_declines d WHERE d.txid=?1 AND d.local=1 AND
             (d.observed_on_relay=1 OR EXISTS(SELECT 1 FROM proposal_decline_delivery p
                WHERE p.txid=d.txid AND p.slot=d.slot AND p.event_id IS NOT NULL)))",
                [txid.as_slice()],
                |row| row.get(0),
            )?;
        Ok(signed || decline)
    } else {
        Ok(false)
    }
}

impl Ledger {
    pub(super) fn mark_software_sql_applied(
        &self,
        tx: &rusqlite::Transaction<'_>,
        txid: &Txid,
    ) -> Result<(), LedgerError> {
        let scope = software_sql_scope(txid);
        let generation = self.with_journal_index(|i| {
            Ok(i.admission
                .local_actions
                .get(&scope)
                .filter(|a| a.active_bytes > 0)
                .map(|a| a.generation))
        })?;
        if let Some(generation) = generation {
            tx.execute("INSERT OR IGNORE INTO local_action_sql_applications(scope,generation,txid) VALUES(?1,?2,?3)",
                rusqlite::params![scope.as_slice(),generation,txid.to_byte_array().as_slice()])?;
        }
        Ok(())
    }
    /// Reconcile at most `limit` local SQL promises after an interrupted
    /// post-F2 release. An F1 intent alone never passes this durable SQL test.
    pub(crate) fn maintain_local_action_sql(&mut self, limit: usize) -> Result<usize, LedgerError> {
        if limit == 0 || limit > 32 {
            return Err(LedgerError::Capacity);
        }
        self.check_durable()?;
        let actions = self.with_journal_index(|index| {
            let rows = match self.local_sql_maintenance_cursor {
                Some(value) => index
                    .admission
                    .local_actions
                    .range((Excluded(value), Unbounded))
                    .take(limit)
                    .map(|(scope, action)| (*scope, action.clone()))
                    .collect::<Vec<_>>(),
                None => index
                    .admission
                    .local_actions
                    .iter()
                    .take(limit)
                    .map(|(scope, action)| (*scope, action.clone()))
                    .collect::<Vec<_>>(),
            };
            Ok(rows)
        })?;
        self.local_sql_maintenance_cursor = actions.last().map(|(scope, _)| *scope);
        let mut settled = 0;
        for (scope, action) in actions {
            if action.active_bytes == 0 {
                continue;
            }
            if !durable_local_result(self, scope, action.txid)? {
                continue;
            }
            if self.settle_local_sql_scope(scope)? {
                settled += 1;
            }
        }
        Ok(settled)
    }

    pub(super) fn local_resource_members(&self) -> Result<u8, LedgerError> {
        let members = self
            .operating_context()?
            .map(|context| context.members as u8)
            .or(self.with_journal_index(|index| Ok(index.admission.members))?)
            .unwrap_or(20);
        if !(2..=20).contains(&members) {
            return Err(LedgerError::ContextMismatch);
        }
        Ok(members)
    }

    /// Pin enough local SQL and one terminal journal frame before F1 or an
    /// external signing request. A first peer admission's still-unused local
    /// promise covers the same action; its peer charge already covers motion
    /// baseline/index growth. The amount may be lower only when a caller has
    /// an exact smaller serializer-derived plan.
    pub(crate) fn reserve_local_action_sql(
        &mut self,
        txid: &Txid,
        required_bytes: u64,
    ) -> Result<(), LedgerError> {
        self.reserve_local_execution_sql(txid, software_sql_scope(txid), required_bytes)
    }

    /// Reserve independently for one interactive signing
    /// execution. Separate scopes cannot borrow one another's F2 allowance.
    pub(crate) fn reserve_local_execution_sql(
        &mut self,
        txid: &Txid,
        scope: [u8; 32],
        required_bytes: u64,
    ) -> Result<(), LedgerError> {
        if let Some(record) = self.local_execution_sql_reservation(txid, scope, required_bytes)? {
            self.reserve_journal_records(std::slice::from_ref(&record))?;
            self.append_journal_payload(&record.encode().ok_or(LedgerError::Capacity)?)?;
        }
        Ok(())
    }

    /// Public reservation facts only. The original owner must retain its read
    /// revision until admitting this exact record; preparing it reserves nothing.
    pub(in crate::store) fn local_execution_sql_reservation(
        &self,
        txid: &Txid,
        scope: [u8; 32],
        required_bytes: u64,
    ) -> Result<Option<JournalRecord>, LedgerError> {
        self.check_durable()?;
        if self.is_settled(txid)? {
            return Err(LedgerError::ProposalClosed);
        }
        if scope == [0; 32]
            || required_bytes == 0
            || required_bytes > super::admission::MAX_LOCAL_ACTION_SQL_RESERVE
        {
            return Err(LedgerError::Capacity);
        }
        if self.motion(txid)?.is_none() {
            // Public completion may survive a database restored to before
            // payment intake. Only its own protected witness can establish
            // this repair scope; a missing row never authorizes signing.
            let public_repair = self
                .fixed_payment(txid)?
                .is_some_and(|p| p.owner == scope && p.completion.is_some());
            if !public_repair {
                return Err(LedgerError::NoSuchMotion);
            }
            self.fixed_completion_payload(txid)?;
        }
        let key = txid.to_byte_array();
        let (primary, existing) = self.with_journal_index(|index| {
            let primary = index
                .admission
                .primary_by_txid
                .get(&key)
                .and_then(|ticket| index.admission.entries.get(ticket))
                .cloned();
            Ok((primary, index.admission.local_actions.get(&scope).cloned()))
        })?;
        if scope == software_sql_scope(txid) {
            if let Some(primary) = primary {
                if primary.phase == Phase::Applied
                    && !primary.local_credit_released
                    && !primary.local_sql_settled
                    && primary.prepared.local_reserved_charge.sql_bytes >= LOCAL_SQL_CREDIT
                    && required_bytes <= LOCAL_ACTION_SQL_RESERVE
                {
                    return Ok(None);
                }
            }
        }
        if let Some(LocalActionSql {
            txid: old_txid,
            active_bytes,
            ..
        }) = &existing
        {
            if *old_txid != key {
                return Err(LedgerError::ContextMismatch);
            }
            if *active_bytes != 0 {
                return if *active_bytes >= required_bytes {
                    Ok(None)
                } else {
                    Err(LedgerError::Capacity)
                };
            }
        }
        let members = self.local_resource_members()?;
        let generation = existing
            .as_ref()
            .map_or(Some(1), |item| item.generation.checked_add(1))
            .ok_or(LedgerError::Capacity)?;
        self.preflight_local_resources(
            members,
            Charge {
                journal_bytes: FRAME_CREDIT,
                sql_bytes: required_bytes,
                ..Charge::default()
            },
        )?;
        let record = JournalRecord::Admission(Record::LocalActionSqlReserved {
            scope,
            txid: key,
            members,
            generation,
            bytes: required_bytes,
        });
        Ok(Some(record))
    }

    /// Convert an active local promise after durable F2/control SQL is saved.
    /// Every actual row remains counted by the aggregate SQL scan. This is a
    /// release-only operation, never authority to create a new signature.
    #[cfg(test)]
    pub(crate) fn settle_local_action_sql(&mut self, txid: &Txid) -> Result<bool, LedgerError> {
        self.settle_local_sql_scope(software_sql_scope(txid))
    }

    /// Settle only the named execution after its own durable result has been
    /// projected. A different execution for this txid keeps its reserve.
    pub(crate) fn settle_local_sql_scope(&mut self, scope: [u8; 32]) -> Result<bool, LedgerError> {
        let action = self
            .with_journal_index(|index| Ok(index.admission.local_actions.get(&scope).cloned()))?;
        let Some(action) = action else {
            return Ok(false);
        };
        if action.active_bytes == 0 {
            return Ok(false);
        }
        if !durable_local_result(self, scope, action.txid)? {
            return Err(LedgerError::ContextMismatch);
        }
        let payment = self.fixed_payment(&Txid::from_byte_array(action.txid))?;
        let dependency = self
            .tally_dependency_scope_closed(scope, action.txid)?
            .is_some();
        let retained_bytes = if dependency {
            super::local_delivery_consumption::consumed(
                &self.store.connection,
                scope,
                action.generation,
            )?
        } else if payment.is_some_and(|p| p.owner == scope) {
            self.fixed_completion_retained_charge(&Txid::from_byte_array(action.txid))?
        } else {
            super::admission_maintenance::retained_sql_charge(
                self,
                &Txid::from_byte_array(action.txid),
            )?
        };
        if retained_bytes > action.active_bytes {
            return Err(LedgerError::Capacity);
        }
        let record = JournalRecord::Admission(Record::LocalActionSqlSettled {
            scope,
            generation: action.generation,
            retained_bytes,
        });
        self.reserve_journal_records(std::slice::from_ref(&record))?;
        self.append_journal_payload(&record.encode().ok_or(LedgerError::Capacity)?)?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::socket::seams::Entropy;
    use crate::table::seams::StoreLayout;

    #[test]
    fn local_f1_sql_promise_requires_durable_result_before_release() {
        struct FixedEntropy;
        impl Entropy for FixedEntropy {
            fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
                bytes.fill(39);
                Some(())
            }
        }
        let root = std::env::temp_dir().join(format!("mdk-local-sql-{}", std::process::id()));
        let _ = crate::os::fs::remove_dir_all(&root);
        crate::os::fs::create_dir_all(&root).unwrap();
        let layout = StoreLayout::beside(&root, "table");
        let mut ledger = Ledger::open(&layout, &mut FixedEntropy).unwrap();
        let txid = Txid::from_byte_array([71; 32]);
        let key = txid.to_byte_array();
        ledger
            .store
            .connection
            .execute(
                "INSERT INTO motions(txid,psbt,memo,proposer_slot,first_seen_from)
            VALUES(?1,X'00','',0,'mine')",
                [key.as_slice()],
            )
            .unwrap();
        ledger
            .reserve_local_action_sql(&txid, LOCAL_ACTION_SQL_RESERVE)
            .unwrap();
        let before = ledger.log_length().unwrap();
        ledger
            .reserve_local_action_sql(&txid, LOCAL_ACTION_SQL_RESERVE)
            .unwrap();
        assert_eq!(
            ledger.log_length().unwrap(),
            before,
            "same F1 intent reuses the promise"
        );
        assert_eq!(
            ledger.settle_local_action_sql(&txid),
            Err(LedgerError::ContextMismatch)
        );
        ledger
            .store
            .connection
            .execute(
                "UPDATE motions SET signed_by_me_at=123 WHERE txid=?1",
                [key.as_slice()],
            )
            .unwrap();
        assert_eq!(
            ledger.settle_local_action_sql(&txid),
            Err(LedgerError::ContextMismatch),
            "another execution's historical signature cannot settle this generation"
        );
        ledger
            .transaction(|tx| ledger.mark_software_sql_applied(tx, &txid))
            .unwrap();
        assert_eq!(ledger.settle_local_action_sql(&txid), Ok(true));
        let scope = software_sql_scope(&txid);
        let action = ledger
            .with_journal_index(|index| {
                Ok(index.admission.local_actions.get(&scope).unwrap().clone())
            })
            .unwrap();
        assert_eq!(action.active_bytes, 0);
        assert_eq!(ledger.settle_local_action_sql(&txid), Ok(false));
        ledger
            .reserve_local_action_sql(&txid, LOCAL_ACTION_SQL_RESERVE)
            .unwrap();
        assert_eq!(
            ledger.settle_local_action_sql(&txid),
            Err(LedgerError::ContextMismatch),
            "the first generation's result cannot settle a second promise"
        );
        drop(ledger);
        let _ = crate::os::fs::remove_dir_all(&root);
    }
}
