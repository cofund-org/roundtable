//! Bounded release of first-admission local promises after durable progress.
//!
//! This scans protected tickets rather than trusting a mutable SQL-only
//! completion flag. A saved signature may settle unused SQL, while control
//! journal credit survives until the local obligation is terminal.

use std::ops::Bound::{Excluded, Unbounded};

use bitcoin::hashes::Hash as _;
use bitcoin::Txid;
use rusqlite::OptionalExtension as _;

use super::admission::{Phase, Record};
use super::{Ledger, LedgerError};
use crate::store::proposal_journal::Record as JournalRecord;

pub(super) fn retained_sql_charge(ledger: &Ledger, txid: &Txid) -> Result<u64, LedgerError> {
    let key = txid.to_byte_array();
    // The full SQL scan in resource_usage charges every actual retained row.
    // This deliberately over-attributes all seals for this txid to the local
    // promise; it never frees more than the absence of local future writes
    // justifies. Small indexed rows, including application and publication
    // links, are covered by a fixed 32-KiB metadata allowance.
    let mut total = 32 * 1024_u64;
    for statement in [
        "SELECT COALESCE(SUM(length(seal_json)),0) FROM retained_artifacts WHERE txid=?1",
        "SELECT COALESCE(SUM(length(seal_json)),0) FROM proposal_control_artifacts WHERE txid=?1",
        "SELECT COALESCE(SUM(length(event_json)),0) FROM outbox WHERE txid=?1",
        "SELECT COALESCE(SUM(length(proof)),0) FROM proposal_declines WHERE txid=?1",
    ] {
        let amount: i64 = ledger
            .store
            .connection
            .query_row(statement, [key.as_slice()], |row| row.get(0))?;
        total = total
            .checked_add(u64::try_from(amount).map_err(|_| LedgerError::Capacity)?)
            .ok_or(LedgerError::Capacity)?;
    }
    Ok(total)
}

impl Ledger {
    /// Visit at most `limit` primary protected tickets per call. The volatile
    /// cursor advances past ineligible tickets and wraps after the final page.
    /// No relay or signer work is driven here.
    pub(crate) fn maintain_admission_credit(&mut self, limit: usize) -> Result<usize, LedgerError> {
        if limit == 0 || limit > 32 {
            return Err(LedgerError::Capacity);
        }
        self.check_durable()?;
        let candidates = self.with_journal_index(|index| {
            let rows = match self.admission_maintenance_cursor {
                Some(value) => index
                    .admission
                    .entries
                    .range((Excluded(value), Unbounded))
                    .filter(|(_, entry)| entry.prepared.first_admission)
                    .take(limit)
                    .map(|(id, entry)| (*id, entry.clone()))
                    .collect::<Vec<_>>(),
                None => index
                    .admission
                    .entries
                    .iter()
                    .filter(|(_, entry)| entry.prepared.first_admission)
                    .take(limit)
                    .map(|(id, entry)| (*id, entry.clone()))
                    .collect::<Vec<_>>(),
            };
            Ok(rows)
        })?;
        self.admission_maintenance_cursor = candidates.last().map(|(id, _)| *id);
        let mut changed = 0;
        for (id, entry) in candidates {
            if entry.phase != Phase::Applied || entry.local_credit_released {
                continue;
            }
            let txid = Txid::from_byte_array(entry.prepared.txid);
            let Some(state) = self.proposal_lifecycle(&txid)? else {
                continue;
            };
            if entry.peer_psbt_bytes.is_none()
                && self.with_journal_index(|index| {
                    Ok(index
                        .lifecycle
                        .proposal(&entry.prepared.txid)
                        .is_some_and(|p| p.quorum_complete))
                })?
            {
                let bytes: u16 = self
                    .store
                    .connection
                    .query_row(
                        "SELECT length(psbt) FROM motions WHERE txid=?1",
                        [entry.prepared.txid.as_slice()],
                        |row| row.get(0),
                    )?;
                let record = JournalRecord::Admission(Record::PeerSqlGrowthSettled {
                    ticket: id,
                    generation: entry.prepared.generation,
                    retained_psbt_bytes: bytes.max(entry.prepared.psbt_len),
                });
                self.reserve_journal_records(std::slice::from_ref(&record))?;
                self.append_journal_payload(&record.encode().ok_or(LedgerError::Capacity)?)?;
                changed += 1;
            }
            // No local promise is settled while a locally created carrier is
            // still owed. An unminted decline carrier is also pending.
            let pending_outbox: bool = self
                .store
                .connection
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM outbox WHERE txid=?1)",
                    [entry.prepared.txid.as_slice()],
                    |row| row.get(0),
                )?;
            if pending_outbox
                || self.decline_delivery_pending_at(&txid)?
                || self.contribution_delivery_pending_at(&txid)?
            {
                continue;
            }
            let terminal = state.local_declined || state.closed() || state.discarded;
            let signed: bool = self
                .store
                .connection
                .query_row(
                    "SELECT signed_by_me_at IS NOT NULL FROM motions WHERE txid=?1",
                    [entry.prepared.txid.as_slice()],
                    |row| row.get(0),
                )
                .optional()?
                .unwrap_or(false);
            if !(terminal || signed && state.own_complete) {
                continue;
            }
            let retained = if entry.local_sql_settled {
                entry.retained_local_sql_bytes
            } else {
                retained_sql_charge(self, &txid)?
            };
            if retained > entry.prepared.local_reserved_charge.sql_bytes {
                continue;
            }
            if terminal {
                self.release_admission_credit(&txid, retained)?;
            } else if !entry.local_sql_settled {
                let record = JournalRecord::Admission(Record::LocalSqlSettled {
                    ticket: id,
                    generation: entry.prepared.generation,
                    retained_sql_bytes: retained,
                });
                self.reserve_journal_records(std::slice::from_ref(&record))?;
                self.append_journal_payload(&record.encode().ok_or(LedgerError::Capacity)?)?;
            } else {
                continue;
            }
            changed += 1;
        }
        Ok(changed)
    }
}
