//! Aggregate admission pressure measured under the table's history lease.
//!
//! Protected tickets own per-seat charges. SQL from an older layout and
//! unclassified protected files still cost global capacity; a restored row
//! never acquires an invented peer owner merely from its mutable SQL column.

use std::collections::BTreeMap;

use rusqlite::{Connection, OptionalExtension as _};

use super::admission::{Index as AdmissionIndex, Phase};
use super::local_delivery_consumption::{
    consumed, consumption_by_scope, existing_outbox_txid, ticket_receipt_scope, DeliverySqlPlan,
};
use super::RECORD_HOLDS;
use super::{CapacityCheck, Ledger, LedgerError, RecordRefusal};
use crate::store::resource_budget::{Budget, BudgetError, Charge, Owner, Priority, MAX_MEMBERS};

const MAX_TABLES: usize = 256;
const MAX_COLUMNS: usize = 96;
const MAX_INDEXES: usize = 64;
const ROW_CHARGE: u64 = 256;
const INDEX_CHARGE: u64 = 64;
const MAX_PSBT_BYTES: u64 = 16 * 1024;

/// SQL-only peer evidence is charged in the same F3 transaction as its rows.
/// These are resource facts, not signing authority or transport coverage.
#[derive(Clone, Debug)]
pub(crate) struct PeerSqlCharge {
    pub id: [u8; 32],
    pub owner: u8,
    pub bytes: u64,
}

/// A complete lifecycle carrier is retained in both the public archive and
/// control archive. Each independently signed refusal can also create an
/// indexed proof row. The 512-byte per-proof allowance covers its fixed
/// fields, row and indexes; proof bytes themselves are added separately.
pub(crate) fn peer_control_sql_charge(
    seal_bytes: usize,
    proofs: &[Vec<u8>],
) -> Result<u64, LedgerError> {
    let base = u64::try_from(seal_bytes)
        .ok()
        .and_then(|n| n.checked_mul(2))
        .and_then(|n| n.checked_add(4 * 1024))
        .ok_or(LedgerError::Capacity)?;
    proofs.iter().try_fold(base, |total, proof| {
        total
            .checked_add(u64::try_from(proof.len()).map_err(|_| LedgerError::Capacity)?)
            .and_then(|n| n.checked_add(512))
            .ok_or(LedgerError::Capacity)
    })
}

pub(crate) fn commit_peer_sql_charges(
    tx: &rusqlite::Transaction<'_>,
    items: &[PeerSqlCharge],
) -> Result<(), LedgerError> {
    for item in items {
        let retained:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM retained_artifacts WHERE logical_id=?1) OR EXISTS(SELECT 1 FROM fixed_inbox_parts WHERE logical=?1)",[item.id.as_slice()],|r|r.get(0))?;
        if !retained {
            continue;
        }
        let changed=tx.execute("INSERT INTO peer_sql_charges(id,owner,bytes) VALUES(?1,?2,?3) ON CONFLICT(id) DO UPDATE SET id=excluded.id WHERE peer_sql_charges.owner=excluded.owner AND peer_sql_charges.bytes=excluded.bytes",
            rusqlite::params![item.id.as_slice(),item.owner,i64::try_from(item.bytes).map_err(|_|LedgerError::Capacity)?])?;
        if changed != 1 {
            return Err(LedgerError::ContextMismatch);
        }
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ResourceUsage {
    pub measured_sql_bytes: u64,
    pub measured_journal_bytes: u64,
    pub measured_blob_bytes: u64,
    pub measured_blob_files: u64,
    pub accounted: Budget,
}

fn capacity(error: BudgetError) -> LedgerError {
    match error {
        BudgetError::InvalidSeat | BudgetError::Underflow => LedgerError::ContextMismatch,
        BudgetError::Overflow | BudgetError::Exhausted => LedgerError::Capacity,
    }
}

fn credited_share(planned: u64, reserved: u64, consumed: u64) -> Result<u64, LedgerError> {
    let remaining = reserved
        .checked_sub(consumed)
        .ok_or(LedgerError::ContextMismatch)?;
    Ok(planned.min(remaining))
}

fn identifier(value: &str) -> Result<&str, LedgerError> {
    if value.is_empty()
        || value.len() > 96
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        || value.as_bytes()[0].is_ascii_digit()
    {
        return Err(LedgerError::ContextMismatch);
    }
    Ok(value)
}

fn quoted(value: &str) -> Result<String, LedgerError> {
    Ok(format!("\"{}\"", identifier(value)?))
}

/// Sum every persistent user-table payload and a stable row/index allowance.
/// This deliberately includes formation, legacy, recovery and inbox rows that
/// ticket-only accounting cannot see. SQLite file/WAL pressure is an
/// independent physical check; free pages are not treated as live payload.
pub(crate) fn measured_sql_payload(connection: &Connection) -> Result<u64, LedgerError> {
    let mut query = connection.prepare(
        "SELECT name FROM main.sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
    )?;
    let tables = query
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    if tables.len() > MAX_TABLES {
        return Err(LedgerError::Capacity);
    }
    let mut total = 0_u64;
    for table in tables {
        let name = quoted(&table)?;
        // `table_xinfo` includes generated/hidden columns that `table_info`
        // omits. A later schema addition cannot hide a retained payload from
        // the logical admission bill merely by marking its column hidden.
        let mut info = connection
            .prepare(&format!("PRAGMA main.table_xinfo({name})"))?;
        let columns = info
            .query_map([], |row| row.get::<_, String>(1))?
            .collect::<Result<Vec<_>, _>>()?;
        if columns.is_empty() || columns.len() > MAX_COLUMNS {
            return Err(LedgerError::Capacity);
        }
        let mut index_query = connection
            .prepare(&format!("PRAGMA main.index_list({name})"))?;
        let indexes = index_query
            .query_map([], |row| row.get::<_, i64>(0))?
            .count();
        if indexes > MAX_INDEXES {
            return Err(LedgerError::Capacity);
        }
        let variable = columns
            .iter()
            .map(|column| {
                quoted(column).map(|column| format!("COALESCE(length(CAST({column} AS BLOB)),0)"))
            })
            .collect::<Result<Vec<_>, _>>()?
            .join("+");
        let statement = format!("SELECT COALESCE(SUM({variable}),0),COUNT(*) FROM {name}");
        let (payload, rows): (i64, i64) = connection
            .query_row(&statement, [], |row| Ok((row.get(0)?, row.get(1)?)))?;
        let payload = u64::try_from(payload).map_err(|_| LedgerError::Capacity)?;
        let rows = u64::try_from(rows).map_err(|_| LedgerError::Capacity)?;
        let overhead = ROW_CHARGE
            .checked_add(
                INDEX_CHARGE
                    .checked_mul(indexes as u64)
                    .ok_or(LedgerError::Capacity)?,
            )
            .ok_or(LedgerError::Capacity)?
            .checked_mul(rows)
            .ok_or(LedgerError::Capacity)?;
        total = total
            .checked_add(payload)
            .and_then(|value| value.checked_add(overhead))
            .ok_or(LedgerError::Capacity)?;
    }
    Ok(total)
}

fn has_row(
    connection: &Connection,
    table: &str,
    column: &str,
    key: &[u8; 32],
) -> Result<bool, LedgerError> {
    let sql = format!(
        "SELECT 1 FROM {} WHERE {}=?1 LIMIT 1",
        quoted(table)?,
        quoted(column)?
    );
    connection
        .query_row(&sql, [key.as_slice()], |_| Ok(()))
        .optional()
        .map(|value| value.is_some())
        .map_err(|_| LedgerError::Io)
}

/// Extra SQL promise beyond materialized rows. Prepared tickets may not have
/// any SQL projection yet. Applied rows retain canonical PSBT growth room; a
/// database-only rollback requires the whole protected bundle to be restored.
fn ticket_sql_future(
    connection: &Connection,
    index: &AdmissionIndex,
) -> Result<(u64, u64), LedgerError> {
    let mut future = 0_u64;
    let mut converted = 0_u64;
    let consumption = consumption_by_scope(connection)?;
    for ticket in index.entries.values() {
        if ticket.cleaned {
            continue;
        }
        let prepared = &ticket.prepared;
        let materialized = ticket.phase == Phase::Applied
            && has_row(
                connection,
                "retained_artifacts",
                "logical_id",
                &prepared.logical_id,
            )?
            && (!prepared.first_admission
                || has_row(connection, "motions", "txid", &prepared.txid)?);
        let peer_extra = if materialized {
            if prepared.first_admission && ticket.peer_psbt_bytes.is_none() {
                let actual: i64 = connection
                    .query_row(
                        "SELECT length(psbt) FROM motions WHERE txid=?1",
                        [prepared.txid.as_slice()],
                        |row| row.get(0),
                    )?;
                MAX_PSBT_BYTES
                    .saturating_sub(u64::try_from(actual).map_err(|_| LedgerError::Capacity)?)
            } else {
                0
            }
        } else {
            prepared
                .peer_actual_charge
                .sql_bytes
                .checked_sub(
                    ticket
                        .peer_psbt_bytes
                        .map_or(0, |bytes| MAX_PSBT_BYTES - u64::from(bytes)),
                )
                .ok_or(LedgerError::ContextMismatch)?
        };
        future = future
            .checked_add(peer_extra)
            .ok_or(LedgerError::Capacity)?;
        if prepared.first_admission {
            let local = if ticket.local_credit_released || ticket.local_sql_settled {
                // Settled rows are already in measured SQL (and protected
                // ticket budget). Adding them as future growth would bill
                // the same retained bytes twice on every later admission.
                0
            } else {
                let used = consumption
                    .get(&(ticket_receipt_scope(&prepared.ticket), prepared.generation))
                    .copied()
                    .unwrap_or(0);
                if used > prepared.local_reserved_charge.sql_bytes {
                    return Err(LedgerError::ContextMismatch);
                }
                converted = converted.checked_add(used).ok_or(LedgerError::Capacity)?;
                prepared.local_reserved_charge.sql_bytes - used
            };
            future = future.checked_add(local).ok_or(LedgerError::Capacity)?;
        }
    }
    for (scope, action) in &index.local_actions {
        if action.active_bytes == 0 {
            continue;
        }
        let used = consumption
            .get(&(*scope, action.generation))
            .copied()
            .unwrap_or(0);
        if used > action.active_bytes {
            return Err(LedgerError::ContextMismatch);
        }
        converted = converted.checked_add(used).ok_or(LedgerError::Capacity)?;
        future = future
            .checked_add(action.active_bytes - used)
            .ok_or(LedgerError::Capacity)?;
    }
    Ok((future, converted))
}

fn remember_owner(
    map: &mut BTreeMap<[u8; 32], u8>,
    id: [u8; 32],
    seat: u8,
) -> Result<(), LedgerError> {
    if let Some(previous) = map.insert(id, seat) {
        if previous != seat {
            return Err(LedgerError::ContextMismatch);
        }
    }
    Ok(())
}

fn add_seat(values: &mut [u64; MAX_MEMBERS], seat: u8, amount: usize) -> Result<(), LedgerError> {
    let value = values
        .get_mut(usize::from(seat))
        .ok_or(LedgerError::ContextMismatch)?;
    *value = value
        .checked_add(u64::try_from(amount).map_err(|_| LedgerError::Capacity)?)
        .ok_or(LedgerError::Capacity)?;
    Ok(())
}

fn apply_prospective(
    usage: &mut Budget,
    owner: u8,
    members: u8,
    prospective: Charge,
    local_promise: Charge,
    recovered: bool,
) -> Result<(), LedgerError> {
    if !(2..=20).contains(&members) || owner >= members {
        return Err(LedgerError::ContextMismatch);
    }
    if prospective != Charge::default() {
        usage
            .admit(
                Owner::Peer(owner),
                if recovered {
                    Priority::Protected
                } else {
                    Priority::OptionalPeer
                },
                prospective,
                members,
            )
            .map_err(capacity)?;
    }
    // Verified own-cell recovery also protects its first bounded local
    // signing promise. Unsolicited peer work remains optional in both lanes.
    if local_promise != Charge::default() {
        usage
            .admit(
                Owner::Local,
                if recovered {
                    Priority::Protected
                } else {
                    Priority::OptionalPeer
                },
                local_promise,
                members,
            )
            .map_err(capacity)?;
    }
    Ok(())
}

impl Ledger {
    /// New promises and checkpoint scratch must leave physical room for the
    /// outstanding journal/SQL promises. Protected blob slots are already
    /// allocated; only the proposed new blob footprint is added here. Other
    /// processes may still consume space after this read, so I/O failure keeps
    /// its ordinary indeterminate/reopen semantics.
    pub(super) fn require_disk_space(
        &self,
        proposed: Charge,
        scratch: u64,
    ) -> Result<(), LedgerError> {
        let (journal_future, admission) = self.with_journal_index(|index| {
            let future = [
                index.pending_completion_bytes,
                index.fixed_acts.reserved,
                index.signing_delivery.reserved,
                index.admission.reserved,
                index.tally_notice_reserved(),
            ]
            .into_iter()
            .try_fold(0u64, |sum, value| sum.checked_add(value as u64))
            .ok_or(LedgerError::Capacity)?;
            Ok((future, index.admission.clone()))
        })?;
        let (sql_future, _) = ticket_sql_future(&self.store.connection, &admission)?;
        // Allow both database and WAL writes plus page/index overhead. This is
        // an admission preflight, not a claim that SQLite has a fixed ratio.
        let work_sql = self
            .fixed_work_sql_future()?
            .checked_add(self.tally_notice_sql_future()?)
            .ok_or(LedgerError::Capacity)?;
        let work_blob = self
            .fixed_work_blob_future()?
            .checked_add(self.tally_notice_blob_future()?)
            .ok_or(LedgerError::Capacity)?;
        let needed = sql_future
            .checked_add(self.fixed_input_future()?)
            .and_then(|n| n.checked_add(work_sql))
            .and_then(|n| n.checked_add(proposed.sql_bytes))
            .and_then(|value| value.checked_mul(3))
            .and_then(|value| value.checked_add(journal_future))
            .and_then(|value| value.checked_add(proposed.journal_bytes))
            .and_then(|value| value.checked_add(proposed.blob_bytes))
            .and_then(|value| value.checked_add(work_blob.blob_bytes))
            .and_then(|value| value.checked_add(scratch))
            .and_then(|value| value.checked_add(1024 * 1024))
            .ok_or(LedgerError::Capacity)?;
        let filesystem =
            crate::os::rfs::statvfs(&self.layout.database).map_err(|_| LedgerError::Io)?;
        let available = filesystem
            .f_bavail
            .checked_mul(filesystem.f_frsize)
            .ok_or(LedgerError::Capacity)?;
        if needed > available {
            self.capacity_check.set(Some(CapacityCheck::FreeSpace));
            return Err(LedgerError::Capacity);
        }
        Ok(())
    }

    /// The session record refused for lack of room since this was last asked, if any.
    /// Of several, one whose refusal marked a history incomplete is the one kept.
    pub(crate) fn take_record_refusal(&self) -> Option<RecordRefusal> {
        self.record_refusal.take()
    }
    pub(super) fn note_record_refusal(&self, owner: u8, session_records: bool, history_incomplete: bool) {
        let check = if session_records {
            CapacityCheck::SessionRecords
        } else {
            // The size and free-space checks say so themselves. What is left is the budget.
            self.capacity_check.take().unwrap_or(CapacityCheck::Budget)
        };
        if self.record_refusal.get().is_none_or(|old| !old.history_incomplete) {
            self.record_refusal.set(Some(RecordRefusal {
                check,
                owner,
                history_incomplete,
            }));
        }
    }

    /// Whether the session record just refused is being held to be offered again, and so
    /// must not be recorded as read. Asked once by the pump, right after the refusal.
    pub(crate) fn take_record_held(&self) -> bool {
        self.record_held.take()
    }
    /// Said by the caller before it hands the store a record: whether a refusal for lack of
    /// room may be held, which is only sound if the caller will offer the record again.
    pub(crate) fn allow_record_hold(&self, allowed: bool) {
        self.record_hold_allowed.set(allowed);
        // The answer below is about the record handed over next. One left by another
        // path, such as a read of a member's newest record, is not this caller's.
        self.record_held.set(false);
    }
    /// A refused record: hold it for another offer, or give it up. Returns true while held.
    pub(super) fn hold_refused_record(&self, id: [u8; 32], owner: u8, sequence: u64) -> bool {
        let mut holds = self.record_holds.borrow_mut();
        let limit = self.record_hold.get();
        let first = match holds.get(&id) {
            // Already held: the reading position is behind it, so it comes again however
            // this offer reached us, a repair read included.
            Some((_, _, first)) => *first,
            None if !self.record_hold_allowed.get()
                || holds.len() >= RECORD_HOLDS
                || limit.is_zero() =>
            {
                return false;
            }
            None => crate::clock::Instant::now(),
        };
        if first.elapsed() >= limit {
            holds.remove(&id);
            return false;
        }
        holds.insert(id, (owner, sequence, first));
        self.record_held.set(true);
        true
    }
    /// The record has been taken in, or given up: it is no longer held.
    pub(super) fn release_held_record(&self, id: &[u8; 32]) {
        self.record_holds.borrow_mut().remove(id);
    }
    /// The newest sequence among this seat's held records, if any. Its history is missing a
    /// record this device knows of, and answers as incomplete until a kept record is at
    /// least that new.
    pub(super) fn held_sequence_of(&self, owner: u8) -> Option<u64> {
        self.record_holds
            .borrow()
            .values()
            .filter(|(seat, _, _)| *seat == owner)
            .map(|(_, sequence, _)| *sequence)
            .max()
    }
    /// For tests of what follows once a record is given up: zero gives up at the first
    /// refusal.
    #[cfg(any(test, feature = "test-support"))]
    pub fn set_record_hold(&self, hold: std::time::Duration) {
        self.record_hold.set(hold);
    }

    fn new_sql_work_has_physical_headroom(&self) -> Result<(), LedgerError> {
        let bytes = crate::os::fs::metadata(&self.layout.database)
            .map_err(|_| LedgerError::Io)?
            .len()
            .checked_add(crate::os::fs::metadata(&self.wal_path).map_or(0, |m| m.len()))
            .ok_or(LedgerError::Capacity)?;
        if bytes >= 256 * 1024 * 1024 {
            self.capacity_check.set(Some(CapacityCheck::StoreSize));
            Err(LedgerError::Capacity)
        } else {
            Ok(())
        }
    }
    pub(crate) fn preflight_optional_sql(&self, bytes: u64) -> Result<(), LedgerError> {
        self.new_sql_work_has_physical_headroom()?;
        self.require_disk_space(
            Charge {
                sql_bytes: bytes,
                ..Charge::default()
            },
            0,
        )?;
        let members = self.with_journal_index(|i| Ok(i.admission.members.unwrap_or(20)))?;
        let mut budget = self.measured_resource_usage(members)?.accounted;
        budget
            .admit(
                Owner::Local,
                Priority::OptionalPeer,
                Charge {
                    sql_bytes: bytes,
                    ..Charge::default()
                },
                members,
            )
            .map_err(capacity)
    }

    /// Refresh traffic cannot consume a signer or original-delivery promise,
    /// including the unused balance immediately after that action's F2.
    /// Reusing an extant exact outbox row needs no new allocation.
    pub(crate) fn preflight_optional_delivery_sql(
        &self,
        txid: &bitcoin::Txid,
        event_id: [u8; 32],
        bytes: u64,
    ) -> Result<DeliverySqlPlan, LedgerError> {
        use bitcoin::hashes::Hash as _;
        if event_id == [0; 32] || bytes == 0 {
            return Err(LedgerError::ContextMismatch);
        }
        let planned_bytes =
            if let Some(held) = existing_outbox_txid(&self.store.connection, &event_id)? {
                if held != *txid {
                    return Err(LedgerError::ContextMismatch);
                }
                0
            } else {
                self.preflight_optional_sql(bytes)?;
                bytes
            };
        Ok(DeliverySqlPlan {
            txid: txid.to_byte_array(),
            event_id,
            planned_bytes,
            scope: None,
            generation: 0,
            reserved_bytes: 0,
        })
    }

    pub(crate) fn preflight_delivery_sql(
        &self,
        txid: &bitcoin::Txid,
        event_id: [u8; 32],
        bytes: u64,
        execution: Option<[u8; 32]>,
    ) -> Result<DeliverySqlPlan, LedgerError> {
        use bitcoin::hashes::Hash as _;
        if event_id == [0; 32] || bytes == 0 {
            return Err(LedgerError::ContextMismatch);
        }
        if let Some(held) = existing_outbox_txid(&self.store.connection, &event_id)? {
            if held != *txid {
                return Err(LedgerError::ContextMismatch);
            }
            return Ok(DeliverySqlPlan {
                txid: txid.to_byte_array(),
                event_id,
                planned_bytes: 0,
                scope: None,
                generation: 0,
                reserved_bytes: 0,
            });
        }
        let key = txid.to_byte_array();
        let prior:Option<(Vec<u8>,u64,Vec<u8>,u64)>=self.store.connection.query_row(
            "SELECT scope,generation,txid,reserved_bytes FROM local_delivery_consumption WHERE event_id=?1",
            [event_id.as_slice()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?;
        if let Some((scope, generation, held_txid, reserved_bytes)) = prior {
            if held_txid != key {
                return Err(LedgerError::ContextMismatch);
            }
            // ACK may have removed the original outbox while its seal and
            // conversion remain. Recreating that exact event is a new physical
            // allocation, never a second use of the old promised bytes.
            self.preflight_optional_sql(bytes)?;
            return Ok(DeliverySqlPlan {
                txid: key,
                event_id,
                planned_bytes: bytes,
                scope: Some(scope.try_into().map_err(|_| LedgerError::ContextMismatch)?),
                generation,
                reserved_bytes,
            });
        }
        let candidate = self.with_journal_index(|i| {
            let action_scope = execution
                .unwrap_or_else(|| super::local_sql_reservations::software_sql_scope(txid));
            if let Some(scope) = execution {
                if let Some(c) = i
                    .fixed_acts
                    .capacity
                    .get(&key)
                    .filter(|_| !i.fixed_acts.closed.contains(&key))
                {
                    for proposer in 0..c.members {
                        if scope == c.owner(proposer) && c.assigned.contains_key(&proposer) {
                            return Ok(Some((scope, 1, c.output_sql(proposer))));
                        }
                    }
                }
            }
            if let Some(action) = i
                .admission
                .local_actions
                .get(&action_scope)
                .filter(|action| action.txid == key && action.active_bytes > 0)
            {
                return Ok(Some((action_scope, action.generation, action.active_bytes)));
            }
            if execution.is_none() {
                if let Some(ticket) = i
                    .admission
                    .primary_by_txid
                    .get(&key)
                    .and_then(|id| i.admission.get(id))
                    .filter(|ticket| {
                        ticket.phase == Phase::Applied
                            && !ticket.local_sql_settled
                            && !ticket.local_credit_released
                    })
                {
                    return Ok(Some((
                        ticket_receipt_scope(&ticket.prepared.ticket),
                        ticket.prepared.generation,
                        ticket.prepared.local_reserved_charge.sql_bytes,
                    )));
                }
            }
            Ok(None)
        })?;
        let (scope, generation, reserved_bytes) = match candidate {
            Some((scope, generation, total)) => {
                let used = consumed(&self.store.connection, scope, generation)?;
                let share = credited_share(bytes, total, used)?;
                (
                    if share > 0 { Some(scope) } else { None },
                    if share > 0 { generation } else { 0 },
                    share,
                )
            }
            None => (None, 0, 0),
        };
        let optional = bytes
            .checked_sub(reserved_bytes)
            .ok_or(LedgerError::Capacity)?;
        if optional > 0 {
            self.preflight_optional_sql(optional)?;
        }
        Ok(DeliverySqlPlan {
            txid: key,
            event_id,
            planned_bytes: bytes,
            scope,
            generation,
            reserved_bytes,
        })
    }
    /// Reserve a new local signing SQL/journal promise against measured live
    /// state. Optional peer headroom remains available to this protected lane.
    pub(crate) fn preflight_local_resources(
        &self,
        members: u8,
        charge: Charge,
    ) -> Result<(), LedgerError> {
        self.new_sql_work_has_physical_headroom()?;
        self.require_disk_space(charge, 0)?;
        let mut usage = self.measured_resource_usage(members)?.accounted;
        usage
            .admit(Owner::Local, Priority::Protected, charge, members)
            .map_err(capacity)
    }

    /// Measure all current storage classes, including legacy SQL and protocol
    /// allocations absent from the admission ticket budget.
    pub(crate) fn measured_resource_usage(
        &self,
        members: u8,
    ) -> Result<ResourceUsage, LedgerError> {
        self.ensure_usable()?;
        if !(2..=20).contains(&members) {
            return Err(LedgerError::ContextMismatch);
        }
        let measured_sql_bytes = measured_sql_payload(&self.store.connection)?;
        let (journal_bytes, all_journal_reserves, ticket_index, protocol_reserves, blob_owners) =
            self.with_journal_index(|index| {
                if index
                    .admission
                    .members
                    .is_some_and(|actual| actual != members)
                {
                    return Err(LedgerError::ContextMismatch);
                }
                let reservations = [
                    index.pending_completion_bytes,
                    index.fixed_acts.reserved,
                    index.signing_delivery.reserved,
                    index.admission.reserved,
                    index.tally_notice_reserved(),
                ]
                .into_iter()
                .try_fold(0_usize, |sum, value| sum.checked_add(value))
                .ok_or(LedgerError::Capacity)?;
                let mut by_seat = [0_u64; MAX_MEMBERS];
                let mut owners = BTreeMap::new();

                for ticket in index
                    .admission
                    .entries
                    .values()
                    .filter(|ticket| !ticket.cleaned)
                {
                    remember_owner(&mut owners, ticket.prepared.ticket, ticket.prepared.owner)?;
                }

                for (id, act) in &index.fixed_acts.acts {
                    let seat = act.plan.author;
                    add_seat(&mut by_seat, seat, act.remaining)?;
                    remember_owner(&mut owners, *id, seat)?;
                    for reference in act.refs() {
                        remember_owner(&mut owners, reference.execution, seat)?;
                    }
                }
                for p in index.fixed_acts.payments.payments.values() {
                    add_seat(&mut by_seat, p.seat, p.remaining)?;
                    remember_owner(&mut owners, p.owner, p.seat)?;
                }
                for p in index.fixed_acts.proposers.entries.values() {
                    add_seat(&mut by_seat, p.seat, p.remaining)?;
                    remember_owner(&mut owners, p.id, p.seat)?;
                }
                Ok((
                    index.journal_bytes(),
                    reservations,
                    index.admission.clone(),
                    by_seat,
                    owners,
                ))
            })?;
        let measured_journal_bytes = u64::try_from(journal_bytes)
            .ok()
            .and_then(|value| value.checked_add(u64::try_from(all_journal_reserves).ok()?))
            .ok_or(LedgerError::Capacity)?;
        let (measured_blob_bytes, measured_blob_files, allocated) =
            match crate::os::fs::symlink_metadata(&self.signing_path) {
                Ok(_) => {
                    let blobs = self.signing_blobs(false)?;
                    let measured = blobs.measured_usage()?;
                    (
                        measured.bytes,
                        u64::try_from(measured.files).map_err(|_| LedgerError::Capacity)?,
                        measured.by_execution,
                    )
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    if ticket_index.budget.blob_bytes.total != 0
                        || ticket_index.budget.blob_files.total != 0
                    {
                        return Err(LedgerError::ContextMismatch);
                    }
                    (0, 0, BTreeMap::new())
                }
                Err(_) => return Err(LedgerError::Io),
            };
        let work_blob = self
            .fixed_work_blob_future()?
            .checked_add(self.tally_notice_blob_future()?)
            .ok_or(LedgerError::Capacity)?;
        let accounted_blob_bytes = measured_blob_bytes
            .checked_add(work_blob.blob_bytes)
            .ok_or(LedgerError::Capacity)?;
        let accounted_blob_files = measured_blob_files
            .checked_add(work_blob.blob_files)
            .ok_or(LedgerError::Capacity)?;
        let mut budget = ticket_index.budget.clone();
        let mut journal_peer_total = 0_u64;
        for (seat, extra) in protocol_reserves.into_iter().enumerate() {
            budget.journal.peer_by_seat[seat] = budget.journal.peer_by_seat[seat]
                .checked_add(extra)
                .ok_or(LedgerError::Capacity)?;
            journal_peer_total = journal_peer_total
                .checked_add(budget.journal.peer_by_seat[seat])
                .ok_or(LedgerError::Capacity)?;
        }
        budget.journal.peer_total = journal_peer_total;
        budget.journal.total = measured_journal_bytes
            .max(budget.journal.total)
            .max(journal_peer_total);
        let (sql_future, converted) = ticket_sql_future(&self.store.connection, &ticket_index)?;
        let protected_remaining = ticket_index
            .budget
            .sql
            .total
            .checked_sub(converted)
            .ok_or(LedgerError::ContextMismatch)?;
        let fixed_future: u64 = self
            .store
            .connection
            .query_row(
                "SELECT COALESCE(SUM(reserved-used),0) FROM fixed_inbox_slots",
                [],
                |r| r.get(0),
            )?;
        let notice_future = self.tally_notice_sql_future()?;
        let input_future = self
            .fixed_input_future()?
            .checked_add(self.fixed_work_sql_future()?)
            .and_then(|n| n.checked_add(notice_future))
            .ok_or(LedgerError::Capacity)?;
        budget.sql.total = measured_sql_bytes
            .checked_add(input_future)
            .and_then(|n| n.checked_add(sql_future))
            .and_then(|n| n.checked_add(fixed_future))
            .ok_or(LedgerError::Capacity)?
            .max(protected_remaining);
        let mut query = self
            .store
            .connection
            .prepare("SELECT owner,SUM(bytes) FROM peer_sql_charges GROUP BY owner")?;
        let charges = query
            .query_map([], |r| Ok((r.get::<_, u8>(0)?, r.get::<_, u64>(1)?)))?;
        for charge in charges {
            let (owner, bytes) = charge?;
            if owner >= members {
                return Err(LedgerError::ContextMismatch);
            }
            budget.sql.peer_by_seat[usize::from(owner)] = budget.sql.peer_by_seat
                [usize::from(owner)]
            .checked_add(bytes)
            .ok_or(LedgerError::Capacity)?;
            budget.sql.peer_total = budget
                .sql
                .peer_total
                .checked_add(bytes)
                .ok_or(LedgerError::Capacity)?;
        }
        budget.sql.total = budget.sql.total.max(budget.sql.peer_total);

        let mut blob_by_seat = [0_u64; MAX_MEMBERS];
        let mut files_by_seat = [0_u64; MAX_MEMBERS];
        let mut stage_bytes = [0_u64; MAX_MEMBERS];
        let mut stage_files = [0_u64; MAX_MEMBERS];
        for (execution, (bytes, files)) in allocated {
            let Some(seat) = blob_owners.get(&execution).copied() else {
                continue;
            };
            let target_bytes = if ticket_index.entries.contains_key(&execution) {
                &mut stage_bytes
            } else {
                &mut blob_by_seat
            };
            let target_files = if ticket_index.entries.contains_key(&execution) {
                &mut stage_files
            } else {
                &mut files_by_seat
            };
            let index = usize::from(seat);
            target_bytes[index] = target_bytes[index]
                .checked_add(bytes)
                .ok_or(LedgerError::Capacity)?;
            target_files[index] = target_files[index]
                .checked_add(files)
                .ok_or(LedgerError::Capacity)?;
        }
        for seat in 0..MAX_MEMBERS {
            budget.blob_bytes.peer_by_seat[seat] = budget.blob_bytes.peer_by_seat[seat]
                .max(stage_bytes[seat])
                .checked_add(blob_by_seat[seat])
                .ok_or(LedgerError::Capacity)?;
            budget.blob_files.peer_by_seat[seat] = budget.blob_files.peer_by_seat[seat]
                .max(stage_files[seat])
                .checked_add(files_by_seat[seat])
                .ok_or(LedgerError::Capacity)?;
        }
        budget.blob_bytes.peer_total = budget
            .blob_bytes
            .peer_by_seat
            .iter()
            .try_fold(0_u64, |sum, item| sum.checked_add(*item))
            .ok_or(LedgerError::Capacity)?;
        budget.blob_files.peer_total = budget
            .blob_files
            .peer_by_seat
            .iter()
            .try_fold(0_u64, |sum, item| sum.checked_add(*item))
            .ok_or(LedgerError::Capacity)?;
        budget.blob_bytes.total = accounted_blob_bytes
            .max(budget.blob_bytes.total)
            .max(budget.blob_bytes.peer_total);
        budget.blob_files.total = accounted_blob_files
            .max(budget.blob_files.total)
            .max(budget.blob_files.peer_total);
        budget.validate(members).map_err(capacity)?;
        Ok(ResourceUsage {
            measured_sql_bytes,
            measured_journal_bytes,
            measured_blob_bytes,
            measured_blob_files,
            accounted: budget,
        })
    }

    /// Preflight a new peer ticket and its supplied not-yet-reserved protocol
    /// footprint. The caller separately passes the future local action charge.
    /// Verified own-cell recovery may use protected headroom; new peer work
    /// must preserve the optional-peer margin for both charges.
    pub(crate) fn preflight_peer_resources(
        &self,
        owner: u8,
        members: u8,
        prospective: Charge,
        local_promise: Charge,
        recovered: bool,
    ) -> Result<(), LedgerError> {
        let physical_sql = crate::os::fs::metadata(&self.layout.database)
            .map_err(|_| LedgerError::Io)?
            .len()
            .checked_add(crate::os::fs::metadata(&self.wal_path).map_or(0, |m| m.len()))
            .ok_or(LedgerError::Capacity)?;
        if !recovered && physical_sql >= 256 * 1024 * 1024 {
            return Err(LedgerError::Capacity);
        }
        self.require_disk_space(
            prospective
                .checked_add(local_promise)
                .ok_or(LedgerError::Capacity)?,
            0,
        )?;
        let mut usage = self.measured_resource_usage(members)?.accounted;
        apply_prospective(
            &mut usage,
            owner,
            members,
            prospective,
            local_promise,
            recovered,
        )
    }

    /// Account a not-yet-promised compact control/inbox carrier before its F3.
    /// Earlier pending claims in the same batch also consume capacity.
    pub(crate) fn preflight_peer_sql_charge(
        &self,
        item: &PeerSqlCharge,
        pending: &[PeerSqlCharge],
        members: u8,
    ) -> Result<bool, LedgerError> {
        let prior: Option<(u8, u64)> = self
            .store
            .connection
            .query_row(
                "SELECT owner,bytes FROM peer_sql_charges WHERE id=?1",
                [item.id.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some(prior) = prior {
            return if prior == (item.owner, item.bytes) {
                Ok(false)
            } else {
                Err(LedgerError::ContextMismatch)
            };
        }
        if let Some(prior) = pending.iter().find(|p| p.id == item.id) {
            return if prior.owner == item.owner && prior.bytes == item.bytes {
                Ok(false)
            } else {
                Err(LedgerError::ContextMismatch)
            };
        }
        self.new_sql_work_has_physical_headroom()?;
        let pending_bytes = pending
            .iter()
            .try_fold(item.bytes, |sum, charge| sum.checked_add(charge.bytes))
            .ok_or(LedgerError::Capacity)?;
        self.require_disk_space(
            Charge {
                sql_bytes: pending_bytes,
                ..Charge::default()
            },
            0,
        )?;
        let mut budget = self.measured_resource_usage(members)?.accounted;
        for claim in pending.iter().chain(std::iter::once(item)) {
            budget
                .admit(
                    Owner::Peer(claim.owner),
                    Priority::OptionalPeer,
                    Charge {
                        sql_bytes: claim.bytes,
                        ..Charge::default()
                    },
                    members,
                )
                .map_err(capacity)?;
        }
        Ok(true)
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::socket::seams::Entropy;
    use crate::table::seams::StoreLayout;

    struct TestEntropy;
    impl Entropy for TestEntropy {
        fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
            bytes.fill(31);
            Some(())
        }
    }

    #[test]
    fn a_delivery_cannot_borrow_the_same_promise_twice() {
        assert_eq!(credited_share(120_000, 200_000, 0), Ok(120_000));
        assert_eq!(credited_share(120_000, 200_000, 120_000), Ok(80_000));
        assert_eq!(credited_share(120_000, 200_000, 200_000), Ok(0));
        assert_eq!(
            credited_share(1, 200_000, 200_001),
            Err(LedgerError::ContextMismatch)
        );
    }

    #[test]
    fn physical_preflight_refuses_unavailable_scratch_without_creating_evidence() {
        let root = std::env::temp_dir().join(format!("mdk-resource-disk-{}", std::process::id()));
        let _ = crate::os::fs::remove_dir_all(&root);
        crate::os::fs::create_dir_all(&root).unwrap();
        let layout = StoreLayout::beside(&root, "table");
        let ledger = Ledger::open(&layout, &mut TestEntropy).unwrap();
        let before = ledger.log_length().unwrap();
        let stats = crate::os::rfs::statvfs(&layout.database).unwrap();
        let unavailable = stats.f_blocks.checked_mul(stats.f_frsize).unwrap();
        assert_eq!(
            ledger.require_disk_space(Charge::default(), unavailable),
            Err(LedgerError::Capacity)
        );
        assert_eq!(
            ledger.require_disk_space(
                Charge {
                    sql_bytes: u64::MAX,
                    ..Charge::default()
                },
                0
            ),
            Err(LedgerError::Capacity)
        );
        assert_eq!(ledger.log_length().unwrap(), before);
        assert!(!layout.signing.exists());
        drop(ledger);
        crate::os::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn persistent_sql_rows_and_legacy_payload_are_measured() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE legacy_payload (id INTEGER PRIMARY KEY, body BLOB);\
                          CREATE INDEX legacy_body ON legacy_payload(id);",
        )
        .unwrap();
        let before = measured_sql_payload(&db).unwrap();
        db.execute(
            "INSERT INTO legacy_payload(id,body) VALUES(1,zeroblob(1024))",
            [],
        )
        .unwrap();
        let after = measured_sql_payload(&db).unwrap();
        assert!(after >= before + 1024 + ROW_CHARGE + INDEX_CHARGE);
    }

    #[test]
    fn malformed_schema_identifier_refuses_instead_of_interpolating() {
        assert!(identifier("a;DROP_TABLE").is_err());
        assert!(identifier("1bad").is_err());
    }

    #[test]
    fn legacy_sql_pressure_cannot_consume_the_new_peer_headroom() {
        let root = std::env::temp_dir().join(format!("mdk-resource-legacy-{}", std::process::id()));
        let _ = crate::os::fs::remove_dir_all(&root);
        crate::os::fs::create_dir_all(&root).unwrap();
        let layout = StoreLayout::beside(&root, "table");
        let ledger = Ledger::open(&layout, &mut TestEntropy).unwrap();
        ledger
            .connection()
            .execute_batch("CREATE TABLE legacy_payment_payload(body BLOB NOT NULL) STRICT;")
            .unwrap();
        ledger
            .connection()
            .execute(
                "INSERT INTO legacy_payment_payload(body) VALUES(zeroblob(?1))",
                [56_i64 * 1024 * 1024],
            )
            .unwrap();
        let current = ledger.measured_resource_usage(2).unwrap();
        assert!(current.measured_sql_bytes > 56 * 1024 * 1024);
        assert!(matches!(
            ledger.preflight_peer_resources(
                0,
                2,
                Charge {
                    sql_bytes: 1,
                    ..Charge::default()
                },
                Charge::default(),
                false
            ),
            Err(LedgerError::Capacity)
        ));
        // Verified own-cell recovery may use, but cannot exceed, the reserved
        // global margin. It does not inherit a fictitious legacy seat charge.
        ledger
            .preflight_peer_resources(
                0,
                2,
                Charge {
                    sql_bytes: 1,
                    ..Charge::default()
                },
                Charge::default(),
                true,
            )
            .unwrap();
        drop(ledger);
        let _ = crate::os::fs::remove_dir_all(root);
    }

    #[test]
    fn recovered_peer_and_local_promise_may_use_protected_margin() {
        let mut budget = Budget::default();
        budget
            .admit(
                Owner::Local,
                Priority::Protected,
                Charge {
                    sql_bytes: 57 * 1024 * 1024,
                    ..Charge::default()
                },
                2,
            )
            .unwrap();
        apply_prospective(
            &mut budget,
            0,
            2,
            Charge {
                sql_bytes: 1,
                ..Charge::default()
            },
            Charge {
                sql_bytes: 1,
                ..Charge::default()
            },
            true,
        )
        .unwrap();
        assert!(matches!(
            apply_prospective(
                &mut budget,
                0,
                2,
                Charge {
                    sql_bytes: 1,
                    ..Charge::default()
                },
                Charge {
                    sql_bytes: 1,
                    ..Charge::default()
                },
                false
            ),
            Err(LedgerError::Capacity)
        ));
    }
}
