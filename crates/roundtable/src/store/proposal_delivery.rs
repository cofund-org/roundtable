//! Bounded table-plane outbox residency. Formation retains its separate reader.
use super::*;
use crate::socket::outbox::PublicationPurpose;
use crate::store::proposals::ProposalOutboxStatus;
use rusqlite::params;

// Each event has at most one maintenance generation. Only a pending generation
// changes the meaning of the exact stored envelope.
const OUTBOX_ROWS: &str = "SELECT o.event_id, o.event_json, o.created_at, o.size_class,
    o.relay_list_hash, o.relay_ok_mask, o.txid, g.generation, g.logical_id, g.expires_at
    FROM outbox o LEFT JOIN maintenance_generations g
    ON g.event_id=o.event_id AND g.outcome='pending'";

pub(super) fn read_purpose(
    row: &rusqlite::Row<'_>,
    first: usize,
) -> rusqlite::Result<PublicationPurpose> {
    match row.get::<_, Option<u64>>(first)? {
        Some(generation) => Ok(PublicationPurpose::Maintenance {
            logical_id: row.get(first + 1)?,
            generation,
            expires_at: row.get(first + 2)?,
        }),
        None => Ok(PublicationPurpose::Original),
    }
}

fn read_wrap(row: &rusqlite::Row<'_>) -> rusqlite::Result<OwedWrap> {
    Ok(OwedWrap {
        event_id: row.get(0)?,
        event_json: row.get(1)?,
        created_at: row.get(2)?,
        size_class: row.get(3)?,
        relay_list_hash: row.get(4)?,
        relay_ok_mask: u64::from_le_bytes(row.get::<_, i64>(5)?.to_le_bytes()),
        txid: row
            .get::<_, Option<[u8; 32]>>(6)?
            .map(Txid::from_byte_array),
        purpose: read_purpose(row, 7)?,
    })
}

fn oversized(row: &rusqlite::Row<'_>) -> Result<bool, LedgerError> {
    let bytes = row.get_ref(1)?.as_blob().map_err(|_| LedgerError::Io)?;
    if bytes.len() <= crate::socket::event::MAX_EVENT_BYTES {
        return Ok(false);
    }
    // Skipping an oversized body must still report a malformed row identity,
    // timestamp or declared size. Validate these without copying the envelope.
    row.get::<_, [u8; 32]>(0)?;
    row.get::<_, u64>(2)?;
    row.get::<_, u32>(3)?;
    Ok(true)
}

const CANDIDATES:&str="WITH targets(relay) AS (VALUES(0),(1),(2),(3),(4),(5),(6),(7)),
 eligible AS (SELECT o.event_id,o.created_at,
 MIN(CASE WHEN a.state='pending' OR a.state='in_flight' THEN a.deadline ELSE 0 END) due
 FROM outbox o JOIN proposal_state s ON s.txid=o.txid
 LEFT JOIN proposal_publications p ON p.event_id=o.event_id
 LEFT JOIN maintenance_generations g ON g.event_id=o.event_id
 CROSS JOIN targets r LEFT JOIN outbox_attempts a ON a.event_id=o.event_id AND a.relay=r.relay
 WHERE r.relay<?2 AND (o.relay_ok_mask & (1 << r.relay))=0
 AND s.chain_own_present=0 AND s.chain_confirmed_conflict=0 AND s.discarded=0 AND s.local_stopped=0 AND s.is_transaction=1
 AND COALESCE(p.retired,0)=0 AND NOT EXISTS(SELECT 1 FROM proposal_control_artifacts c WHERE c.logical_id=g.logical_id AND c.semantic_revision<s.control_generation)
 AND (s.closed_declines=0 OR COALESCE(p.is_control,EXISTS(SELECT 1 FROM proposal_control_artifacts c WHERE c.logical_id=g.logical_id))=1)
 AND (g.generation IS NULL OR (g.outcome='pending' AND g.expires_at>?1))
 AND COALESCE(a.state,'pending') IN ('pending','in_flight')
 GROUP BY o.event_id)";
/// Table rows with no payment that the relay loop sends on its own: fixed
/// nonce offers and, with Tally, retirement notices not yet accepted. Each is
/// listed with the earliest time a relay that still lacks it is due, by the
/// per-relay rule of CANDIDATES: a relay with no attempt row is due now, a
/// blocked or acknowledged relay never is.
const UNPAID_CLASS: &str = "(o.nonce_allocation IS NOT NULL \
 OR EXISTS(SELECT 1 FROM tally_notice_events e WHERE e.event=o.event_id AND e.accepted=0))";
/// Rows a late relay OK may complete (`late_receipt_row`).
const LATE_RECEIPT_ROW: &str = "o.txid IS NOT NULL OR o.nonce_allocation IS NOT NULL \
 OR EXISTS(SELECT 1 FROM tally_notice_events e JOIN tally_notice_items i ON i.slot=e.slot \
 WHERE e.event=o.event_id AND e.accepted=0 AND e.body=o.event_json AND e.relay_hash=o.relay_list_hash)";
/// Retirement notices before nonce offers, then oldest first.
const UNPAID_ORDER: &str = "EXISTS(SELECT 1 FROM tally_notice_events e WHERE e.event=unpaid.event_id) DESC,created_at,event_id";
fn unpaid() -> String {
    format!(
        "WITH targets(relay) AS (VALUES(0),(1),(2),(3),(4),(5),(6),(7)),
 unpaid AS (SELECT o.event_id,o.created_at,
 MIN(CASE WHEN a.state='pending' OR a.state='in_flight' THEN a.deadline ELSE 0 END) due
 FROM outbox o CROSS JOIN targets r LEFT JOIN outbox_attempts a ON a.event_id=o.event_id AND a.relay=r.relay
 WHERE o.txid IS NULL AND {UNPAID_CLASS} AND r.relay<?2 AND (o.relay_ok_mask & (1 << r.relay))=0
 AND COALESCE(a.state,'pending') IN ('pending','in_flight')
 GROUP BY o.event_id)"
    )
}
fn validate(relay_count: u8, exclude: &[[u8; 32]]) -> Result<(), LedgerError> {
    if !(1..=8).contains(&relay_count) || exclude.len() > 64 {
        return Err(LedgerError::Capacity);
    }
    Ok(())
}
fn excluded(ids: &[[u8; 32]]) -> String {
    if ids.is_empty() {
        return String::new();
    }
    let values = ids
        .iter()
        .map(|id| format!("X'{}'", crate::socket::event::lower_hex(id)))
        .collect::<Vec<_>>()
        .join(",");
    format!(" AND event_id NOT IN ({values})")
}
impl Ledger {
    pub(super) fn owed_matching(&self, predicate: &str) -> Result<Vec<OwedWrap>, LedgerError> {
        self.ensure_usable()?;
        let query = format!("{OUTBOX_ROWS} WHERE {predicate} ORDER BY o.created_at, o.event_id");
        let mut statement = self.store.connection.prepare(&query)?;
        let rows = statement.query_map([], read_wrap)?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Read at most 64 eligible table-plane rows absent from current residency.
    /// Persisted in-flight attempts are restart work when no courier owns them.
    pub fn due_proposal_outbox(
        &self,
        now: u64,
        limit: usize,
        exclude_resident_ids: &[[u8; 32]],
        relay_count: u8,
    ) -> Result<Vec<OwedWrap>, LedgerError> {
        self.ensure_usable()?;
        validate(relay_count, exclude_resident_ids)?;
        if limit == 0 || limit > 64 {
            return Err(LedgerError::Capacity);
        }
        let exclude = excluded(exclude_resident_ids);
        let query = format!(
            "{CANDIDATES}, due_payments AS MATERIALIZED (
            SELECT event_id, due, created_at FROM eligible WHERE due<=?1 {exclude}
            ORDER BY due, created_at, event_id LIMIT ?3)
            {OUTBOX_ROWS} JOIN due_payments d ON d.event_id=o.event_id
            ORDER BY d.due, d.created_at, d.event_id"
        );
        let mut statement = self.store.connection.prepare(&query)?;
        let mut rows = statement.query(params![now, relay_count, limit as i64])?;
        let mut owed = Vec::new();
        while let Some(row) = rows.next()? {
            if oversized(row)? {
                return Err(LedgerError::Capacity);
            }
            owed.push(read_wrap(row)?);
        }
        Ok(owed)
    }

    /// IDs of no-payment table rows (nonce offers, unaccepted retirement
    /// notices) due now at a relay that still lacks them, leaving out rows
    /// already in memory: notices first, then oldest first. Only IDs are
    /// read: the caller reads the bytes of the rows it takes (`owed_unpaid`).
    pub(crate) fn due_unpaid_outbox(
        &self,
        now: u64,
        exclude_resident_ids: &[[u8; 32]],
        relay_count: u8,
    ) -> Result<Vec<[u8; 32]>, LedgerError> {
        self.ensure_usable()?;
        validate(relay_count, exclude_resident_ids)?;
        let mut query = self
            .store
            .connection
            .prepare(&format!(
                "{} SELECT event_id FROM unpaid WHERE due<=?1 {} ORDER BY {UNPAID_ORDER}",
                unpaid(),
                excluded(exclude_resident_ids)
            ))?;
        let ids = query
            .query_map(params![now, relay_count], |row| row.get::<_, Vec<u8>>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        ids.into_iter()
            .map(|id| id.try_into().map_err(|_| LedgerError::Io))
            .collect()
    }

    /// Read one no-payment table row by ID, bytes included. A row too large
    /// to send is left on disk, as the courier would decline it.
    pub(crate) fn owed_unpaid(&self, event_id: &[u8; 32]) -> Result<Option<OwedWrap>, LedgerError> {
        self.owed_event(event_id, false)
    }

    /// Relay-list commitment and receipt mask of one table row a late relay
    /// OK may complete: a payment row, a nonce offer, or a retirement notice
    /// not yet accepted whose saved bytes and relay list are the notice's own.
    /// Offers and notices stay on disk while they wait out a back-off, so a
    /// relay's late answer finds them there. Formation rows and unknown IDs
    /// have none; no envelope bytes are read.
    pub(crate) fn late_receipt_row(
        &self,
        event_id: &[u8; 32],
    ) -> Result<Option<([u8; 32], u64)>, LedgerError> {
        self.ensure_usable()?;
        let row = self
            .store
            .connection
            .query_row(
                &format!("SELECT o.relay_list_hash,o.relay_ok_mask FROM outbox o WHERE o.event_id=?1 AND ({LATE_RECEIPT_ROW})"),
                [event_id.as_slice()],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?)),
            )
            .optional()?;
        row.map(|(hash, mask)| {
            Ok((
                hash.try_into().map_err(|_| LedgerError::Io)?,
                u64::from_le_bytes(mask.to_le_bytes()),
            ))
        })
        .transpose()
    }

    /// Read one exact persisted table envelope, including dormant work for late ACK validation.
    pub fn owed_proposal(&self, event_id: &[u8; 32]) -> Result<Option<OwedWrap>, LedgerError> {
        self.owed_event(event_id, true)
    }

    fn owed_event(
        &self,
        event_id: &[u8; 32],
        payment: bool,
    ) -> Result<Option<OwedWrap>, LedgerError> {
        self.ensure_usable()?;
        let sql = format!("{OUTBOX_ROWS} WHERE o.event_id=?1 AND (o.txid IS NOT NULL)=?2");
        let mut statement = self.store.connection.prepare_cached(&sql)?;
        let mut rows = statement.query(params![event_id.as_slice(), payment])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        if oversized(row)? {
            return if payment {
                Err(LedgerError::Capacity)
            } else {
                Ok(None)
            };
        }
        Ok(Some(read_wrap(row)?))
    }

    /// Read no more than eight persisted relay states per bounded resident ID.
    pub fn publication_updates_for(
        &self,
        ids: &[[u8; 32]],
    ) -> Result<Vec<PublicationUpdate>, LedgerError> {
        self.ensure_usable()?;
        if ids.len() > 64 {
            return Err(LedgerError::Capacity);
        }
        let mut statement=self.store.connection.prepare("SELECT relay,state,deadline,failures,reason FROM outbox_attempts WHERE event_id=?1 ORDER BY relay LIMIT 9")?;
        let mut result = Vec::with_capacity(ids.len() * 8);
        for id in ids {
            let rows = statement
                .query_map([id.as_slice()], |row| {
                    Ok((
                        row.get::<_, u8>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, u64>(2)?,
                        row.get::<_, u32>(3)?,
                        row.get::<_, Option<String>>(4)?,
                    ))
                })?;
            let mut count = 0;
            for row in rows {
                let (relay, state, deadline, failures, reason) =
                    row?;
                count += 1;
                if count > 8 || relay >= 8 {
                    return Err(LedgerError::Capacity);
                }
                let reason = reason
                    .as_deref()
                    .map(|code| Rejection::from_code(code).ok_or(LedgerError::Io))
                    .transpose()?;
                let state = match state.as_str() {
                    "pending" => PublicationState::Pending {
                        not_before: deadline,
                        failures,
                        reason,
                    },
                    "in_flight" if reason.is_none() => PublicationState::InFlight {
                        sent_at: deadline,
                        failures,
                    },
                    "blocked" => PublicationState::Blocked {
                        reason: reason.ok_or(LedgerError::Io)?,
                    },
                    "acknowledged" if reason.is_none() => PublicationState::Acknowledged,
                    _ => return Err(LedgerError::Io),
                };
                result.push(PublicationUpdate {
                    event_id: *id,
                    relay,
                    state,
                });
            }
        }
        Ok(result)
    }

    /// Count resident-independent outstanding work and the earliest eligible wakeup.
    pub fn proposal_outbox_status(
        &self,
        now: u64,
        exclude_resident_ids: &[[u8; 32]],
        relay_count: u8,
    ) -> Result<ProposalOutboxStatus, LedgerError> {
        self.ensure_usable()?;
        validate(relay_count, exclude_resident_ids)?;
        let (due,next_due)=self.store.connection.query_row(&format!("{CANDIDATES} SELECT COALESCE(SUM(due<=?1),0),MIN(due) FROM eligible WHERE 1 {}",excluded(exclude_resident_ids)),params![now,relay_count],|row|Ok((row.get(0)?,row.get(1)?)))?;
        let owed = self
            .store
            .connection
            .query_row(
                "SELECT COUNT(*) FROM outbox WHERE txid IS NOT NULL",
                [],
                |row| row.get(0),
            )?;
        let (pending_publications,blocked_publications,pending_maintenance,blocked_maintenance)=self.store.connection.query_row("WITH targets(relay) AS (VALUES(0),(1),(2),(3),(4),(5),(6),(7)) SELECT COALESCE(SUM(g.generation IS NULL AND COALESCE(a.state,'pending') IN ('pending','in_flight')),0),COALESCE(SUM(g.generation IS NULL AND a.state='blocked'),0),COALESCE(SUM(g.generation IS NOT NULL AND COALESCE(a.state,'pending') IN ('pending','in_flight')),0),COALESCE(SUM(g.generation IS NOT NULL AND a.state='blocked'),0) FROM outbox o JOIN proposal_state s ON s.txid=o.txid LEFT JOIN proposal_publications p ON p.event_id=o.event_id LEFT JOIN maintenance_generations g ON g.event_id=o.event_id CROSS JOIN targets r LEFT JOIN outbox_attempts a ON a.event_id=o.event_id AND a.relay=r.relay WHERE r.relay<?2 AND (o.relay_ok_mask & (1<<r.relay))=0 AND s.chain_own_present=0 AND s.chain_confirmed_conflict=0 AND s.discarded=0 AND s.local_stopped=0 AND s.is_transaction=1 AND COALESCE(p.retired,0)=0 AND NOT EXISTS(SELECT 1 FROM proposal_control_artifacts c WHERE c.logical_id=g.logical_id AND c.semantic_revision<s.control_generation) AND (s.closed_declines=0 OR COALESCE(p.is_control,EXISTS(SELECT 1 FROM proposal_control_artifacts c WHERE c.logical_id=g.logical_id))=1) AND (g.generation IS NULL OR (g.outcome='pending' AND g.expires_at>?1))",params![now,relay_count],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)))?;
        Ok(ProposalOutboxStatus {
            owed,
            due,
            next_due,
            pending_publications,
            blocked_publications,
            pending_maintenance,
            blocked_maintenance,
        })
    }
}
