//! SQL conversion of protected local delivery credit into actual retained rows.

use std::collections::BTreeMap;

use bitcoin::hashes::{sha256, Hash as _, HashEngine as _};
use bitcoin::Txid;
use rusqlite::{params, Connection, OptionalExtension as _, Transaction};

use super::LedgerError;

/// A checked exact event charge, created before SQL F2/enqueue and applied in
/// the same transaction as the event's outbox row and retained seal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct DeliverySqlPlan {
    pub txid: [u8; 32],
    pub event_id: [u8; 32],
    pub planned_bytes: u64,
    pub scope: Option<[u8; 32]>,
    pub generation: u64,
    pub reserved_bytes: u64,
}

pub(crate) fn ticket_receipt_scope(ticket: &[u8; 32]) -> [u8; 32] {
    let mut engine = sha256::Hash::engine();
    engine.input(b"Roundtable/LocalDeliveryTicket/v1");
    engine.input(ticket);
    sha256::Hash::from_engine(engine).to_byte_array()
}

/// Sum exact durable conversions. A receipt remains after outbox ACK because
/// its retained seal/control row can persist; ACK cannot recreate an already
/// consumed future promise.
pub(crate) fn consumption_by_scope(
    connection: &Connection,
) -> Result<BTreeMap<([u8; 32], u64), u64>, LedgerError> {
    let mut query = connection.prepare(
        "SELECT scope,generation,COALESCE(SUM(reserved_bytes),0) FROM local_delivery_consumption GROUP BY scope,generation",
    )?;
    let rows = query
        .query_map([], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, u64>(1)?,
                row.get::<_, u64>(2)?,
            ))
        })?;
    let mut result = BTreeMap::new();
    for row in rows {
        let (scope, generation, bytes) = row?;
        let scope: [u8; 32] = scope.try_into().map_err(|_| LedgerError::ContextMismatch)?;
        if generation == 0 || result.insert((scope, generation), bytes).is_some() {
            return Err(LedgerError::ContextMismatch);
        }
    }
    Ok(result)
}

pub(crate) fn consumed(
    connection: &Connection,
    scope: [u8; 32],
    generation: u64,
) -> Result<u64, LedgerError> {
    connection.query_row(
        "SELECT COALESCE(SUM(reserved_bytes),0) FROM local_delivery_consumption WHERE scope=?1 AND generation=?2",
        params![scope.as_slice(),i64::try_from(generation).map_err(|_|LedgerError::Capacity)?],
        |row|row.get(0),
    ).map_err(|_|LedgerError::Io)
}

/// Persist one conversion only when the exact event exists in this F2 SQL
/// transaction. A retry may reuse the same receipt; conflicting scope/charge
/// for an event is a broken local invariant.
pub(crate) fn apply_delivery_consumption(
    tx: &Transaction<'_>,
    plan: &DeliverySqlPlan,
) -> Result<(), LedgerError> {
    if plan.txid == [0; 32] || plan.event_id == [0; 32] {
        return Err(LedgerError::ContextMismatch);
    }
    let outbox: Option<Vec<u8>> = tx
        .query_row(
            "SELECT txid FROM outbox WHERE event_id=?1",
            [plan.event_id.as_slice()],
            |row| row.get(0),
        )
        .optional()?;
    if outbox.as_deref() != Some(plan.txid.as_slice()) {
        return Err(LedgerError::ContextMismatch);
    }
    let Some(scope) = plan.scope else {
        return if plan.reserved_bytes == 0 && plan.generation == 0 {
            Ok(())
        } else {
            Err(LedgerError::ContextMismatch)
        };
    };
    if plan.generation == 0 || plan.reserved_bytes == 0 {
        return Err(LedgerError::ContextMismatch);
    }
    if plan.reserved_bytes > plan.planned_bytes {
        // Re-enqueue may recreate only an outbox row after ACK; the original
        // receipt also covered a larger retained seal/PSBT allocation. It is
        // still the exact old conversion, not permission to spend it twice.
        let exact: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM local_delivery_consumption WHERE event_id=?1 AND scope=?2 AND generation=?3 AND txid=?4 AND reserved_bytes=?5)",
            params![plan.event_id.as_slice(), scope.as_slice(), plan.generation, plan.txid.as_slice(), plan.reserved_bytes],
            |row| row.get(0),
        )?;
        if !exact {
            return Err(LedgerError::ContextMismatch);
        }
    }
    tx.execute(
        "INSERT INTO local_delivery_consumption(scope,generation,event_id,txid,reserved_bytes)
         VALUES(?1,?2,?3,?4,?5)
         ON CONFLICT(event_id) DO NOTHING",
        params![
            scope.as_slice(),
            i64::try_from(plan.generation).map_err(|_| LedgerError::Capacity)?,
            plan.event_id.as_slice(),
            plan.txid.as_slice(),
            i64::try_from(plan.reserved_bytes).map_err(|_| LedgerError::Capacity)?
        ],
    )?;
    let held:(Vec<u8>,u64,Vec<u8>,u64)=tx.query_row(
        "SELECT scope,generation,txid,reserved_bytes FROM local_delivery_consumption WHERE event_id=?1",
        [plan.event_id.as_slice()],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)),
    )?;
    if held.0 != scope
        || held.1 != plan.generation
        || held.2 != plan.txid
        || held.3 != plan.reserved_bytes
    {
        return Err(LedgerError::ContextMismatch);
    }
    Ok(())
}

pub(crate) fn existing_outbox_txid(
    connection: &Connection,
    event_id: &[u8; 32],
) -> Result<Option<Txid>, LedgerError> {
    use bitcoin::hashes::Hash as _;
    connection
        .query_row(
            "SELECT txid FROM outbox WHERE event_id=?1",
            [event_id.as_slice()],
            |row| row.get::<_, Vec<u8>>(0),
        )
        .optional()?
        .map(|bytes| Txid::from_slice(&bytes).map_err(|_| LedgerError::ContextMismatch))
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_event_consumes_credit_once_and_ack_cannot_restore_it() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE outbox(event_id BLOB PRIMARY KEY,txid BLOB NOT NULL) STRICT;
            CREATE TABLE local_delivery_consumption(scope BLOB NOT NULL,generation INTEGER NOT NULL,
                event_id BLOB NOT NULL UNIQUE,txid BLOB NOT NULL,reserved_bytes INTEGER NOT NULL,
                PRIMARY KEY(scope,generation,event_id)) STRICT;",
        )
        .unwrap();
        let scope = [11; 32];
        let event = [12; 32];
        let txid = [13; 32];
        let plan = DeliverySqlPlan {
            scope: Some(scope),
            generation: 1,
            event_id: event,
            txid,
            planned_bytes: 10_000,
            reserved_bytes: 8_000,
        };
        let tx = db.transaction().unwrap();
        tx.execute(
            "INSERT INTO outbox(event_id,txid) VALUES(?1,?2)",
            params![event.as_slice(), txid.as_slice()],
        )
        .unwrap();
        apply_delivery_consumption(&tx, &plan).unwrap();
        apply_delivery_consumption(&tx, &plan).unwrap();
        tx.commit().unwrap();
        assert_eq!(consumed(&db, scope, 1).unwrap(), 8_000);
        db.execute("DELETE FROM outbox WHERE event_id=?1", [event.as_slice()])
            .unwrap();
        assert_eq!(
            consumed(&db, scope, 1).unwrap(),
            8_000,
            "retained seal can outlive an acknowledged outbox event"
        );
        let tx = db.transaction().unwrap();
        tx.execute(
            "INSERT INTO outbox(event_id,txid) VALUES(?1,?2)",
            params![event.as_slice(), txid.as_slice()],
        )
        .unwrap();
        apply_delivery_consumption(
            &tx,
            &DeliverySqlPlan {
                planned_bytes: 500,
                ..plan
            },
        )
        .unwrap();
        assert_eq!(consumed(&tx, scope, 1).unwrap(), 8_000);
        assert_eq!(
            apply_delivery_consumption(
                &tx,
                &DeliverySqlPlan {
                    reserved_bytes: 7_999,
                    ..plan
                }
            ),
            Err(LedgerError::ContextMismatch)
        );
    }
}
