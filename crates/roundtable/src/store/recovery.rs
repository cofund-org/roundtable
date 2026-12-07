//! Optional, bounded relay progress written in the application's F3 transaction.
use super::{Ledger, LedgerError};
use crate::socket::recovery_state::{RecoveryCheckpoint, MAX_RECORD_BYTES};
use rusqlite::{params, OptionalExtension};
pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS relay_recovery (
    plane TEXT NOT NULL,
    relay TEXT NOT NULL,
    publisher BLOB NOT NULL CHECK(length(publisher)=32),
    scope BLOB NOT NULL CHECK(length(scope)=32),
    revision INTEGER NOT NULL CHECK(revision>=0),
    checkpoint BLOB NOT NULL CHECK(length(checkpoint)<=65536),
    PRIMARY KEY(plane,relay,publisher)
) STRICT;
";
impl Ledger {
    pub(crate) fn recovery_checkpoints(&self) -> Result<Vec<RecoveryCheckpoint>, LedgerError> {
        let mut query = self.store.connection.prepare(
            "SELECT plane,relay,publisher,scope,revision,checkpoint FROM relay_recovery LIMIT 160"
        )?;
        let mut rows = query.query([])?;
        let mut result = vec![];
        while let Some(row) = rows.next()? {
            let data: Vec<u8> = row.get(5)?;
            if data.len() > MAX_RECORD_BYTES {
                continue;
            }
            let Some(cp) = RecoveryCheckpoint::decode(&data) else {
                continue;
            };
            let revision: i64 = row.get(4)?;
            if cp.revision > 0
                && cp.revision < i64::MAX as u64
                && cp.state.valid(cp.floor)
                && cp.plane == row.get::<_, String>(0)?
                && cp.relay == row.get::<_, String>(1)?
                && cp.publisher.as_slice()
                    == row.get::<_, Vec<u8>>(2)?
                && cp.scope.as_slice() == row.get::<_, Vec<u8>>(3)?
                && i64::try_from(cp.revision).ok() == Some(revision)
            {
                result.push(cp);
            }
        }
        Ok(result)
    }
}
pub(crate) fn commit(
    tx: &rusqlite::Transaction<'_>,
    checkpoints: &[RecoveryCheckpoint],
) -> Result<(), LedgerError> {
    for cp in checkpoints {
        let data = serde_json::to_vec(cp).map_err(|_| LedgerError::Io)?;
        if data.len() > MAX_RECORD_BYTES
            || cp.revision == 0
            || cp.revision >= i64::MAX as u64
            || !cp.state.valid(cp.floor)
        {
            return Err(LedgerError::Io);
        }
        let previous: Option<(Vec<u8>, i64, Vec<u8>)> = tx.query_row(
            "SELECT scope,revision,checkpoint FROM relay_recovery WHERE plane=?1 AND relay=?2 AND publisher=?3",
            params![cp.plane,cp.relay,cp.publisher.as_slice()], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?))
        ).optional()?;
        if let Some((scope, revision, data)) = previous {
            // Optimistic predecessor checking catches accidental stale receipts.
            // An invalid optional record is reconstructed at revision one.
            let valid = RecoveryCheckpoint::decode(&data).is_some_and(|old| {
                old.scope == scope.as_slice()
                    && old.plane == cp.plane
                    && old.relay == cp.relay
                    && old.publisher == cp.publisher
                    && old.floor == cp.floor
                    && old.revision > 0
                    && old.revision < i64::MAX as u64
                    && old.state.valid(cp.floor)
                    && i64::try_from(old.revision).ok() == Some(revision)
            });
            if scope == cp.scope
                && valid
                && u64::try_from(revision).ok().and_then(|n| n.checked_add(1)) != Some(cp.revision)
            {
                return Err(LedgerError::ContextMismatch);
            }
        }
        // A live courier can outlast optional-cache eviction after relay
        // reconfiguration. Its next F3 may reinstall a missing row at its
        // current revision; absence is not evidence of a stale predecessor.
        tx.execute(
            "INSERT INTO relay_recovery(plane,relay,publisher,scope,revision,checkpoint)
            VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(plane,relay,publisher) DO UPDATE SET
            scope=excluded.scope,revision=excluded.revision,checkpoint=excluded.checkpoint",
            params![
                cp.plane,
                cp.relay,
                cp.publisher.as_slice(),
                cp.scope.as_slice(),
                i64::try_from(cp.revision).map_err(|_| LedgerError::Io)?,
                data
            ],
        )?;
    }
    // The active courier supplies only configured relay/member rows. Retain a
    // hard database ceiling as defense against repeated relay reconfiguration.
    tx.execute(
        "DELETE FROM relay_recovery WHERE rowid IN (
        SELECT rowid FROM relay_recovery ORDER BY rowid DESC LIMIT -1 OFFSET 160)",
        [],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::socket::recovery_state::{Range, Repair, State};

    #[test]
    fn repair_and_history_debt_are_atomic_when_nested_work_is_damaged() {
        let mut work = State::new(0);
        work.initialized = true;
        work.deferred.push([42; 32]);
        let mut state = State::new(0);
        state.barrier = true;
        state.repair_serial = 1;
        state.deferred = work.deferred.clone();
        state.gaps.push(Range {
            since: 101,
            until: 150,
            retry_at: 0,
        });
        state.repair = Some(Repair {
            epoch: 1,
            requested_at: 10,
            until: 100,
            work: Box::new(work),
        });
        let mut cp = RecoveryCheckpoint {
            plane: "table".into(),
            relay: "wss://repair.test/".into(),
            publisher: [1; 32],
            scope: [2; 32],
            revision: 1,
            floor: 0,
            state,
        };
        let mut db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA).unwrap();
        let tx = db.transaction().unwrap();
        commit(&tx, std::slice::from_ref(&cp)).unwrap();
        tx.commit().unwrap();
        let before: Vec<u8> = db
            .query_row("SELECT checkpoint FROM relay_recovery", [], |row| {
                row.get(0)
            })
            .unwrap();
        cp.revision += 1;
        cp.state.repair = None;
        cp.state.barrier = false;
        cp.state.gaps.clear();
        cp.state.deferred.clear();
        db.execute_batch("CREATE TEMP TRIGGER fail_repair BEFORE INSERT ON relay_recovery BEGIN SELECT RAISE(ABORT,'F3 cut'); END;").unwrap();
        {
            let tx = db.transaction().unwrap();
            assert!(commit(&tx, std::slice::from_ref(&cp)).is_err());
        }
        let still: Vec<u8> = db
            .query_row("SELECT checkpoint FROM relay_recovery", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(still, before);
        let mut future: serde_json::Value = serde_json::from_slice(&still).unwrap();
        future["state"]["repair"] = "new shape".into();
        let recovered = RecoveryCheckpoint::decode(&serde_json::to_vec(&future).unwrap()).unwrap();
        assert!(recovered.state.barrier);
        assert_eq!(recovered.state.deferred, vec![[42; 32]]);
        assert_eq!(recovered.state.gaps.len(), 1);
        assert!(recovered.state.repair.is_none());
    }
}
