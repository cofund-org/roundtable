//! Bounded negotiation delivery state, separate from the protocol snapshot.
use crate::socket::recovery_state::{RecoveryCheckpoint, MAX_RECORD_BYTES};
use crate::store::orderings::{Ledger, LedgerError};
use crate::table::negotiation::Id;
use bitcoin::hashes::{sha256, Hash};
use rusqlite::{params, OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS negotiation_state (
 id INTEGER PRIMARY KEY CHECK(id=1), setup BLOB NOT NULL CHECK(length(setup)=32),
 seat INTEGER NOT NULL CHECK(seat>=0 AND seat<20), revision INTEGER NOT NULL,
 snapshot BLOB NOT NULL CHECK(length(snapshot)<=8388608)
) STRICT;
CREATE TABLE IF NOT EXISTS negotiation_evidence (
 id INTEGER PRIMARY KEY CHECK(id=1), snapshot BLOB NOT NULL CHECK(length(snapshot)<=8388608)
) STRICT;
CREATE TABLE IF NOT EXISTS negotiation_pending_carriers (
 lane INTEGER PRIMARY KEY CHECK(lane IN (0,1)), setup BLOB NOT NULL CHECK(length(setup)=32),
 owner BLOB NOT NULL CHECK(length(owner)=32), revision INTEGER NOT NULL CHECK(revision>0),
 carrier BLOB NOT NULL CHECK(length(carrier)=32), payload BLOB NOT NULL CHECK(length(payload)<=4194304)
) STRICT;
CREATE TABLE IF NOT EXISTS negotiation_relay_recovery (
 lane INTEGER NOT NULL CHECK(lane IN (0,1)), route INTEGER NOT NULL CHECK(route>=0 AND route<8),
 setup BLOB NOT NULL CHECK(length(setup)=32), publisher BLOB NOT NULL CHECK(length(publisher)=32),
 scope BLOB NOT NULL CHECK(length(scope)=32), revision INTEGER NOT NULL CHECK(revision>0),
 checkpoint BLOB NOT NULL CHECK(length(checkpoint)<=65536), PRIMARY KEY(lane,route)
) STRICT;
CREATE TABLE IF NOT EXISTS negotiation_receipt_delivery (
 id INTEGER PRIMARY KEY CHECK(id=1), setup BLOB NOT NULL CHECK(length(setup)=32),
 agreement BLOB NOT NULL CHECK(length(agreement)=32), payload BLOB NOT NULL CHECK(length(payload)<=4194304)
) STRICT;
CREATE TABLE IF NOT EXISTS negotiation_transfer (
 id INTEGER PRIMARY KEY CHECK(id=1), transfer BLOB NOT NULL CHECK(length(transfer)=32),
 target BLOB NOT NULL CHECK(length(target)=32), digest BLOB NOT NULL CHECK(length(digest)=32),
 state INTEGER NOT NULL CHECK(state IN (0,1,2)), payload BLOB NOT NULL CHECK(length(payload)<=25165824)
) STRICT;
CREATE TABLE IF NOT EXISTS negotiation_transfer_import (
 id INTEGER PRIMARY KEY CHECK(id=1), transfer BLOB NOT NULL CHECK(length(transfer)=32),
 digest BLOB NOT NULL CHECK(length(digest)=32)
) STRICT;";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) enum GrantState {
    Reserved,
    Armed,
    Observed,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) enum Observation {
    Flushed,
    Accepted,
    Refused,
    Unknown,
    NotStarted,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RouteGrant {
    pub id: Id,
    pub state: GrantState,
    pub observed: Option<Observation>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PendingCarrier {
    pub setup: Id,
    pub owner: Id,
    pub seat: u8,
    pub revision: u64,
    pub lane: u8,
    pub id: Id,
    pub original: Id,
    #[serde(with = "compact")]
    pub wire: Vec<u8>,
    #[serde(with = "compact")]
    pub event: Vec<u8>,
    pub expires: u64,
    pub routes: Vec<String>,
    pub grants: Vec<RouteGrant>,
}
impl PendingCarrier {
    pub fn bounded(&self) -> bool {
        self.lane < 2
            && self.seat < 20
            && self.revision > 0
            && self.revision < i64::MAX as u64
            && self.id != [0; 32]
            && !self.wire.is_empty()
            && self.wire.len() <= 1024 * 1024
            && !self.event.is_empty()
            && self.event.len() <= crate::socket::event::MAX_EVENT_BYTES
            && !self.routes.is_empty()
            && self.routes.len() <= 8
            && self.routes.len() == self.grants.len()
            && self.routes.iter().all(|route| route.len() <= 2048)
            && self.grants.iter().all(|grant| {
                grant.id != [0; 32]
                    && (grant.state == GrantState::Observed) == grant.observed.is_some()
            })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RecoveryRow {
    pub lane: u8,
    pub route: u8,
    pub setup: Id,
    pub checkpoint: RecoveryCheckpoint,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReceiptDelivery {
    pub agreement: Id,
    pub route: u8,
    pub carrier: PendingCarrier,
}
fn record_receipt_delivery(
    tx: &Transaction<'_>,
    carrier: &PendingCarrier,
) -> Result<(), LedgerError> {
    let Some(route) = carrier.grants.iter().position(|grant| {
        matches!(
            grant.observed,
            Some(Observation::Flushed | Observation::Accepted)
        )
    }) else {
        return Ok(());
    };
    let wire = crate::table::negotiation::Wire::decode(&carrier.wire)
        .map_err(|_| LedgerError::ContextMismatch)?;
    let crate::table::negotiation::Wire::Receipt {
        authority,
        subjects,
        ..
    } = wire
    else {
        return Ok(());
    };
    if authority.seat != carrier.seat {
        return Ok(());
    }
    let Some(subject) = subjects
        .iter()
        .find(|subject| matches!(subject.kind, 7 | 9))
    else {
        return Ok(());
    };
    let proof = ReceiptDelivery {
        agreement: subject.id,
        route: route as u8,
        carrier: carrier.clone(),
    };
    let payload = serde_json::to_vec(&proof).map_err(|_| LedgerError::Io)?;
    if payload.len() > 4 * 1024 * 1024 {
        return Err(LedgerError::Capacity);
    }
    tx.execute("INSERT INTO negotiation_receipt_delivery(id,setup,agreement,payload) VALUES(1,?1,?2,?3) ON CONFLICT(id) DO UPDATE SET setup=excluded.setup,agreement=excluded.agreement,payload=excluded.payload WHERE payload<>excluded.payload",
        params![carrier.setup.as_slice(), proof.agreement.as_slice(), payload])?;
    Ok(())
}
impl Ledger {
    pub(crate) fn negotiation_receipt_delivery(
        &self,
    ) -> Result<Option<ReceiptDelivery>, LedgerError> {
        self.ensure_usable()?;
        let raw: Option<(Vec<u8>, Vec<u8>, Vec<u8>)> = self
            .store
            .connection
            .query_row(
                "SELECT setup,agreement,payload FROM negotiation_receipt_delivery WHERE id=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        raw.map(|(setup, agreement, bytes)| {
            if bytes.len() > 4 * 1024 * 1024 {
                return Err(LedgerError::Capacity);
            }
            let proof: ReceiptDelivery =
                serde_json::from_slice(&bytes).map_err(|_| LedgerError::ContextMismatch)?;
            if proof.carrier.setup.as_slice() != setup
                || proof.agreement.as_slice() != agreement
                || !proof.carrier.bounded()
                || serde_json::to_vec(&proof).ok().as_deref() != Some(&bytes)
                || !proof
                    .carrier
                    .grants
                    .get(proof.route as usize)
                    .is_some_and(|grant| {
                        grant.state == GrantState::Observed
                            && matches!(
                                grant.observed,
                                Some(Observation::Flushed | Observation::Accepted)
                            )
                    })
            {
                return Err(LedgerError::ContextMismatch);
            }
            Ok(proof)
        })
        .transpose()
    }
}

pub(crate) fn commit_pending(
    tx: &Transaction<'_>,
    setup: Id,
    owner: Id,
    revision: u64,
    pending: &[PendingCarrier],
) -> Result<(), LedgerError> {
    if pending.len() > 2
        || pending
            .iter()
            .any(|p| !p.bounded() || p.setup != setup || p.owner != owner || p.revision > revision)
        || pending.len() == 2 && pending[0].lane == pending[1].lane
    {
        return Err(LedgerError::ContextMismatch);
    }
    tx.execute(
        "DELETE FROM negotiation_pending_carriers WHERE lane IS NOT ?1 AND lane IS NOT ?2",
        params![
            pending.first().map(|p| p.lane),
            pending.get(1).map(|p| p.lane)
        ],
    )?;
    for carrier in pending {
        let bytes = serde_json::to_vec(carrier).map_err(|_| LedgerError::Io)?;
        if bytes.len() > 4 * 1024 * 1024 {
            return Err(LedgerError::Capacity);
        }
        tx.execute("INSERT INTO negotiation_pending_carriers(lane,setup,owner,revision,carrier,payload) VALUES(?1,?2,?3,?4,?5,?6)
            ON CONFLICT(lane) DO UPDATE SET setup=excluded.setup,owner=excluded.owner,
            revision=excluded.revision,carrier=excluded.carrier,payload=excluded.payload
            WHERE payload<>excluded.payload",
            params![carrier.lane, setup.as_slice(), owner.as_slice(), carrier.revision, carrier.id.as_slice(), bytes])?;
        record_receipt_delivery(tx, carrier)?;
    }
    Ok(())
}
pub(crate) fn commit_recovery(
    tx: &Transaction<'_>,
    rows: &[RecoveryRow],
) -> Result<(), LedgerError> {
    if rows.len() > 16 {
        return Err(LedgerError::Capacity);
    }
    for row in rows {
        let cp = &row.checkpoint;
        let bytes = serde_json::to_vec(cp).map_err(|_| LedgerError::Io)?;
        if row.lane > 1
            || row.route >= 8
            || bytes.len() > MAX_RECORD_BYTES
            || cp.revision == 0
            || cp.revision >= i64::MAX as u64
            || !cp.state.valid(cp.floor)
        {
            return Err(LedgerError::ContextMismatch);
        }
        let previous: Option<(Vec<u8>, u64, Vec<u8>)> = tx
            .query_row(
                "SELECT scope,revision,checkpoint FROM negotiation_relay_recovery WHERE lane=?1 AND route=?2",
                params![row.lane, row.route],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        if previous.is_some_and(|(scope, rev, raw)| {
            let valid = raw.len() <= MAX_RECORD_BYTES
                && RecoveryCheckpoint::decode(&raw).is_some_and(|old| {
                    old.scope.as_slice() == scope
                        && old.plane == cp.plane
                        && old.relay == cp.relay
                        && old.publisher == cp.publisher
                        && old.floor == cp.floor
                        && old.revision == rev
                        && old.revision > 0
                        && old.revision < i64::MAX as u64
                        && old.state.valid(old.floor)
                });
            valid && scope == cp.scope && rev.checked_add(1) != Some(cp.revision)
        }) {
            return Err(LedgerError::ContextMismatch);
        }
        tx.execute("INSERT INTO negotiation_relay_recovery(lane,route,setup,publisher,scope,revision,checkpoint) VALUES(?1,?2,?3,?4,?5,?6,?7) ON CONFLICT(lane,route) DO UPDATE SET setup=excluded.setup,publisher=excluded.publisher,scope=excluded.scope,revision=excluded.revision,checkpoint=excluded.checkpoint",
            params![row.lane,row.route,row.setup.as_slice(),cp.publisher.as_slice(),cp.scope.as_slice(),cp.revision,bytes])?;
    }
    Ok(())
}
impl Ledger {
    pub(crate) fn negotiation_pending(&self) -> Result<Vec<PendingCarrier>, LedgerError> {
        self.ensure_usable()?;
        let mut query = self.store.connection.prepare("SELECT lane,setup,owner,revision,carrier,payload FROM negotiation_pending_carriers ORDER BY lane LIMIT 3")?;
        let mut rows = query.query([])?;
        let mut found = Vec::new();
        while let Some(row) = rows.next()? {
            let bytes: Vec<u8> = row.get(5)?;
            if bytes.len() > 4 * 1024 * 1024 {
                return Err(LedgerError::Capacity);
            }
            let carrier: PendingCarrier =
                serde_json::from_slice(&bytes).map_err(|_| LedgerError::ContextMismatch)?;
            if !carrier.bounded()
                || serde_json::to_vec(&carrier).ok().as_deref() != Some(&bytes)
                || carrier.lane != row.get::<_, u8>(0)?
                || carrier.setup.as_slice()
                    != row.get::<_, Vec<u8>>(1)?
                || carrier.owner.as_slice()
                    != row.get::<_, Vec<u8>>(2)?
                || carrier.revision != row.get::<_, u64>(3)?
                || carrier.id.as_slice() != row.get::<_, Vec<u8>>(4)?
            {
                return Err(LedgerError::ContextMismatch);
            }
            found.push(carrier);
        }
        if found.len() > 2 {
            return Err(LedgerError::Capacity);
        }
        Ok(found)
    }
    pub(crate) fn negotiation_recovery(&self) -> Result<Vec<RecoveryRow>, LedgerError> {
        self.ensure_usable()?;
        let mut query = self.store.connection.prepare("SELECT lane,route,setup,publisher,scope,revision,checkpoint FROM negotiation_relay_recovery LIMIT 17")?;
        let mut rows = query.query([])?;
        let mut found = Vec::new();
        while let Some(row) = rows.next()? {
            let bytes: Vec<u8> = row.get(6)?;
            if bytes.len() > MAX_RECORD_BYTES {
                continue;
            }
            let Some(cp) = RecoveryCheckpoint::decode(&bytes) else {
                continue;
            };
            if cp.revision == 0
                || cp.revision >= i64::MAX as u64
                || !cp.state.valid(cp.floor)
                || cp.publisher.as_slice()
                    != row.get::<_, Vec<u8>>(3)?
                || cp.scope.as_slice() != row.get::<_, Vec<u8>>(4)?
                || cp.revision != row.get::<_, u64>(5)?
            {
                continue;
            }
            found.push(RecoveryRow {
                lane: row.get(0)?,
                route: row.get(1)?,
                setup: row
                    .get::<_, Vec<u8>>(2)?
                    .try_into()
                    .map_err(|_| LedgerError::ContextMismatch)?,
                checkpoint: cp,
            });
        }
        if found.len() > 16 {
            return Err(LedgerError::Capacity);
        }
        Ok(found)
    }
}

pub(crate) fn digest(bytes: &[u8]) -> Id {
    sha256::Hash::hash(bytes).to_byte_array()
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct TransferRecord {
    pub id: Id,
    pub target: Id,
    pub digest: Id,
    pub state: u8,
    pub payload: Vec<u8>,
}
impl Ledger {
    pub(crate) fn negotiation_transfer(&self) -> Result<Option<TransferRecord>, LedgerError> {
        self.ensure_usable()?;
        type TransferRow = (Vec<u8>, Vec<u8>, Vec<u8>, u8, Vec<u8>);
        let raw: Option<TransferRow> = self
            .store
            .connection
            .query_row(
                "SELECT transfer,target,digest,state,payload FROM negotiation_transfer WHERE id=1",
                [],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()?;
        raw.map(|(id, target, hash, state, payload)| {
            if payload.len() > 24 * 1024 * 1024 || state > 2 || digest(&payload).as_slice() != hash
            {
                return Err(LedgerError::ContextMismatch);
            }
            Ok(TransferRecord {
                id: id.try_into().map_err(|_| LedgerError::ContextMismatch)?,
                target: target
                    .try_into()
                    .map_err(|_| LedgerError::ContextMismatch)?,
                digest: hash.try_into().map_err(|_| LedgerError::ContextMismatch)?,
                state,
                payload,
            })
        })
        .transpose()
    }
    pub(crate) fn prepare_negotiation_transfer(
        &mut self,
        record: &TransferRecord,
    ) -> Result<(), LedgerError> {
        self.check_durable()?;
        if record.state != 0
            || record.id == [0; 32]
            || record.payload.len() > 24 * 1024 * 1024
            || digest(&record.payload) != record.digest
        {
            return Err(LedgerError::ContextMismatch);
        }
        if let Some(old) = self.negotiation_transfer()? {
            return if old.id == record.id
                && old.target == record.target
                && old.digest == record.digest
                && old.payload == record.payload
            {
                Ok(())
            } else {
                Err(LedgerError::ContextMismatch)
            };
        }
        self.transaction(|tx| {
            tx.execute("INSERT INTO negotiation_transfer(id,transfer,target,digest,state,payload) VALUES(1,?1,?2,?3,0,?4)",
                params![record.id.as_slice(),record.target.as_slice(),record.digest.as_slice(),record.payload])?;
            Ok(())
        })
    }
    pub(crate) fn advance_negotiation_transfer(
        &mut self,
        id: Id,
        state: u8,
    ) -> Result<(), LedgerError> {
        self.check_durable()?;
        let previous = self
            .negotiation_transfer()?
            .ok_or(LedgerError::ContextMismatch)?;
        if previous.id != id || state > 2 || state < previous.state {
            return Err(LedgerError::ContextMismatch);
        }
        self.transaction(|tx| {
            tx.execute(
                "UPDATE negotiation_transfer SET state=?1 WHERE id=1 AND transfer=?2",
                params![state, id.as_slice()],
            )?;
            Ok(())
        })
    }
    pub(crate) fn negotiation_import_matches(
        &self,
        id: Id,
        digest: Id,
    ) -> Result<bool, LedgerError> {
        self.ensure_usable()?;
        let found: Option<(Vec<u8>, Vec<u8>)> = self
            .store
            .connection
            .query_row(
                "SELECT transfer,digest FROM negotiation_transfer_import WHERE id=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        match found {
            Some((held, hash)) if held == id && hash == digest => Ok(true),
            Some(_) => Err(LedgerError::ContextMismatch),
            None => Ok(false),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn row(lane: u8) -> RecoveryRow {
        RecoveryRow {
            lane,
            route: 0,
            setup: [1; 32],
            checkpoint: RecoveryCheckpoint {
                plane: if lane == 0 {
                    "setup".into()
                } else {
                    "control".into()
                },
                relay: "wss://same.example/".into(),
                publisher: [2; 32],
                scope: [lane + 3; 32],
                revision: 1,
                floor: 0,
                state: crate::socket::recovery_state::State::new(0),
            },
        }
    }
    #[test]
    fn negotiation_repair_codec_preserves_current_debt_and_failed_f3() {
        use crate::socket::recovery_state::{Range, Repair, State};
        let mut record = row(0);
        let mut work = State::new(0);
        work.initialized = true;
        work.deferred.push([49; 32]);
        let state = &mut record.checkpoint.state;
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
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA).unwrap();
        let tx = db.unchecked_transaction().unwrap();
        commit_recovery(&tx, std::slice::from_ref(&record)).unwrap();
        tx.commit().unwrap();
        let before: Vec<u8> = db
            .query_row(
                "SELECT checkpoint FROM negotiation_relay_recovery",
                [],
                |r| r.get(0),
            )
            .unwrap();
        record.checkpoint.revision += 1;
        record.checkpoint.state.repair = None;
        record.checkpoint.state.barrier = false;
        record.checkpoint.state.gaps.clear();
        record.checkpoint.state.deferred.clear();
        db.execute_batch("CREATE TEMP TRIGGER fail_repair BEFORE INSERT ON negotiation_relay_recovery BEGIN SELECT RAISE(ABORT,'F3 cut'); END;").unwrap();
        {
            let tx = db.unchecked_transaction().unwrap();
            assert!(commit_recovery(&tx, std::slice::from_ref(&record)).is_err());
        }
        let after: Vec<u8> = db
            .query_row(
                "SELECT checkpoint FROM negotiation_relay_recovery",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(before, after);
        let mut future: serde_json::Value = serde_json::from_slice(&after).unwrap();
        future["state"]["repair"] = "new shape".into();
        let restored = RecoveryCheckpoint::decode(&serde_json::to_vec(&future).unwrap()).unwrap();
        assert!(restored.state.barrier);
        assert_eq!(restored.state.deferred, vec![[49; 32]]);
        assert_eq!(restored.state.gaps.len(), 1);
        assert!(restored.state.repair.is_none());
    }
    #[test]
    fn negotiation_progress_keeps_lanes_separate_and_restarts_invalid_optional_rows() {
        let connection = rusqlite::Connection::open_in_memory().unwrap();
        connection.execute_batch(SCHEMA).unwrap();
        let tx = connection.unchecked_transaction().unwrap();
        commit_recovery(&tx, &[row(0), row(1)]).unwrap();
        tx.commit().unwrap();
        let tx = connection.unchecked_transaction().unwrap();
        assert!(
            commit_recovery(&tx, &[row(0)]).is_err(),
            "a stale predecessor is rejected"
        );
        tx.rollback().unwrap();
        connection
            .execute(
                "UPDATE negotiation_relay_recovery SET checkpoint=X'ff' WHERE lane=0",
                [],
            )
            .unwrap();
        let tx = connection.unchecked_transaction().unwrap();
        commit_recovery(&tx, &[row(0)]).unwrap();
        tx.commit().unwrap();
        assert_eq!(
            connection
                .query_row("SELECT COUNT(*) FROM negotiation_relay_recovery", [], |r| r
                    .get::<_, usize>(0))
                .unwrap(),
            2
        );
        let control: Vec<u8> = connection
            .query_row(
                "SELECT checkpoint FROM negotiation_relay_recovery WHERE lane=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<RecoveryCheckpoint>(&control).unwrap(),
            row(1).checkpoint
        );
    }
}
pub(crate) mod compact {
    use bitcoin::base64::{engine::general_purpose::STANDARD, Engine};
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(bytes: &Vec<u8>, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(bytes))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        STANDARD
            .decode(String::deserialize(deserializer)?)
            .map_err(serde::de::Error::custom)
    }
}
