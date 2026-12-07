//! Formation snapshots plus an independent protected final-decision fence.
use super::{Ledger, LedgerError};
use crate::table::negotiation::{session::StoredSnapshot, Id, Wire};
use rusqlite::OptionalExtension;
#[path = "negotiation_delivery.rs"]
mod delivery;
pub(crate) use delivery::TransferRecord;
pub(crate) use delivery::SCHEMA;
pub(crate) use delivery::{
    GrantState, Observation as GrantObservation, PendingCarrier, RecoveryRow, RouteGrant,
};

#[derive(Default)]
pub(crate) struct DeliveryCommit<'a> {
    pub pending: Option<&'a [PendingCarrier]>,
    pub recovery: &'a [RecoveryRow],
    pub imported: Option<(Id, Id)>,
}

impl Ledger {
    pub(crate) fn has_negotiation_decision(&self) -> Result<bool, LedgerError> {
        self.with_journal_index(|index| {
            Ok(!index.negotiation.is_empty()
                || !index.negotiation_handoffs.is_empty()
                || !index.frost_formation.stages.is_empty())
        })
    }
    pub(crate) fn negotiation_handoff(
        &self,
        setup: Id,
        seat: u8,
    ) -> Result<Option<Id>, LedgerError> {
        self.with_journal_index(|i| {
            if i.negotiation_handoffs.keys().any(|k| *k != (setup, seat)) {
                return Err(LedgerError::ContextMismatch);
            }
            Ok(i.negotiation_handoffs.get(&(setup, seat)).copied())
        })
    }
    pub(crate) fn fence_negotiation_handoff(
        &mut self,
        setup: Id,
        seat: u8,
        target: Id,
    ) -> Result<(), LedgerError> {
        self.check_durable()?;
        if let Some(old) = self.negotiation_handoff(setup, seat)? {
            return if old == target {
                Ok(())
            } else {
                Err(LedgerError::ContextMismatch)
            };
        }
        let record = crate::store::proposal_journal::Record::NegotiationHandoff {
            setup,
            seat,
            target,
        };
        self.append_journal_payload(&record.encode().ok_or(LedgerError::Capacity)?)?;
        Ok(())
    }
    #[allow(clippy::type_complexity)]
    pub(crate) fn negotiation_snapshot(
        &self,
    ) -> Result<Option<(Id, u8, u64, Vec<u8>)>, LedgerError> {
        self.ensure_usable()?;
        // Every commit writes both rows. An empty join means a fresh wallet.
        // An orphan on either side has a NULL required column and fails to load.
        let saved = self
            .store
            .connection
            .query_row(
                "SELECT n.setup, n.seat, n.revision, e.snapshot, n.snapshot
             FROM negotiation_state n FULL JOIN negotiation_evidence e USING (id)",
                [],
                |row| {
                    let snapshot = StoredSnapshot {
                        evidence: row.get(3)?,
                        schedule: row.get(4)?,
                    };
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?, snapshot))
                },
            )
            .optional()?;
        saved
            .map(|(setup, seat, revision, snapshot)| {
                let bytes = snapshot
                    .complete()
                    .map_err(|_| LedgerError::ContextMismatch)?;
                Ok((setup, seat, revision, bytes))
            })
            .transpose()
    }
    fn negotiation_header(&self) -> Result<Option<(Id, u8, u64)>, LedgerError> {
        self.store
            .connection
            .query_row(
                "SELECT setup,seat,revision FROM negotiation_state WHERE id=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|_| LedgerError::Io)
    }
    pub(crate) fn negotiation_decision(
        &self,
        setup: Id,
        seat: u8,
    ) -> Result<Option<Vec<u8>>, LedgerError> {
        let legacy = self.with_journal_index(|index| {
            if index.negotiation.keys().any(|key| *key != (setup, seat)) {
                return Err(LedgerError::ContextMismatch);
            }
            Ok(index.negotiation.get(&(setup, seat)).cloned())
        })?;
        let frost =
            self.frost_formation_load(setup, seat, crate::store::frost_formation::FINAL_APPROVAL)?;
        if legacy.is_some() && frost.is_some() {
            return Err(LedgerError::ContextMismatch);
        }
        Ok(legacy.or(frost))
    }
    /// The original decision reaches neither the caller nor transport until both
    /// its protected journal frame and the snapshot/outbox transaction are durable.
    pub(crate) fn commit_negotiation(
        &mut self,
        setup: Id,
        seat: u8,
        revision: u64,
        snapshot: &StoredSnapshot,
        decision: Option<&Wire>,
    ) -> Result<(), LedgerError> {
        self.commit_negotiation_with_delivery(
            setup,
            seat,
            revision,
            snapshot,
            decision,
            DeliveryCommit::default(),
        )
    }
    pub(crate) fn commit_negotiation_with_delivery(
        &mut self,
        setup: Id,
        seat: u8,
        revision: u64,
        snapshot: &StoredSnapshot,
        decision: Option<&Wire>,
        delivery: DeliveryCommit<'_>,
    ) -> Result<(), LedgerError> {
        let DeliveryCommit {
            pending,
            recovery,
            imported,
        } = delivery;
        self.check_durable()?;
        if seat >= 20 {
            return Err(LedgerError::Capacity);
        }
        let previous = self.negotiation_header()?;
        match previous {
            Some((s, p, r)) if (s, p, r) == (setup, seat, revision) => {}
            None if revision == 0 => {}
            _ => return Err(LedgerError::ContextMismatch),
        }
        if let Some(decision) = decision {
            if let Some((own_seat, _)) = decision.frost_final_approval() {
                if own_seat != seat
                    || decision.seat() != Some(seat)
                    || !matches!(decision,Wire::Frost{core,..} if core.setup==setup)
                {
                    return Err(LedgerError::ContextMismatch);
                }
                if self
                    .negotiation_decision(setup, seat)?
                    .is_some_and(|old| old != decision.encode())
                {
                    return Err(LedgerError::ContextMismatch);
                }
                self.frost_formation_save(
                    setup,
                    seat,
                    crate::store::frost_formation::FINAL_APPROVAL,
                    &decision.encode(),
                )?;
            }
            let key = match decision {
                Wire::Approval { setup, seat, .. } => (*setup, *seat),
                Wire::Reject { authority, .. } => (authority.setup, authority.seat),
                Wire::Frost { core, .. } if decision.frost_final_approval().is_some() => {
                    (core.setup, core.seat)
                }
                _ => return Err(LedgerError::ContextMismatch),
            };
            if key != (setup, seat) {
                return Err(LedgerError::ContextMismatch);
            }
            let bytes = decision.encode();
            match self.negotiation_decision(setup, seat)? {
                Some(old) if old != bytes => return Err(LedgerError::ContextMismatch),
                Some(_) => {}
                None => {
                    let record = crate::store::proposal_journal::Record::Negotiation(bytes);
                    self.append_journal_payload(&record.encode().ok_or(LedgerError::Capacity)?)?;
                }
            }
        }
        let sequence = self.log_length()?;
        let next_revision = revision.checked_add(1).ok_or(LedgerError::Capacity)?;
        let result = self.transaction(|tx| {
            if revision == 0 {
                tx.execute("INSERT INTO negotiation_state(id,setup,seat,revision,snapshot) VALUES(1,?1,?2,?3,?4)",
                    rusqlite::params![setup.as_slice(), seat, next_revision, snapshot.schedule])?;
            } else {
                let changed = tx.execute("UPDATE negotiation_state SET revision=?1,snapshot=?2
                    WHERE id=1 AND setup=?3 AND seat=?4 AND revision=?5",
                    rusqlite::params![next_revision, snapshot.schedule, setup.as_slice(), seat, revision])?;
                if changed != 1 { return Err(LedgerError::ContextMismatch); }
            }
            tx.execute("INSERT INTO negotiation_evidence(id,snapshot) VALUES(1,?1)
                ON CONFLICT(id) DO UPDATE SET snapshot=excluded.snapshot WHERE snapshot<>excluded.snapshot",
                [&snapshot.evidence])?;
            if let Some(pending) = pending {
                delivery::commit_pending(tx, setup, self.history_identity(), next_revision, pending)?;
            }
            if recovery.iter().any(|row| row.setup != setup) { return Err(LedgerError::ContextMismatch); }
            delivery::commit_recovery(tx, recovery)?;
            if let Some((transfer, digest)) = imported {
                let old: Option<(Vec<u8>,Vec<u8>)> = tx.query_row("SELECT transfer,digest FROM negotiation_transfer_import WHERE id=1",[],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
                if old.as_ref().is_some_and(|(id, saved)| id != &transfer || saved != &digest) { return Err(LedgerError::ContextMismatch); }
                tx.execute("INSERT OR IGNORE INTO negotiation_transfer_import(id,transfer,digest) VALUES(1,?1,?2)",rusqlite::params![transfer.as_slice(),digest.as_slice()])?;
            }
            self.record_log_length(tx,sequence)
        });
        if result.is_err() {
            self.require_reopen();
            return Err(LedgerError::ReopenRequired);
        }
        Ok(())
    }
}

impl Ledger {
    pub(crate) fn history_identity(&self) -> Id {
        self.store.install
    }

    /// One application registry prevents duplicate wallet owners for an identical
    /// descriptor policy, even when a new setup uses different authentication keys.
    pub(crate) fn claim_wallet_policy(
        &mut self,
        policy: Id,
        wallet: Id,
        history: Id,
    ) -> Result<(Id, Id), LedgerError> {
        self.check_durable()?;
        let owner = self.with_journal_index(|i| Ok(i.wallet_policies.get(&policy).copied()))?;
        if let Some(owner) = owner {
            return Ok(owner);
        }
        let claim = crate::store::proposal_journal::Record::WalletPolicy {
            policy,
            wallet,
            history,
        };
        self.append_journal_payload(&claim.encode().ok_or(LedgerError::Capacity)?)?;
        Ok((wallet, history))
    }
}
