//! Durable scheduling behind Ledger's single transaction/barrier boundary.
use super::*;
use crate::socket::outbox::{MaintenanceSend, PublicationPurpose};
use crate::table::republication::{
    self as policy, Credits, MaintenanceOutcome, MaintenanceReceipt, MaintenanceSnapshot,
};

pub(crate) struct MaintenanceView {
    pub credits: Credits,
    pub generated: u64,
    pub last_mint: Option<u64>,
    pub pending: usize,
    pub expired: Vec<[u8; 32]>,
    pub next_expiry: Option<u64>,
    pub next_due: Option<u64>,
    pub artifact: Option<RetainedArtifact>,
    pub last_send: ([u8; 32], u8),
}

pub(crate) struct NewGeneration<'a> {
    pub artifact: &'a RetainedArtifact,
    pub row: OutboxRow<'a>,
    pub relay_count: u8,
}

/// One maintenance ordering per drive: retirement, exact bytes, schedule and
/// credits are inseparable. Send grants themselves are deliberately ephemeral.
pub(crate) struct MaintenanceBatch<'a> {
    pub now: u64,
    pub expired: &'a [[u8; 32]],
    pub new: Option<NewGeneration<'a>>,
    pub sends: &'a [MaintenanceSend],
}

impl Ledger {
    pub(crate) fn set_maintenance_context(&mut self, publisher: [u8; 32], now: u64) {
        self.refresh_publisher = publisher;
        self.refresh_now = now;
    }

    pub(crate) fn publication_purpose(&self, id: &[u8]) -> Result<PublicationPurpose, LedgerError> {
        Ok(self.store.connection.query_row(
            "SELECT generation,logical_id,expires_at FROM maintenance_generations WHERE event_id=?1 AND outcome='pending'",
            [id], |row| super::proposal_delivery::read_purpose(row, 0),
        ).optional()?.unwrap_or(PublicationPurpose::Original))
    }

    #[cfg(test)]
    pub(crate) fn maintenance_view(&self, now: u64) -> Result<MaintenanceView, LedgerError> {
        self.maintenance_view_for(now, 255)
    }

    pub(crate) fn maintenance_view_for(
        &self,
        now: u64,
        usable: u8,
    ) -> Result<MaintenanceView, LedgerError> {
        self.ensure_usable()?;
        let (credits,generated,last_mint,last_first_author,last_recurring_author) = self.store.connection.query_row(
            "SELECT credit_at,generation_credit,byte_credit,generated,last_mint,last_first_author,last_recurring_author FROM maintenance_meta WHERE singleton=1", [],
            |r| Ok((Credits {at:r.get(0)?,generations:r.get(1)?,bytes:r.get(2)?},r.get::<_,u64>(3)?,r.get::<_,Option<u64>>(4)?,r.get::<_,Vec<u8>>(5)?,r.get::<_,Vec<u8>>(6)?))
        )?;
        let (pending,next_expiry) = self.store.connection.query_row(
            "SELECT count(*),min(expires_at) FROM maintenance_generations WHERE outcome='pending'",[],
            |r| Ok((r.get::<_,usize>(0)?,r.get::<_,Option<u64>>(1)?))
        )?;
        let mut statement=self.store.connection.prepare("SELECT event_id FROM maintenance_generations WHERE outcome='pending' AND expires_at<=?1 ORDER BY generation LIMIT 8")?;
        let expired = statement
            .query_map([now], |r| r.get::<_, Vec<u8>>(0))?
            .map(|r| {
                r.map_err(|_| LedgerError::Io)?
                    .try_into()
                    .map_err(|_| LedgerError::Io)
            })
            .collect::<Result<Vec<_>, _>>()?;
        // Compute the first usable target for each artifact without loading
        // the archive. Blocked targets are absent; retryable gates postpone it.
        let eligibility = "WITH targets(relay) AS (VALUES(0),(1),(2),(3),(4),(5),(6),(7)),
            eligible AS (SELECT a.logical_id,min(max(a.next_refresh_at,coalesce(g.deadline,0),coalesce(t.deadline,0))) AS due
            FROM retained_artifacts a JOIN proposal_state s ON s.txid=a.txid CROSS JOIN targets r
            LEFT JOIN maintenance_relay_gates g ON g.logical_id=a.logical_id AND g.relay=r.relay
            LEFT JOIN maintenance_target_gates t ON t.relay=r.relay
            WHERE s.chain_own_present=0 AND s.chain_confirmed_conflict=0 AND s.discarded=0 AND s.local_stopped=0 AND s.is_transaction=1 AND (s.closed_declines=0 OR EXISTS(SELECT 1 FROM proposal_control_artifacts c WHERE c.logical_id=a.logical_id)) AND NOT EXISTS(SELECT 1 FROM proposal_control_artifacts c WHERE c.logical_id=a.logical_id AND c.semantic_revision<s.control_generation) AND (?5 & (1 << r.relay))<>0 AND coalesce(g.state,'pending')<>'blocked' AND coalesce(t.state,'pending')<>'blocked'
            AND NOT EXISTS(SELECT 1 FROM maintenance_generations p WHERE p.logical_id=a.logical_id AND p.outcome='pending' AND p.expires_at>?1)
            GROUP BY a.logical_id) ";
        let next_due = self
            .store
            .connection
            .prepare_cached(&format!("{eligibility} SELECT min(due) FROM eligible"))?
            .query_row(rusqlite::params![now, 0, 0, 0, usable], |r| r.get(0))?;
        // Every fourth available generation serves recurring history. An empty
        // class lends its slot. Within it, rotate authenticated original authors.
        let recurring = generated % 4 == 3;
        // Retain only the compiled plans in the connection's bounded cache.
        // Every call executes against current rows and binds all current inputs.
        let artifact=self.store.connection.prepare_cached(
            &format!("{eligibility} SELECT a.logical_id,a.author,a.seal_json,a.txid FROM retained_artifacts a JOIN eligible e ON e.logical_id=a.logical_id
             WHERE e.due<=?1
             ORDER BY CASE WHEN (a.refreshes>0)=?2 THEN 0 ELSE 1 END,
                CASE WHEN a.author>CASE WHEN a.refreshes>0 THEN ?4 ELSE ?3 END THEN 0 ELSE 1 END,a.author,a.next_refresh_at,a.logical_id LIMIT 1"),
        )?.query_row(
            rusqlite::params![now,recurring,last_first_author,last_recurring_author,usable],
            |r|Ok((r.get::<_,Vec<u8>>(0)?,r.get::<_,Vec<u8>>(1)?,r.get::<_,Vec<u8>>(2)?,r.get::<_,Vec<u8>>(3)?))
        ).optional()?.map(|(id, author, seal_json, txid)| -> Result<_, LedgerError> {
            Ok(RetainedArtifact {
                logical_id: id.try_into().map_err(|_| LedgerError::Io)?,
                author: XOnlyPublicKey::from_slice(&author).map_err(|_| LedgerError::Io)?,
                seal_json,
                txid: Txid::from_slice(&txid).map_err(|_| LedgerError::Io)?,
            })
        }).transpose()?;
        let last_send = self
            .store
            .connection
            .query_row(
                "SELECT last_send_event,last_send_relay FROM maintenance_meta WHERE singleton=1",
                [],
                |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, u8>(1)?)),
            )?;
        let last_send = (
            last_send.0.try_into().map_err(|_| LedgerError::Io)?,
            last_send.1,
        );
        Ok(MaintenanceView {
            last_send,
            credits: credits.refill(now),
            generated,
            last_mint,
            pending,
            expired,
            next_expiry,
            next_due,
            artifact,
        })
    }

    /// Admission for a new optional refresh envelope only. A refusal here
    /// performs no write and does not prevent existing sends or expiry cleanup.
    /// Commit repeats this check before its own transaction boundary.
    pub(crate) fn preflight_maintenance_generation(
        &self,
        event_bytes: usize,
    ) -> Result<(), LedgerError> {
        self.preflight_optional_sql(event_bytes as u64 + 8192)
    }

    pub(crate) fn commit_maintenance(
        &mut self,
        batch: MaintenanceBatch<'_>,
    ) -> Result<u64, LedgerError> {
        self.check_durable()?;
        let view = self.maintenance_view_for(batch.now, 255)?;
        let new_policy = if let Some(new) = &batch.new {
            self.preflight_maintenance_generation(new.row.event_json.len())?;
            let control: bool = self
                .store
                .connection
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM proposal_control_artifacts WHERE logical_id=?1)",
                    [new.artifact.logical_id.as_slice()],
                    |row| row.get(0),
                )?;
            let state = self
                .proposal_lifecycle(&new.artifact.txid)?
                .ok_or(LedgerError::ProposalIneligible)?;
            let superseded:bool = self.store.connection.query_row("SELECT EXISTS(SELECT 1 FROM proposal_control_artifacts c JOIN proposal_state s ON s.txid=c.txid WHERE c.logical_id=?1 AND c.semantic_revision<s.control_generation)",[new.artifact.logical_id.as_slice()],|row|row.get(0))?;
            if superseded || !state.permits_publication(control) {
                return Err(LedgerError::ProposalClosed);
            }
            Some(control)
        } else {
            None
        };
        for send in batch.sends {
            // This method sends table-plane maintenance only. A pruned or
            // otherwise unknown event must not inherit formation's permissive
            // `None` policy, even if a stale courier still holds its ID.
            let allowed = self
                .proposal_publication_policy(&send.event_id)?
                .is_some_and(|allowed| allowed);
            if !allowed || self.owed_proposal(&send.event_id)?.is_none() {
                return Err(LedgerError::ProposalClosed);
            }
        }
        let mut credits = view.credits;
        let initial_bytes = batch.new.as_ref().map_or(0, |new| {
            (crate::socket::grammar::build_event(new.row.event_json).len() as u64)
                * u64::from(new.relay_count)
        });
        let retry_bytes = batch.sends.iter().try_fold(0u64, |n, send| {
            n.checked_add(send.encoded_bytes as u64)
                .ok_or(LedgerError::Capacity)
        })?;
        let cost = initial_bytes
            .checked_add(retry_bytes)
            .and_then(|n| n.checked_mul(policy::BYTE_SCALE))
            .ok_or(LedgerError::Capacity)?;
        if cost > credits.bytes
            || batch.new.is_some()
                && (credits.generations < policy::GENERATION_COST
                    || view.last_mint.is_some_and(|at| batch.now <= at))
        {
            return Err(LedgerError::Capacity);
        }
        credits.bytes -= cost;
        let generation = view
            .generated
            .checked_add(u64::from(batch.new.is_some()))
            .ok_or(LedgerError::Capacity)?;
        if batch.new.is_some() {
            credits.generations -= policy::GENERATION_COST;
        }
        self.transaction(|tx| {
            for id in batch.expired {
                let count=tx.execute("UPDATE maintenance_generations SET outcome='expired',completed_at=?2 WHERE event_id=?1 AND outcome='pending' AND expires_at<=?2",rusqlite::params![id.as_slice(),batch.now])?;
                if count!=1 { return Err(LedgerError::ContextMismatch); }
                tx.execute("DELETE FROM outbox WHERE event_id=?1",[id.as_slice()])?;
                tx.execute("UPDATE maintenance_meta SET expired=expired+1 WHERE singleton=1",[])?;
            }
            if let Some(new)=&batch.new {
                let count:usize=tx.query_row("SELECT count(*) FROM maintenance_generations WHERE outcome='pending'",[],|r|r.get(0))?;
                if count>=policy::MAX_PENDING || !(1..=8).contains(&new.relay_count) || new.row.event_json.len()>65536 { return Err(LedgerError::Capacity); }
                let changed=tx.execute("UPDATE retained_artifacts SET next_refresh_at=?2,refreshes=refreshes+1 WHERE logical_id=?1 AND next_refresh_at<=?3",
                    rusqlite::params![new.artifact.logical_id.as_slice(),batch.now.saturating_add(policy::delay(&self.refresh_publisher,&new.artifact.logical_id,true)),batch.now])?;
                if changed!=1 { return Err(LedgerError::ContextMismatch); }
                tx.execute("INSERT INTO maintenance_generations(generation,logical_id,event_id,enqueued_at,expires_at,relay_count,outcome) VALUES(?1,?2,?3,?4,?5,?6,'pending')",
                    rusqlite::params![generation,new.artifact.logical_id.as_slice(),new.row.event_id.as_slice(),batch.now,batch.now.saturating_add(policy::LIFETIME),new.relay_count])?;
                tx.execute("INSERT INTO outbox(event_id,txid,event_json,relay_list_hash,size_class,created_at) VALUES(?1,?2,?3,?4,?5,?6)",rusqlite::params![new.row.event_id.as_slice(),new.artifact.txid.to_raw_hash().to_byte_array().as_slice(),new.row.event_json,new.row.relay_list_hash.as_slice(),new.row.size_class,new.row.created_at])?;
                tx.execute("INSERT INTO proposal_publications(event_id,txid,is_control) VALUES(?1,?2,?3)",rusqlite::params![new.row.event_id.as_slice(),new.artifact.txid.to_byte_array().as_slice(),new_policy.ok_or(LedgerError::ContextMismatch)?])?;
                // New IDs inherit artifact-specific refusal and throttling.
                tx.execute("INSERT INTO outbox_attempts(event_id,relay,state,deadline,failures,reason) SELECT ?1,relay,state,deadline,failures,reason FROM maintenance_relay_gates WHERE logical_id=?2",
                    rusqlite::params![new.row.event_id.as_slice(),new.artifact.logical_id.as_slice()])?;
                tx.execute("INSERT INTO outbox_attempts(event_id,relay,state,deadline,failures,reason)
                    SELECT ?1,relay,state,deadline,failures,reason FROM maintenance_target_gates WHERE true
                    ON CONFLICT(event_id,relay) DO UPDATE SET
                        state=CASE WHEN outbox_attempts.state='blocked' THEN 'blocked' ELSE excluded.state END,
                        deadline=max(outbox_attempts.deadline,excluded.deadline),failures=max(outbox_attempts.failures,excluded.failures),
                        reason=CASE WHEN outbox_attempts.state='blocked' THEN outbox_attempts.reason ELSE excluded.reason END",
                    [new.row.event_id.as_slice()])?;
                tx.execute("UPDATE maintenance_meta SET generated=?1,last_mint=?2,
                    last_first_author=CASE WHEN (SELECT refreshes FROM retained_artifacts WHERE logical_id=?4)=1 THEN ?3 ELSE last_first_author END,
                    last_recurring_author=CASE WHEN (SELECT refreshes FROM retained_artifacts WHERE logical_id=?4)>1 THEN ?3 ELSE last_recurring_author END WHERE singleton=1",rusqlite::params![generation,batch.now,new.artifact.author.serialize().as_slice(),new.artifact.logical_id.as_slice()])?;
            }
            tx.execute("UPDATE maintenance_meta SET credit_at=?1,generation_credit=?2,byte_credit=?3 WHERE singleton=1",rusqlite::params![credits.at,credits.generations,credits.bytes])?;
            if let Some(last)=batch.sends.last() {
                tx.execute("UPDATE maintenance_meta SET last_send_event=?1,last_send_relay=?2 WHERE singleton=1",rusqlite::params![last.event_id.as_slice(),last.relay])?;
            }
            Self::prune_maintenance_receipts(tx)?;
            Ok(generation)
        })
    }

    pub(super) fn commit_maintenance_outcomes(
        &self,
        tx: &rusqlite::Transaction<'_>,
        acknowledged: &[([u8; 32], u8)],
        published: &[[u8; 32]],
        updates: &[PublicationUpdate],
    ) -> Result<(), LedgerError> {
        for (id, mask) in acknowledged {
            tx.execute("UPDATE maintenance_generations SET acknowledged_mask=acknowledged_mask | ?2 WHERE event_id=?1 AND outcome='pending'",rusqlite::params![id.as_slice(),mask])?;
        }
        // Success clears expired transient relay throttles first. Any refusal
        // in this same batch then wins independently of event-ID ordering.
        for update in updates {
            if matches!(update.state, PublicationState::Acknowledged) {
                tx.execute("DELETE FROM maintenance_target_gates WHERE relay=?2 AND state='pending' AND deadline<=?3 AND EXISTS(SELECT 1 FROM maintenance_generations WHERE event_id=?1)",rusqlite::params![update.event_id.as_slice(),update.relay,self.refresh_now])?;
            }
        }
        for update in updates {
            let gate = match update.state {
                PublicationState::Pending {
                    not_before,
                    failures,
                    reason,
                } if failures > 0 => Some(("pending", not_before, failures, reason)),
                PublicationState::Blocked { reason } => Some(("blocked", 0, 0, Some(reason))),
                PublicationState::Acknowledged => {
                    tx.execute("DELETE FROM maintenance_relay_gates WHERE relay=?2 AND logical_id IN(SELECT logical_id FROM maintenance_generations WHERE event_id=?1)",rusqlite::params![update.event_id.as_slice(),update.relay])?;
                    None
                }
                _ => None,
            };
            if let Some((state, deadline, failures, reason)) = gate {
                if reason.is_some_and(|r| {
                    matches!(
                        r,
                        Rejection::RateLimited
                            | Rejection::Restricted
                            | Rejection::Blocked
                            | Rejection::Transient
                            | Rejection::AuthRequired
                    )
                }) {
                    tx.execute("INSERT INTO maintenance_target_gates(relay,state,deadline,failures,reason)
                        SELECT ?2,?3,?4,?5,?6 WHERE EXISTS(SELECT 1 FROM maintenance_generations WHERE event_id=?1 AND outcome='pending')
                        ON CONFLICT(relay) DO UPDATE SET state=CASE WHEN maintenance_target_gates.state='blocked' THEN 'blocked' ELSE ?3 END,
                        deadline=max(maintenance_target_gates.deadline,?4),failures=max(maintenance_target_gates.failures,?5),
                        reason=CASE WHEN maintenance_target_gates.state='blocked' THEN maintenance_target_gates.reason ELSE ?6 END",
                        rusqlite::params![update.event_id.as_slice(),update.relay,state,deadline,failures,reason.map(Rejection::code)])?;
                }
                tx.execute("INSERT INTO maintenance_relay_gates(logical_id,relay,state,deadline,failures,reason)
                    SELECT logical_id,?2,?3,?4,?5,?6 FROM maintenance_generations WHERE event_id=?1 AND outcome='pending'
                    ON CONFLICT(logical_id,relay) DO UPDATE SET state=?3,deadline=?4,failures=?5,reason=?6",
                    rusqlite::params![update.event_id.as_slice(),update.relay,state,deadline,failures,reason.map(Rejection::code)])?;
            }
        }
        for id in published {
            let changed=tx.execute("UPDATE maintenance_generations SET outcome='acknowledged',completed_at=max(enqueued_at,?2) WHERE event_id=?1 AND outcome='pending' AND acknowledged_mask=(1 << relay_count)-1",rusqlite::params![id.as_slice(),self.refresh_now])?;
            if changed > 0 {
                tx.execute("UPDATE proposal_declines SET observed_on_relay=1 WHERE local=1 AND txid IN(SELECT c.txid FROM maintenance_generations g JOIN proposal_control_artifacts c ON c.logical_id=g.logical_id WHERE g.event_id=?1 AND c.local_decline_present=1)",[id.as_slice()])?;
                tx.execute(
                    "UPDATE maintenance_meta SET acknowledged=acknowledged+1 WHERE singleton=1",
                    [],
                )?;
            }
        }
        Self::prune_maintenance_receipts(tx)
    }

    fn prune_maintenance_receipts(tx: &rusqlite::Transaction<'_>) -> Result<(), LedgerError> {
        tx.execute("DELETE FROM maintenance_generations WHERE outcome<>'pending' AND generation NOT IN(SELECT generation FROM maintenance_generations WHERE outcome<>'pending' ORDER BY generation DESC LIMIT 16)",[])?;
        // A terminal generation needs neither a send gate nor a permanent
        // publication classifier after its last receipt leaves the bounded
        // window. Keep rows named by any exact outbox or delivery obligation.
        // A late ACK for an absent ID is ignored by the normal update path.
        tx.execute(
            "DELETE FROM proposal_publications AS p
             WHERE NOT EXISTS(SELECT 1 FROM outbox o WHERE o.event_id=p.event_id)
               AND NOT EXISTS(SELECT 1 FROM maintenance_generations g WHERE g.event_id=p.event_id)
               AND NOT EXISTS(SELECT 1 FROM proposal_decline_delivery d WHERE d.event_id=p.event_id)
               AND NOT EXISTS(SELECT 1 FROM musig2_delivery d WHERE d.event=p.event_id)",
            [],
        )?;
        Ok(())
    }

    pub(crate) fn maintenance_gates(&self) -> Result<Vec<(u8, PublicationState)>, LedgerError> {
        let mut statement=self.store.connection.prepare("SELECT relay,state,deadline,failures,reason FROM maintenance_target_gates ORDER BY relay")?;
        let rows = statement
            .query_map([], |r| {
                Ok((
                    r.get::<_, u8>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, u64>(2)?,
                    r.get::<_, u32>(3)?,
                    r.get::<_, Option<String>>(4)?,
                ))
            })?;
        rows.map(|r| {
            let (relay, state, deadline, failures, reason) = r.map_err(|_| LedgerError::Io)?;
            let reason = reason
                .as_deref()
                .map(|r| Rejection::from_code(r).ok_or(LedgerError::Io))
                .transpose()?;
            Ok((
                relay,
                match state.as_str() {
                    "pending" => PublicationState::Pending {
                        not_before: deadline,
                        failures,
                        reason,
                    },
                    "blocked" => PublicationState::Blocked {
                        reason: reason.ok_or(LedgerError::Io)?,
                    },
                    _ => return Err(LedgerError::Io),
                },
            ))
        })
        .collect()
    }

    pub(crate) fn maintenance_snapshot(
        &self,
        now: u64,
    ) -> Result<MaintenanceSnapshot, LedgerError> {
        let view = self.maintenance_view_for(now, 255)?;
        let (retained,acknowledged,expired)=self.store.connection.query_row("SELECT (SELECT count(*) FROM retained_artifacts),acknowledged,expired FROM maintenance_meta WHERE singleton=1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
        let mut statement=self.store.connection.prepare("SELECT g.generation,g.logical_id,a.author,a.txid,g.event_id,g.enqueued_at,g.relay_count,g.acknowledged_mask,g.outcome,g.completed_at FROM maintenance_generations g JOIN retained_artifacts a USING(logical_id) ORDER BY g.generation DESC LIMIT 16")?;
        let rows = statement
            .query_map([], |r| {
                Ok((
                    r.get::<_, u64>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, Vec<u8>>(4)?,
                    r.get::<_, u64>(5)?,
                    r.get::<_, u8>(6)?,
                    r.get::<_, u8>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, Option<u64>>(9)?,
                ))
            })?;
        let receipts = rows
            .map(|r| {
                let (
                    generation,
                    id,
                    author,
                    txid,
                    event,
                    enqueued_at,
                    relay_count,
                    acknowledged_mask,
                    outcome,
                    completed_at,
                ) = r.map_err(|_| LedgerError::Io)?;
                Ok(MaintenanceReceipt {
                    generation,
                    logical_id: id.try_into().map_err(|_| LedgerError::Io)?,
                    author: XOnlyPublicKey::from_slice(&author).map_err(|_| LedgerError::Io)?,
                    txid: Txid::from_slice(&txid).map_err(|_| LedgerError::Io)?,
                    event_id: event.try_into().map_err(|_| LedgerError::Io)?,
                    enqueued_at,
                    relay_count,
                    acknowledged_mask,
                    completed_at,
                    outcome: match outcome.as_str() {
                        "pending" => MaintenanceOutcome::Pending,
                        "acknowledged" => MaintenanceOutcome::Acknowledged,
                        "expired" => MaintenanceOutcome::Expired,
                        _ => return Err(LedgerError::Io),
                    },
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(MaintenanceSnapshot {
            policy_id: policy::POLICY_ID,
            retained,
            pending_generations: view.pending,
            next_action_at: None,
            generated: view.generated,
            acknowledged,
            expired,
            receipts,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
    struct Random;
    impl Entropy for Random {
        fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
            for (i, b) in bytes.iter_mut().enumerate() {
                *b = (i as u8).wrapping_add(7);
            }
            Some(())
        }
    }
    fn fixture(label: &str) -> (StoreLayout, Ledger) {
        let root =
            std::env::temp_dir().join(format!("mdk-maintenance-{label}-{}", std::process::id()));
        let _ = crate::os::fs::remove_dir_all(&root);
        crate::os::fs::create_dir_all(&root).unwrap();
        let layout = StoreLayout::beside(&root, "table");
        let mut ledger = Ledger::open(&layout, &mut Random).unwrap();
        ledger.set_maintenance_context([9; 32], 1000);
        (layout, ledger)
    }
    /// A real unsigned transaction with lock time 0.
    fn fixture_psbt(seed: u8) -> Vec<u8> {
        let tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint::new(Txid::from_slice(&[seed; 32]).unwrap(), 0),
                ..Default::default()
            }],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(1_000),
                script_pubkey: bitcoin::ScriptBuf::new(),
            }],
        };
        bitcoin::Psbt::from_unsigned_tx(tx).unwrap().serialize()
    }
    fn artifact(ledger: &mut Ledger, seed: u8, author: u8, at: u64) -> RetainedArtifact {
        let artifact = RetainedArtifact {
            logical_id: [seed; 32],
            author: Keypair::from_secret_key(
                &Secp256k1::new(),
                &SecretKey::from_slice(&[author; 32]).unwrap(),
            )
            .x_only_public_key()
            .0,
            seal_json: b"retained original seal".to_vec(),
            txid: Txid::from_slice(&[seed; 32]).unwrap(),
        };
        let header = Header {
            txid: artifact.txid,
            memo: "invoice".into(),
            proposer_slot: author,
            replaces: None,
        };
        ledger.set_maintenance_context([9; 32], at);
        ledger
            .commit_inbound(CommitBatch {
                sighted: &[Sighting {
                    header: &header,
                    psbt: &fixture_psbt(seed),
                    signing_complete: true,
                }],
                artifacts: std::slice::from_ref(&artifact),
                ..Default::default()
            })
            .unwrap();
        if ledger
            .proposal_lifecycle(&header.txid)
            .unwrap()
            .unwrap()
            .origin
            .is_none()
        {
            ledger.select_proposal_policy([7; 32]).unwrap();
            ledger
                .pin_proposal_origin(
                    &header.txid,
                    &crate::store::proposals::OriginTerms {
                        proof: vec![2; 166],
                        terms_id: crate::table::proposal_lifecycle::payment_identity(
                            [7; 32],
                            header.txid,
                        ),
                        header_digest: crate::table::proposal_lifecycle::payment_identity(
                            [7; 32],
                            header.txid,
                        ),
                    },
                )
                .unwrap();
        }
        artifact
    }
    fn enqueue(
        ledger: &mut Ledger,
        artifact: &RetainedArtifact,
        id: u8,
        now: u64,
        relays: u8,
    ) -> Result<u64, LedgerError> {
        ledger.commit_maintenance(MaintenanceBatch {
            now,
            expired: &[],
            sends: &[],
            new: Some(NewGeneration {
                artifact,
                row: OutboxRow {
                    event_id: &[id; 32],
                    event_json: b"{}",
                    created_at: now - 60,
                    size_class: 2,
                    relay_list_hash: &[4; 32],
                },
                relay_count: relays,
            }),
        })
    }
    fn due(ledger: &Ledger, id: &[u8; 32]) -> u64 {
        ledger
            .connection()
            .query_row(
                "SELECT next_refresh_at FROM retained_artifacts WHERE logical_id=?1",
                [id.as_slice()],
                |r| r.get(0),
            )
            .unwrap()
    }

    #[test]
    fn unknown_table_send_is_refused_before_spending_credits() {
        let (layout, mut ledger) = fixture("unknown-send");
        let result = ledger.commit_maintenance(MaintenanceBatch {
            now: 1000,
            expired: &[],
            new: None,
            sends: &[MaintenanceSend {
                event_id: [42; 32],
                relay: 0,
                encoded_bytes: 100,
                first_attempt: true,
                usable: true,
            }],
        });
        assert!(matches!(result, Err(LedgerError::ProposalClosed)));
        drop(ledger);
        let _ = crate::os::fs::remove_dir_all(layout.database.parent().unwrap());
    }

    #[test]
    fn terminal_publication_bookkeeping_is_pruned_only_without_references() {
        let (layout, ledger) = fixture("publication-prune");
        let connection = ledger.connection();
        for id in [11_u8, 12, 13] {
            connection
                .execute(
                    "INSERT INTO proposal_publications(event_id,txid,is_control) VALUES(?1,?2,0)",
                    rusqlite::params![[id; 32].as_slice(), [7_u8; 32].as_slice()],
                )
                .unwrap();
        }
        connection
            .execute(
                "INSERT INTO proposal_decline_delivery(txid,slot,event_id) VALUES(?1,0,?2)",
                rusqlite::params![[7_u8; 32].as_slice(), [12_u8; 32].as_slice()],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO musig2_delivery(event,logical) VALUES(?1,?2)",
                rusqlite::params![[13_u8; 32].as_slice(), [13_u8; 32].as_slice()],
            )
            .unwrap();
        let transaction = connection.unchecked_transaction().unwrap();
        Ledger::prune_maintenance_receipts(&transaction).unwrap();
        transaction.commit().unwrap();
        let mut statement = connection
            .prepare("SELECT event_id FROM proposal_publications ORDER BY event_id")
            .unwrap();
        let ids = statement
            .query_map([], |row| row.get::<_, Vec<u8>>(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(ids, vec![vec![12; 32], vec![13; 32]]);
        drop(statement);
        drop(ledger);
        let _ = crate::os::fs::remove_dir_all(layout.database.parent().unwrap());
    }

    #[test]
    fn admission_starts_one_schedule_duplicates_do_not_rearm_and_reopen_preserves_it() {
        let (layout, mut ledger) = fixture("admit");
        let a = artifact(&mut ledger, 1, 2, 1000);
        let initial = due(&ledger, &a.logical_id);
        assert!((1060..=1120).contains(&initial));
        artifact(&mut ledger, 1, 2, 5000);
        assert_eq!(due(&ledger, &a.logical_id), initial);
        enqueue(&mut ledger, &a, 9, 5000, 2).unwrap();
        let state = ledger.maintenance_view(5000).unwrap();
        let next = due(&ledger, &a.logical_id);
        drop(ledger);
        let ledger = Ledger::open(&layout, &mut Random).unwrap();
        let restored = ledger.maintenance_view(5000).unwrap();
        assert_eq!(next, due(&ledger, &a.logical_id));
        assert_eq!(state.credits.bytes, restored.credits.bytes);
        assert_eq!(restored.last_mint, Some(5000));
        assert!(matches!(
            ledger.owed().unwrap()[0].purpose,
            PublicationPurpose::Maintenance { generation: 1, .. }
        ));
        assert_eq!(ledger.retained_artifacts(&a.txid).unwrap(), vec![a]);
    }

    #[test]
    fn failed_enqueue_rolls_back_schedule_credits_and_exact_bytes() {
        let (_, mut ledger) = fixture("atomic");
        let a = artifact(&mut ledger, 1, 2, 1000);
        let before = ledger.maintenance_view(2000).unwrap();
        let initial = due(&ledger, &a.logical_id);
        ledger.connection().execute_batch("CREATE TRIGGER fail_maintenance BEFORE INSERT ON outbox BEGIN SELECT RAISE(ABORT,'injected enqueue failure'); END;").unwrap();
        assert!(enqueue(&mut ledger, &a, 9, 2000, 2).is_err());
        assert_eq!(due(&ledger, &a.logical_id), initial);
        assert!(ledger.owed().unwrap().is_empty());
        assert_eq!(
            ledger.maintenance_view(2000).unwrap().credits.bytes,
            before.credits.bytes
        );
        assert_eq!(ledger.maintenance_view(2000).unwrap().generated, 0);
    }

    #[test]
    fn expiry_keeps_original_obligations_and_seals_and_never_fakes_ack() {
        let (_, mut ledger) = fixture("expiry");
        let a = artifact(&mut ledger, 1, 2, 1000);
        ledger
            .enqueue_republication(
                &a.txid,
                OutboxRow {
                    event_id: &[8; 32],
                    event_json: b"original",
                    created_at: 1,
                    size_class: 8,
                    relay_list_hash: &[4; 32],
                },
            )
            .unwrap();
        enqueue(&mut ledger, &a, 9, 2000, 2).unwrap();
        ledger
            .commit_inbound(crate::store::orderings::CommitBatch {
                acknowledged: &[([9; 32], 1)],
                ..Default::default()
            })
            .unwrap();
        let before = ledger.barriers().count();
        ledger
            .commit_maintenance(MaintenanceBatch {
                now: 2900,
                expired: &[[9; 32]],
                new: None,
                sends: &[],
            })
            .unwrap();
        assert_eq!(ledger.barriers().count(), before + 1);
        assert_eq!(ledger.owed().unwrap().len(), 1);
        assert_eq!(ledger.owed().unwrap()[0].event_json, b"original");
        let s = ledger.maintenance_snapshot(2900).unwrap();
        assert_eq!(
            (s.acknowledged, s.expired, s.pending_generations),
            (0, 1, 0)
        );
        assert_eq!(s.receipts[0].acknowledged_mask, 1);
        assert_eq!(s.receipts[0].outcome, MaintenanceOutcome::Expired);
        assert_eq!(ledger.retained_artifacts(&a.txid).unwrap(), vec![a]);
    }

    #[test]
    fn initial_fanout_and_each_retry_are_charged_even_across_reopen() {
        let (layout, mut ledger) = fixture("bytes");
        let a = artifact(&mut ledger, 1, 2, 1000);
        enqueue(&mut ledger, &a, 9, 2000, 8).unwrap();
        let initial = (crate::socket::grammar::build_event(b"{}").len() * 8) as u64;
        let send = MaintenanceSend {
            event_id: [9; 32],
            relay: 0,
            encoded_bytes: 65546,
            first_attempt: false,
            usable: true,
        };
        let before = ledger.maintenance_view(2000).unwrap().credits.bytes;
        assert_eq!(
            before,
            (policy::BYTE_CAPACITY - initial) * policy::BYTE_SCALE
        );
        ledger
            .commit_maintenance(MaintenanceBatch {
                now: 2000,
                expired: &[],
                new: None,
                sends: &[send],
            })
            .unwrap();
        drop(ledger);
        let ledger = Ledger::open(&layout, &mut Random).unwrap();
        assert_eq!(
            ledger.maintenance_view(2000).unwrap().credits.bytes,
            before - 65546 * policy::BYTE_SCALE
        );
        let back = ledger.maintenance_view(1900).unwrap();
        assert_eq!(back.credits.at, 2000);
        assert_eq!(back.credits.bytes, before - 65546 * policy::BYTE_SCALE);
        assert_eq!(
            ledger.maintenance_view(100000).unwrap().credits.bytes,
            policy::BYTE_CAPACITY * policy::BYTE_SCALE
        );
    }

    #[test]
    fn generation_bucket_and_same_second_bound_survive_reopen_and_clock_jumps() {
        let (layout, mut ledger) = fixture("generation");
        let artifacts: Vec<_> = (1..=8).map(|n| artifact(&mut ledger, n, 2, 1000)).collect();
        enqueue(&mut ledger, &artifacts[0], 20, 2000, 1).unwrap();
        assert_eq!(
            enqueue(&mut ledger, &artifacts[1], 21, 2000, 1),
            Err(LedgerError::Capacity)
        );
        for (i, a) in artifacts.iter().enumerate().take(4).skip(1) {
            enqueue(&mut ledger, a, 20 + i as u8, 2000 + i as u64, 1).unwrap();
        }
        assert_eq!(
            enqueue(&mut ledger, &artifacts[4], 24, 2004, 1),
            Err(LedgerError::Capacity)
        );
        drop(ledger);
        let mut ledger = Ledger::open(&layout, &mut Random).unwrap();
        assert_eq!(
            enqueue(&mut ledger, &artifacts[4], 24, 1999, 1),
            Err(LedgerError::Capacity)
        );
        enqueue(&mut ledger, &artifacts[4], 24, 2060, 1).unwrap();
        assert_eq!(
            ledger.maintenance_view(100000).unwrap().credits.generations,
            policy::GENERATION_CAPACITY
        );
    }

    #[test]
    fn ack_is_all_targets_and_terminal_time_never_precedes_enqueue() {
        let (_, mut ledger) = fixture("acks");
        let a = artifact(&mut ledger, 1, 2, 1000);
        enqueue(&mut ledger, &a, 9, 2000, 2).unwrap();
        ledger.set_maintenance_context([9; 32], 1900);
        ledger
            .commit_inbound(crate::store::orderings::CommitBatch {
                acknowledged: &[([9; 32], 1)],
                ..Default::default()
            })
            .unwrap();
        assert_eq!(ledger.maintenance_snapshot(1900).unwrap().acknowledged, 0);
        ledger
            .commit_inbound(crate::store::orderings::CommitBatch {
                acknowledged: &[([9; 32], 2)],
                published: &[[9; 32]],
                ..Default::default()
            })
            .unwrap();
        let s = ledger.maintenance_snapshot(1900).unwrap();
        assert_eq!(s.acknowledged, 1);
        assert_eq!(s.receipts[0].completed_at, Some(2000));
        assert_eq!(s.receipts[0].acknowledged_mask, 3);
        assert!(ledger.owed().unwrap().is_empty());
    }

    #[test]
    fn new_generation_inherits_artifact_refusal_after_expiry_and_reopen() {
        let (layout, mut ledger) = fixture("gate");
        let a = artifact(&mut ledger, 1, 2, 1000);
        enqueue(&mut ledger, &a, 9, 2000, 2).unwrap();
        ledger
            .commit_inbound(crate::store::orderings::CommitBatch {
                updates: &[PublicationUpdate {
                    event_id: [9; 32],
                    relay: 1,
                    state: PublicationState::Blocked {
                        reason: Rejection::Invalid,
                    },
                }],
                ..Default::default()
            })
            .unwrap();
        ledger
            .commit_maintenance(MaintenanceBatch {
                now: 2900,
                expired: &[[9; 32]],
                new: None,
                sends: &[],
            })
            .unwrap();
        drop(ledger);
        let mut ledger = Ledger::open(&layout, &mut Random).unwrap();
        enqueue(&mut ledger, &a, 10, 30000, 2).unwrap();
        assert!(ledger
            .publication_updates()
            .unwrap()
            .iter()
            .any(|u| u.event_id == [10; 32]
                && matches!(
                    u.state,
                    PublicationState::Blocked {
                        reason: Rejection::Invalid
                    }
                )));
    }
    #[test]
    fn recurring_authors_rotate_despite_first_refresh_flood_and_receipts_stay_bounded() {
        let (_, mut ledger) = fixture("fairness");
        for seed in 1..=24 {
            artifact(&mut ledger, seed, 2, 1000);
        }
        for seed in 25..=40 {
            let a = artifact(&mut ledger, seed, if seed % 2 == 0 { 3 } else { 4 }, 1000);
            ledger
                .connection()
                .execute(
                    "UPDATE retained_artifacts SET refreshes=1 WHERE logical_id=?1",
                    [a.logical_id.as_slice()],
                )
                .unwrap();
        }
        let mut recurring = Vec::new();
        for n in 0..24 {
            let now = 2000 + n * 60;
            let a = ledger.maintenance_view(now).unwrap().artifact.unwrap();
            let refreshes: u64 = ledger
                .connection()
                .query_row(
                    "SELECT refreshes FROM retained_artifacts WHERE logical_id=?1",
                    [a.logical_id.as_slice()],
                    |r| r.get(0),
                )
                .unwrap();
            if n % 4 == 3 {
                assert!(refreshes > 0);
                recurring.push(a.author);
            }
            enqueue(&mut ledger, &a, 100 + n as u8, now, 1).unwrap();
            // Keep this selection fixture's already-served artifacts outside
            // its horizon under either compiled cadence.
            ledger
                .connection()
                .execute(
                    "UPDATE retained_artifacts SET next_refresh_at=100000 WHERE logical_id=?1",
                    [a.logical_id.as_slice()],
                )
                .unwrap();
            ledger.set_maintenance_context([9; 32], now);
            ledger
                .commit_inbound(crate::store::orderings::CommitBatch {
                    acknowledged: &[([100 + n as u8; 32], 1)],
                    published: &[[100 + n as u8; 32]],
                    ..Default::default()
                })
                .unwrap();
        }
        assert!(recurring.windows(2).all(|authors| authors[0] != authors[1]));
        let status = ledger.maintenance_snapshot(4000).unwrap();
        assert_eq!(status.receipts.len(), 16);
        assert_eq!((status.generated, status.acknowledged), (24, 24));
    }

    #[test]
    fn pending_bound_rejects_ninth_generation_and_global_gates_postpone_other_artifacts() {
        let (_, mut ledger) = fixture("pending-bound");
        let artifacts: Vec<_> = (1..=9).map(|n| artifact(&mut ledger, n, 2, 1000)).collect();
        for (n, a) in artifacts.iter().take(8).enumerate() {
            enqueue(&mut ledger, a, 20 + n as u8, 2000 + 60 * n as u64, 2).unwrap();
        }
        assert_eq!(
            enqueue(&mut ledger, &artifacts[8], 28, 2480, 2),
            Err(LedgerError::Capacity)
        );
        assert_eq!(ledger.owed().unwrap().len(), 8);
        ledger.set_maintenance_context([9; 32], 2480);
        let state = PublicationState::Pending {
            not_before: 2700,
            failures: 4,
            reason: Some(Rejection::RateLimited),
        };
        ledger
            .commit_inbound(crate::store::orderings::CommitBatch {
                updates: &[PublicationUpdate {
                    event_id: [20; 32],
                    relay: 0,
                    state,
                }],
                ..Default::default()
            })
            .unwrap();
        let only_throttled = ledger.maintenance_view_for(2480, 1).unwrap();
        assert!(only_throttled.artifact.is_none());
        assert_eq!(only_throttled.next_due, Some(2700));
        assert!(ledger
            .maintenance_view_for(2480, 2)
            .unwrap()
            .artifact
            .is_some());
        assert!(ledger
            .maintenance_view_for(2480, 0)
            .unwrap()
            .next_due
            .is_none());
        ledger.set_maintenance_context([9; 32], 2700);
        ledger
            .commit_inbound(crate::store::orderings::CommitBatch {
                acknowledged: &[([20; 32], 1)],
                updates: &[PublicationUpdate {
                    event_id: [20; 32],
                    relay: 0,
                    state: PublicationState::Acknowledged,
                }],
                ..Default::default()
            })
            .unwrap();
        assert!(ledger.maintenance_gates().unwrap().is_empty());
    }
    #[test]
    fn maximum_eight_target_fanout_cannot_enqueue_without_all_initial_credits() {
        let (_, mut ledger) = fixture("maximum-fanout");
        let a = artifact(&mut ledger, 1, 2, 1000);
        ledger
            .connection()
            .execute(
                "UPDATE maintenance_meta SET credit_at=2000,byte_credit=?1 WHERE singleton=1",
                [500000u64 * policy::BYTE_SCALE],
            )
            .unwrap();
        let bytes = vec![b'x'; 65536];
        let initial = crate::socket::grammar::build_event(&bytes).len() as u64 * 8;
        let enqueue_full = |ledger: &mut Ledger, now| {
            ledger.commit_maintenance(MaintenanceBatch {
                now,
                expired: &[],
                sends: &[],
                new: Some(NewGeneration {
                    artifact: &a,
                    row: OutboxRow {
                        event_id: &[9; 32],
                        event_json: &bytes,
                        created_at: now - 60,
                        size_class: 65536,
                        relay_list_hash: &[4; 32],
                    },
                    relay_count: 8,
                }),
            })
        };
        assert_eq!(enqueue_full(&mut ledger, 2000), Err(LedgerError::Capacity));
        assert!(ledger.owed().unwrap().is_empty());
        let ready = ledger
            .maintenance_view(2000)
            .unwrap()
            .credits
            .byte_ready_at(initial, 2000);
        assert!(ready > 2000);
        assert_eq!(enqueue_full(&mut ledger, ready).unwrap(), 1);
        assert_eq!(ledger.owed().unwrap()[0].event_json, bytes);
        assert!(ledger.maintenance_view(ready).unwrap().credits.bytes < policy::BYTE_CAPACITY);
    }
}
