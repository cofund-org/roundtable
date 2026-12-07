//! Protected preview engine selection and authenticated ordinary-table supply.
use super::*;
use crate::{
    envelope::{open::Opened, payload::Payload},
    motion::{tally_nonce::Offer, tally_policy::Policy},
    store::proposal_journal::Record,
};
use bitcoin::{hashes::Hash, Txid};

impl Ledger {
    pub(crate) fn tally_policy(&self) -> Result<Option<Policy>, LedgerError> {
        self.with_journal_index(|i| {
            i.tally_policy
                .as_ref()
                .map(|bytes| Policy::decode(bytes).map_err(|_| LedgerError::ContextMismatch))
                .transpose()
        })
    }
    pub(crate) fn pin_tally_policy(&mut self, policy: &Policy) -> Result<(), LedgerError> {
        let bytes = policy.encode().map_err(|_| LedgerError::ContextMismatch)?;
        if self.tally_policy()?.as_ref() == Some(policy) {
            return Ok(());
        }
        let record = Record::TallyMode(bytes);
        self.reserve_journal_records(std::slice::from_ref(&record))?;
        self.append_journal_payload(&record.encode().ok_or(LedgerError::Capacity)?)
    }
    pub(crate) fn tally_save_own_offer(
        &self,
        offer: &Offer,
        opened: &Opened,
    ) -> Result<[u8; 16], LedgerError> {
        let body = offer.encode().map_err(|_| LedgerError::ContextMismatch)?;
        let id = offer
            .header
            .id()
            .map_err(|_| LedgerError::ContextMismatch)?;
        let supply = self.tally_supply()?;
        let stored = supply
            .windows
            .get(&id)
            .ok_or(LedgerError::ContextMismatch)?;
        let policy = self.tally_policy()?.ok_or(LedgerError::ContextMismatch)?;
        if stored.retired
            || stored.activated.is_none()
            || stored.offer != body
            || offer.verify().is_err()
            || offer.header.validate_for(&policy).is_err()
            || opened.author.serialize() != offer.header.owner_seal
            || opened.payload
                != (Payload::FixedSigning {
                    wallet_id: policy.wallet,
                    unsigned_txid: Txid::all_zeros(),
                    body: body.clone(),
                })
        {
            return Err(LedgerError::ContextMismatch);
        }
        let allocation = stored.allocation;
        if let Some((old, seal)) = self.fixed_own_offer(allocation)? {
            return if old == body && seal == opened.seal_json {
                Ok(allocation)
            } else {
                Err(LedgerError::ContextMismatch)
            };
        }
        self.preflight_optional_sql((body.len() + opened.seal_json.len() + 8192) as u64)?;
        self.transaction(|sql| {
            sql.execute(
                "INSERT INTO fixed_owned_offers(window,body,seal,logical) VALUES(?1,?2,?3,?4)",
                rusqlite::params![
                    allocation.as_slice(),
                    body,
                    opened.seal_json,
                    opened.logical_id.as_slice()
                ],
            )?;
            Ok(())
        })?;
        Ok(allocation)
    }
}

impl Ledger {
    /// A scheduling hint for these two advisory wraps. A past enqueue, a partial
    /// delivery or a clock rollback cannot stand in for both real relay ACKs.
    pub(crate) fn recently_delivered_tally_supply(
        &self,
        allocation: [u8; 16],
        head: [u8; 32],
        routes: &[u8; 32],
        now: u64,
    ) -> Result<bool, LedgerError> {
        let now = i64::try_from(now).map_err(|_| LedgerError::ContextMismatch)?;
        self.store
            .connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM tally_supply_announcements
             WHERE allocation=?1 AND head=?2 AND routes=?3 AND acknowledged=3
             AND queued_at<=?4 AND queued_at>?5)",
                rusqlite::params![
                    allocation.as_slice(),
                    head.as_slice(),
                    routes.as_slice(),
                    now,
                    now - crate::table::republication::LIFETIME as i64
                ],
                |row| row.get(0),
            )
            .map_err(|_| LedgerError::Io)
    }

    pub(crate) fn enqueue_tally_supply(
        &mut self,
        rows: &[OutboxRow<'_>; 2],
        allocation: [u8; 16],
        head: [u8; 32],
    ) -> Result<(), LedgerError> {
        self.check_durable()?;
        if rows[0].event_id == rows[1].event_id
            || rows[0].relay_list_hash != rows[1].relay_list_hash
        {
            return Err(LedgerError::ContextMismatch);
        }
        self.preflight_optional_sql(rows.iter().map(|r| r.event_json.len() as u64 + 8192).sum())?;
        self.transaction(|sql| {
            let offer = &rows[0];
            let checkpoint = &rows[1];
            let identity = rusqlite::params![
                allocation.as_slice(), head.as_slice(), offer.relay_list_hash.as_slice(),
                offer.event_id.as_slice(), checkpoint.event_id.as_slice()
            ];
            let previous: Option<u8> = sql.query_row(
                "SELECT acknowledged FROM tally_supply_announcements WHERE allocation=?1 AND head=?2
                 AND routes=?3 AND offer_event=?4 AND head_event=?5",
                identity, |row| row.get(0),
            ).optional()?;
            for (position, row) in rows.iter().enumerate() {
                if previous.unwrap_or(0) & (1 << position) == 0 {
                    Self::insert_supply_wrap(sql, row, allocation)?;
                }
            }
            if previous.is_none() {
                sql.execute("UPDATE fixed_owned_offers SET queued=1 WHERE window=?1 AND queued=0", [allocation.as_slice()])?;
                sql.execute(
                    "INSERT INTO tally_supply_announcements(allocation,head,routes,offer_event,head_event,queued_at)
                     VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(allocation) DO UPDATE SET
                     head=excluded.head,routes=excluded.routes,queued_at=excluded.queued_at,
                     offer_event=excluded.offer_event,head_event=excluded.head_event,acknowledged=0",
                    rusqlite::params![allocation.as_slice(),head.as_slice(),offer.relay_list_hash.as_slice(),
                        offer.event_id.as_slice(),checkpoint.event_id.as_slice(),
                        i64::try_from(offer.created_at).map_err(|_| LedgerError::ContextMismatch)?],
                )?;
            }
            Ok(())
        })
    }
}

impl Ledger {
    /// Ordinary rewraps supply advice only; never invoke original checkpoint
    /// observation or add to the signature/approval count here.
    #[cfg(test)]
    pub(crate) fn tally_table_intake(
        &mut self,
        stream: &crate::crypto::stream::StreamKey,
        opened: &Opened,
        proposer: u8,
    ) -> Result<Option<super::tally_inventory_store::Intake>, LedgerError> {
        self.prepare_tally_table_intake(stream, opened, proposer)?
            .map(|intake| intake.complete(self))
            .transpose()
    }
    /// Classify and retain authenticated work without preparing either write.
    /// This reads protected policy state and belongs on the original worker.
    pub(crate) fn prepare_tally_table_intake(
        &self,
        stream: &crate::crypto::stream::StreamKey,
        opened: &Opened,
        proposer: u8,
    ) -> Result<Option<TallyIntake>, LedgerError> {
        use super::tally_inventory_store::Intake;
        let Some(policy) = self.tally_policy()? else {
            return Ok(None);
        };
        let Payload::FixedSigning {
            wallet_id,
            unsigned_txid,
            body,
        } = &opened.payload
        else {
            return Ok(None);
        };
        if !matches!(body.get(1), Some(3 | 7)) {
            return Ok(None);
        }
        if *wallet_id != policy.wallet || *unsigned_txid != Txid::all_zeros() {
            return Err(LedgerError::ContextMismatch);
        }
        let owner = policy
            .roster
            .iter()
            .position(|p| p.0 == opened.author.serialize())
            .ok_or(LedgerError::ContextMismatch)? as u8;
        let incoming = match body.get(..2) {
            Some([2, 3]) => {
                Offer::decode(body)
                    .map_err(|_| LedgerError::ContextMismatch)?
                    .header
                    .policy
            }
            Some([3, 7]) => {
                crate::motion::sign_protocol::decode_checkpoint(body)
                    .map_err(|_| LedgerError::ContextMismatch)?
                    .policy
            }
            _ => return Err(LedgerError::ContextMismatch),
        };
        if incoming != policy.id().map_err(|_| LedgerError::ContextMismatch)? {
            return Err(LedgerError::ContextMismatch);
        }
        let result = match body.get(..2) {
            Some([2, 3]) => {
                let offer = Offer::decode(body).map_err(|_| LedgerError::ContextMismatch)?;
                offer
                    .header
                    .validate_for(&policy)
                    .map_err(|_| LedgerError::ContextMismatch)?;
                if offer.header.owner != owner {
                    return Err(LedgerError::ContextMismatch);
                }
                if owner == proposer || offer.header.proposer != proposer {
                    return Ok(Some(TallyIntake::completed(Intake::Duplicate)));
                }
                TallyIntake::offer(self, &policy, stream, proposer, body)?
            }
            Some([3, 7]) => {
                if owner == proposer {
                    TallyIntake::session(self, &policy, stream, owner, &opened.seal_json)?
                } else {
                    self.prepare_tally_peer_checkpoint(
                        &policy,
                        stream,
                        proposer,
                        owner,
                        &opened.seal_json,
                    )?
                }
            }
            _ => return Err(LedgerError::ContextMismatch),
        };
        Ok(Some(result))
    }
}

impl Ledger {
    pub(crate) fn tally_policy_for_manifest(
        &self,
        m: &crate::motion::sign_protocol::Manifest,
    ) -> Result<Policy, LedgerError> {
        let first = m
            .offers
            .first()
            .and_then(|o| match o {
                crate::motion::sign_protocol::ManifestOffer::Tally(o) => Some(o.header.policy),
                _ => None,
            })
            .ok_or(LedgerError::ContextMismatch)?;
        self.tally_policy()?
            .filter(|policy| policy.id() == Ok(first))
            .ok_or(LedgerError::ContextMismatch)
    }
    pub(crate) fn tally_private_policy_allowed(&self, id: [u8; 32]) -> Result<bool, LedgerError> {
        Ok(self.tally_policy()?.is_none_or(|p| p.id() == Ok(id)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{journal_state, proposal_journal::JournalIndex};
    fn policy() -> Policy {
        use bitcoin::hex::FromHex;
        let value: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/fixtures/tally/p0-vectors.json"))
                .unwrap();
        Policy::decode(
            &Vec::<u8>::from_hex(value["profiles"][0]["policy_bytes"].as_str().unwrap()).unwrap(),
        )
        .unwrap()
    }
    #[test]
    fn tally_mode_is_preserved_by_protected_snapshot_and_cannot_change_policy() {
        let p = policy();
        let record = Record::TallyMode(p.encode().unwrap());
        assert_eq!(
            Record::decode(&record.encode().unwrap()),
            Some(record.clone())
        );
        let mut index = JournalIndex::empty();
        index.operating_policy = Some(p.configuration);
        index.absorb(record.clone()).unwrap();
        let mut restored = journal_state::decode(&journal_state::encode(&index).unwrap()).unwrap();
        assert_eq!(restored.tally_policy, index.tally_policy);
        restored.absorb(record).unwrap();
        let mut changed = p;
        changed.history[0] ^= 1;
        assert!(restored
            .absorb(Record::TallyMode(changed.encode().unwrap()))
            .is_none());
    }
    #[test]
    fn pinned_policy_rejects_retired_records_and_inconsistent_checkpoints() {
        let corpus: serde_json::Value = serde_json::from_str(include_str!(
            "../../../roundtable-core/tests/fixtures/protected-values.json"
        ))
        .unwrap();
        let mut retired = 0;
        for row in corpus["records"].as_array().unwrap() {
            if row["kind"] == "policy" {
                let bytes: Vec<u8> = serde_json::from_value(row["bytes"].clone()).unwrap();
                assert!(Record::decode(&bytes).is_none());
                retired += 1;
            }
        }
        assert_eq!(retired, 2);

        let policy = policy();
        let mut index = JournalIndex::empty();
        index.operating_policy = Some(policy.configuration);
        index
            .absorb(Record::TallyMode(policy.encode().unwrap()))
            .unwrap();
        let raw = journal_state::encode(&index).unwrap();
        assert_eq!(
            journal_state::encode(&journal_state::decode(&raw).unwrap()).unwrap(),
            raw
        );
        let mut snapshot: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        let history = &mut snapshot["tally_policies"]["policies"];
        assert_eq!(history.as_array().unwrap().len(), 1);
        *history = serde_json::json!([]);
        assert!(journal_state::decode(&serde_json::to_vec(&snapshot).unwrap()).is_err());
    }

    #[test]
    fn tally_mode_requires_current_configuration_and_a_fresh_allocation_history() {
        let p = policy();
        let record = Record::TallyMode(p.encode().unwrap());
        let mut index = JournalIndex::empty();
        assert!(index.absorb(record.clone()).is_none());
        index.operating_policy = Some(p.configuration);
        // Even after all old windows are cleaned, initialized history prevents a switch.
        index.nonce_windows.allocation_initialized = true;
        assert!(index.absorb(record).is_none());
    }
}
