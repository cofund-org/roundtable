//! Journal-backed delivery work; no relay value can create local approval.
use super::*;
use crate::store::{
    proposal_journal::{JournalIndex, Record as Journal},
    resource_budget::Charge,
    signing_delivery::{Action, Episode, Phase, Record, Stop, BUDGET},
};

/// Pending local work is derived from protected plans and verified group masks.
/// It can keep an existing episode runnable, but creates no signing authority.
fn fixed_local_pending(index: &JournalIndex, txid: [u8; 32]) -> bool {
    if !index.fixed_acts.active.contains(&txid) {
        return false;
    }
    let Some(c) = index.fixed_acts.capacity.get(&txid) else {
        return false;
    };
    for (proposer, id) in &c.assigned {
        if *proposer == c.author {
            if index.fixed_acts.proposers.entries.get(id).is_some_and(|p| {
                p.manifest.is_none() || p.originals.is_none() || p.released.is_none()
            }) {
                return true;
            }
        } else if index
            .fixed_acts
            .acts
            .get(id)
            .is_some_and(|a| a.result.is_none() || a.publication.is_none() || a.released.is_none())
        {
            return true;
        }
    }
    c.roots.iter().any(|(proposer, root)| {
        root.participants & (1u32 << c.author) != 0 && !c.assigned.contains_key(proposer)
    })
}
fn payment_needs_work(index: &JournalIndex, txid: [u8; 32], now: u64, planning_due: bool) -> bool {
    index.signing_delivery.episodes.get(&txid).is_some_and(|e| {
        e.live(now)
            && (e.needs_work(now)
                || (e.action != Action::Decline
                    && (planning_due || fixed_local_pending(index, txid))))
    })
}

impl Ledger {
    pub(crate) fn signing_delivery_episode(
        &self,
        txid: &Txid,
    ) -> Result<Option<Episode>, LedgerError> {
        self.with_journal_index(|i| {
            Ok(i.signing_delivery
                .episodes
                .get(&txid.to_byte_array())
                .cloned())
        })
    }
    /// Only an explicit local action calls this; received traffic and reopening
    /// can progress or expire an existing episode, never create another one.
    pub(crate) fn start_signing_delivery(
        &mut self,
        txid: &Txid,
        incarnation: u64,
        action: Action,
        now: u64,
    ) -> Result<Episode, LedgerError> {
        if self.is_settled(txid)? {
            return Err(LedgerError::ProposalClosed);
        }
        self.check_durable()?;
        if self
            .proposal_lifecycle(txid)?
            .is_none_or(|p| p.incarnation != incarnation)
        {
            return Err(LedgerError::ContextMismatch);
        }
        self.settle_signing_delivery_completions(now)?;
        self.expire_signing_delivery(now)?;
        self.with_journal_index(|i| {
            if action != Action::Decline
                && !i.signing_delivery.awaiting.contains(&txid.to_byte_array())
                && i.signing_delivery.awaiting.len() >= crate::store::signing_delivery::MAX_OPEN
            {
                return Err(LedgerError::Capacity);
            }
            Ok(())
        })?;
        let (generation, prior) = self.with_journal_index(|i| {
            Ok((
                i.signing_delivery
                    .generation
                    .checked_add(1)
                    .ok_or(LedgerError::Capacity)?,
                i.signing_delivery
                    .episodes
                    .get(&txid.to_byte_array())
                    .map_or(0, |e| e.remaining),
            ))
        })?;
        let record = Record::Opened {
            txid: txid.to_byte_array(),
            generation,
            incarnation,
            action,
            at: now,
        };
        let journal = Journal::SigningDelivery(record.clone());
        self.require_disk_space(
            Charge {
                journal_bytes: (BUDGET.saturating_sub(prior)
                    + JournalIndex::frame_size(&journal).ok_or(LedgerError::Capacity)?)
                    as u64,
                ..Charge::default()
            },
            0,
        )?;
        self.record_signing_delivery(record)?;
        self.signing_delivery_episode(txid)?
            .ok_or(LedgerError::ContextMismatch)
    }
    /// At most MAX_OPEN expirations per call, including charged public delivery.
    pub(crate) fn expire_signing_delivery(&mut self, now: u64) -> Result<(), LedgerError> {
        let expired = self.with_journal_index(|i| {
            Ok(i.signing_delivery
                .awaiting
                .iter()
                .chain(
                    i.signing_delivery
                        .open
                        .iter()
                        .filter(|id| !i.signing_delivery.awaiting.contains(*id)),
                )
                .filter_map(|id| {
                    i.signing_delivery
                        .episodes
                        .get(id)
                        .filter(|e| e.expired(now))
                        .map(|e| (*id, e.generation))
                })
                .take(crate::store::signing_delivery::MAX_OPEN)
                .collect::<Vec<_>>())
        })?;
        for (txid, generation) in expired {
            self.record_signing_delivery(Record::Stopped {
                txid,
                generation,
                at: now,
                reason: Stop::Expired,
            })?;
        }
        Ok(())
    }
    pub(crate) fn record_signing_delivery(&mut self, record: Record) -> Result<(), LedgerError> {
        let record = Journal::SigningDelivery(record);
        self.reserve_journal_records(std::slice::from_ref(&record))?;
        self.append_journal_payload(&record.encode().ok_or(LedgerError::Capacity)?)
    }
}

/// Delivery facts for the exact retained local originals and current relay set.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Outgoing {
    pub digest: [u8; 32],
    pub messages: usize,
    pub handed_off_messages: usize,
    pub minimum_acknowledged_relays: u8,
    pub handed_off: bool,
}
impl Ledger {
    /// Unknown ACKs cannot create receipts. Maintenance can add evidence for
    /// an existing logical original without creating another original mapping.
    pub(super) fn record_message_receipt(
        tx: &rusqlite::Transaction<'_>,
        event: &[u8; 32],
        acknowledged: u8,
        all: bool,
    ) -> Result<(), LedgerError> {
        tx.execute(
            "INSERT INTO signing_message_receipts(logical,relay_hash,acknowledged,all_accepted)
            SELECT COALESCE(d.logical,g.logical_id,f.logical),o.relay_list_hash,?2,?3 FROM outbox o
            LEFT JOIN musig2_delivery d ON d.event=o.event_id
            LEFT JOIN maintenance_generations g ON g.event_id=o.event_id
            LEFT JOIN fixed_owned_offers f ON f.window=o.nonce_allocation
                AND NOT EXISTS(SELECT 1 FROM tally_supply_announcements a WHERE a.allocation=o.nonce_allocation)
            WHERE o.event_id=?1 AND (d.logical IS NOT NULL OR g.logical_id IS NOT NULL OR f.logical IS NOT NULL)
            ON CONFLICT(logical,relay_hash) DO UPDATE SET
                acknowledged=acknowledged|excluded.acknowledged,
                all_accepted=MAX(all_accepted,excluded.all_accepted)",
            rusqlite::params![event.as_slice(), u64::from(acknowledged), all],
        )?;
        if all {
            tx.execute("UPDATE tally_notice_events SET accepted=1 WHERE event=?1 AND EXISTS(SELECT 1 FROM outbox o WHERE o.event_id=tally_notice_events.event AND o.relay_list_hash=tally_notice_events.relay_hash)", [event.as_slice()])?;
        }
        tx.execute(
            "INSERT INTO tally_delivery_receipts(event,relay_hash,txid,acknowledged,all_accepted)
             SELECT o.event_id,o.relay_list_hash,o.txid,?2,?3 FROM outbox o JOIN musig2_delivery d ON d.event=o.event_id
             WHERE o.event_id=?1 AND o.txid IS NOT NULL
             ON CONFLICT(event,relay_hash) DO UPDATE SET acknowledged=acknowledged|excluded.acknowledged,
             all_accepted=MAX(all_accepted,excluded.all_accepted)",
            rusqlite::params![event.as_slice(),u64::from(acknowledged),all],
        )?;
        Ok(())
    }
    /// `originals` must come from the complete saved publication, not a count
    /// of SQL rows already queued. An unprojected part remains an obligation.
    #[cfg(test)]
    pub(crate) fn signing_outgoing(
        &self,
        txid: &Txid,
        author: bitcoin::secp256k1::XOnlyPublicKey,
        relay_hash: [u8; 32],
        routes: u8,
        originals: &BTreeSet<[u8; 32]>,
    ) -> Result<Outgoing, LedgerError> {
        self.measure_signing_outgoing(
            txid,
            author,
            relay_hash,
            routes,
            originals,
            None,
        )
    }
    pub(crate) fn measure_signing_outgoing(
        &self,
        txid: &Txid,
        author: bitcoin::secp256k1::XOnlyPublicKey,
        relay_hash: [u8; 32],
        routes: u8,
        originals: &BTreeSet<[u8; 32]>,
         observed: Option<
            &super::tally_delivery_store::DeliveryDependencies,
        >,
    ) -> Result<Outgoing, LedgerError> {
        if routes == 0 || u16::from(routes) & (u16::from(routes) + 1) != 0 || originals.len() > 512
        {
            return Err(LedgerError::ContextMismatch);
        }
        self.ensure_usable()?;
        let mut q = self
            .store
            .connection
            .prepare(
                "SELECT acknowledged,all_accepted
            FROM signing_message_receipts WHERE logical=?1 AND relay_hash=?2",
            )?;
        let dependencies =
            self.tally_dependency_acknowledgements(txid, relay_hash, routes, observed)?;
        let mut body = txid.to_byte_array().to_vec();
        body.extend(author.serialize());
        body.extend(relay_hash);
        let relay_count = routes.count_ones() as u8;
        let mut minimum_acknowledged_relays = if originals.is_empty() { 0 } else { relay_count };
        let mut handed_off_messages = 0;
        for logical in originals {
            body.extend(logical);
            let receipt = q
                .query_row(
                    rusqlite::params![logical.as_slice(), relay_hash.as_slice()],
                    |r| Ok((r.get::<_, u8>(0)?, r.get::<_, bool>(1)?)),
                )
                .optional()?;
            let acknowledged = receipt.map_or(0, |(mask, all)| {
                if all {
                    relay_count
                } else {
                    (mask & routes).count_ones() as u8
                }
            });
            let acknowledged = dependencies
                .get(logical)
                .map_or(acknowledged, |exact| acknowledged.min(*exact));
            minimum_acknowledged_relays = minimum_acknowledged_relays.min(acknowledged);
            if acknowledged > relay_count / 2 {
                handed_off_messages += 1;
            }
        }
        Ok(Outgoing {
            digest: crate::motion::sign_protocol::digest(b"local-delivery-set", &body),
            messages: originals.len(),
            handed_off_messages,
            minimum_acknowledged_relays,
            handed_off: !originals.is_empty() && handed_off_messages == originals.len(),
        })
    }
}

impl Ledger {
    pub(crate) fn settle_signing_delivery_completions(
        &mut self,
        now: u64,
    ) -> Result<(), LedgerError> {
        let complete = self.with_journal_index(|i| {
            Ok(i.signing_delivery
                .awaiting
                .iter()
                .filter_map(|id| {
                    let e = i.signing_delivery.episodes.get(id)?;
                    let complete = i.lifecycle.proposal(id).is_some_and(|p| p.quorum_complete)
                        || i.fixed_acts
                            .payments
                            .payments
                            .get(id)
                            .is_some_and(|p| p.completion.is_some());
                    (complete && e.action != Action::Decline && now >= e.last_at && now < e.expires)
                        .then_some((*id, e.generation))
                })
                .collect::<Vec<_>>())
        })?;
        for (txid, generation) in complete {
            self.record_signing_delivery(Record::Broadcast {
                txid,
                generation,
                at: now,
            })?;
        }
        Ok(())
    }
    pub(crate) fn signing_delivery_open(
        &self,
        after: Option<Txid>,
    ) -> Result<Vec<(Txid, Episode)>, LedgerError> {
        self.with_journal_index(|i| {
            let lower = after.map_or(std::ops::Bound::Unbounded, |id| {
                std::ops::Bound::Excluded(id.to_byte_array())
            });
            let head = i
                .signing_delivery
                .open
                .range((lower, std::ops::Bound::Unbounded));
            let upper = after.map_or(std::ops::Bound::Excluded([0; 32]), |id| {
                std::ops::Bound::Included(id.to_byte_array())
            });
            let tail = i
                .signing_delivery
                .open
                .range((std::ops::Bound::Unbounded, upper));
            Ok(head
                .chain(tail)
                .take(crate::store::signing_delivery::MAX_OPEN)
                .filter_map(|id| {
                    i.signing_delivery
                        .episodes
                        .get(id)
                        .map(|e| (Txid::from_byte_array(*id), e.clone()))
                })
                .collect())
        })
    }
    /// Whether a hand-off read still inside its own time limit owns this
    /// courier observation. Every open read is considered, not only those a
    /// turn rotates through. Only the read's own deadline counts: a clock that
    /// reads earlier than the last record keeps the walk rather than ending it.
    pub(crate) fn signing_read_owns(
        &self,
        observation: u64,
        now: u64,
    ) -> Result<bool, LedgerError> {
        self.with_journal_index(|i| {
            Ok(i.signing_delivery.open.iter().any(|id| {
                i.signing_delivery.episodes.get(id).is_some_and(|e| {
                    e.running()
                        && matches!(e.phase, Phase::Reading { observation: owned, until, .. }
                            if owned == observation && now < until)
                })
            }))
        })
    }
    pub(crate) fn signing_delivery_other_read(
        &self,
        txid: &Txid,
        now: u64,
    ) -> Result<bool, LedgerError> {
        self.with_journal_index(|i| {
            Ok(i.signing_delivery.open.iter().any(|id| {
                *id != txid.to_byte_array()
                    && i.signing_delivery
                        .episodes
                        .get(id)
                        .is_some_and(|e| e.reading(now))
            }))
        })
    }
    pub(crate) fn next_signing_observation(&self) -> Result<u64, LedgerError> {
        self.with_journal_index(|i| {
            i.signing_delivery
                .observation
                .checked_add(1)
                .ok_or(LedgerError::Capacity)
        })
    }
    pub(crate) fn signing_reduction_pending(&self, txid: &Txid) -> Result<bool, LedgerError> {
        self.store
            .connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM fixed_inbox_slots s
            WHERE s.txid=?1 AND s.kind IN (1,2) AND s.state=0
            AND s.parts=(SELECT COUNT(*) FROM fixed_inbox_parts p WHERE p.slot=s.slot))",
                [txid.to_byte_array().as_slice()],
                |r| r.get(0),
            )
            .map_err(|_| LedgerError::Io)
    }
    /// Complete protected publication containers for saved fixed results.
    /// None means some saved result has not yet retained its publication.
    pub(crate) fn fixed_delivery_publications(
        &self,
        txid: &Txid,
    ) -> Result<Option<Vec<(crate::store::signing_blobs::BlobRef, bool)>>, LedgerError> {
        self.with_journal_index(|i| {
            if fixed_local_pending(i, txid.to_byte_array()) {
                return Ok(None);
            }
            let Some(c) = i.fixed_acts.capacity.get(&txid.to_byte_array()) else {
                return Ok(Some(vec![]));
            };
            let mut refs = Vec::new();
            for (proposer, id) in &c.assigned {
                if *proposer == c.author {
                    if let Some(p) = i
                        .fixed_acts
                        .proposers
                        .entries
                        .get(id)
                        .filter(|p| p.manifest.is_some())
                    {
                        let Some(r) = &p.originals else {
                            return Ok(None);
                        };
                        refs.push((r.clone(), true));
                    }
                } else if let Some(a) = i.fixed_acts.acts.get(id).filter(|a| a.result.is_some()) {
                    let Some(r) = &a.publication else {
                        return Ok(None);
                    };
                    refs.push((r.clone(), false));
                }
            }
            Ok(Some(refs))
        })
    }
}

impl Ledger {
    pub(crate) fn fixed_planning_checked(&self, txid: &Txid) -> Result<(), LedgerError> {
        self.store.connection.execute("UPDATE proposal_state SET fixed_planning_due=0 WHERE txid=?1 AND fixed_planning_due=1",
            [txid.to_byte_array().as_slice()])?;
        Ok(())
    }
    fn fixed_planning_due(&self) -> Result<BTreeSet<[u8; 32]>, LedgerError> {
        let mut q = self
            .store
            .connection
            .prepare("SELECT txid FROM proposal_state WHERE fixed_planning_due=1 LIMIT 33")?;
        let rows = q
            .query_map([], |r| r.get::<_, Vec<u8>>(0))?;
        let mut ids = BTreeSet::new();
        for row in rows {
            ids.insert(
                row?
                    .try_into()
                    .map_err(|_| LedgerError::ContextMismatch)?,
            );
        }
        if ids.len() > crate::store::fixed_capacity::MAX_PAYMENTS {
            return Err(LedgerError::ContextMismatch);
        }
        Ok(ids)
    }
    pub(crate) fn signing_delivery_work_pending(
        &self,
        txid: &Txid,
        now: u64,
    ) -> Result<bool, LedgerError> {
        let planning = self.fixed_planning_due()?;
        self.with_journal_index(|i| {
            Ok(payment_needs_work(
                i,
                txid.to_byte_array(),
                now,
                planning.contains(&txid.to_byte_array()),
            ))
        })
    }
    /// Projection of local execution eligibility. It neither starts an episode
    /// nor renews one, and never interprets absence of relay history as consent.
    pub(crate) fn signing_delivery_deadline(&self, now: u64) -> Result<Option<u64>, LedgerError> {
        self.delivery_deadline(now, true)
    }
    pub(crate) fn payment_delivery_deadline(&self, now: u64) -> Result<Option<u64>, LedgerError> {
        self.delivery_deadline(now, false)
    }
    fn delivery_deadline(
        &self,
        now: u64,
        include_activation: bool,
    ) -> Result<Option<u64>, LedgerError> {
        let planning = self.fixed_planning_due()?;
        self.with_journal_index(|i| {
            Ok(i.signing_delivery
                .open
                .iter()
                .filter_map(|id| {
                    let e = i.signing_delivery.episodes.get(id)?;
                    if !payment_needs_work(i, *id, now, planning.contains(id)) {
                        return None;
                    }
                    let state = i.lifecycle.proposal(id)?;
                    if state.incarnation != e.incarnation
                        || state.discarded
                        || (e.action != Action::Decline
                            && (state.work_closed() || state.dispatch_paused))
                    {
                        return None;
                    }
                    let txid = Txid::from_byte_array(*id);
                    let approved = i
                        .authorization(&txid)
                        .is_some_and(|a| !a.recovered && a.incarnation == e.incarnation);
                    let signed = i.authorizations.get(&txid).is_some_and(|history| {
                        history.highest >= crate::store::latch::LatchState::Signed
                    });
                    let authorized = state.quorum_complete
                        || match e.action {
                            Action::Approval => approved,
                            Action::Decline => state.declines.values().any(|d| d.local),
                            Action::Resume => approved || signed,
                        };
                    authorized.then_some(e.deadline())
                })
                .chain(
                    i.signing_delivery
                        .activation
                        .as_ref()
                        .filter(|a| include_activation && a.live(now))
                        .map(|a| a.expires),
                )
                .min())
        })
    }
}

impl Ledger {
    pub(crate) fn activate_signing_delivery(
        &mut self,
        now: u64,
    ) -> Result<crate::store::signing_delivery::Activation, LedgerError> {
        self.check_durable()?;
        let generation = self.with_journal_index(|i| {
            i.signing_delivery
                .generation
                .checked_add(1)
                .ok_or(LedgerError::Capacity)
        })?;
        self.require_disk_space(
            Charge {
                journal_bytes: (2 * crate::store::signing_delivery::FRAME) as u64,
                ..Charge::default()
            },
            0,
        )?;
        self.record_signing_delivery(Record::Activated {
            generation,
            at: now,
        })?;
        self.signing_delivery_activation()?
            .ok_or(LedgerError::ContextMismatch)
    }
    pub(crate) fn signing_delivery_activation(
        &self,
    ) -> Result<Option<crate::store::signing_delivery::Activation>, LedgerError> {
        self.with_journal_index(|i| Ok(i.signing_delivery.activation.clone()))
    }
    /// Scan at most 32 candidate keys and renew at most one. The generation
    /// cutoff makes restart idempotent without persisting an unbounded cursor log.
    pub(crate) fn progress_delivery_activation(
        &mut self,
        after: Option<[u8; 32]>,
        now: u64,
        supply_ready: bool,
    ) -> Result<Option<[u8; 32]>, LedgerError> {
        let Some(a) = self.signing_delivery_activation()?.filter(|a| !a.closed) else {
            return Ok(after);
        };
        if !a.live(now) {
            self.record_signing_delivery(Record::ActivationClosed {
                generation: a.generation,
            })?;
            return Ok(after);
        }
        self.settle_signing_delivery_completions(now)?;
        self.expire_signing_delivery(now)?;
        let candidates = self.with_journal_index(|i| {
            let lower = after.map_or(std::ops::Bound::Unbounded, std::ops::Bound::Excluded);
            Ok(i.signing_delivery
                .renewable
                .range((lower, std::ops::Bound::Unbounded))
                .take(crate::store::signing_delivery::MAX_OPEN)
                .filter_map(|id| {
                    i.signing_delivery
                        .episodes
                        .get(id)
                        .map(|e| (*id, e.clone()))
                })
                .collect::<Vec<_>>())
        })?;
        for (id, old) in &candidates {
            if old.generation > a.through {
                continue;
            }
            // Admission pressure is a wait, not an invalid journal record.
            // Keep the cursor so this item can renew once a signing slot frees.
            let full = self.with_journal_index(|i| {
                Ok(old.action != Action::Decline
                    && !i.signing_delivery.awaiting.contains(id)
                    && i.signing_delivery.awaiting.len()
                        >= crate::store::signing_delivery::MAX_OPEN)
            })?;
            if full {
                return Ok(after);
            }
            let generation = self.with_journal_index(|i| {
                i.signing_delivery
                    .generation
                    .checked_add(1)
                    .ok_or(LedgerError::Capacity)
            })?;
            let record = Record::Renewed {
                txid: *id,
                generation,
                activation: a.generation,
                at: now,
            };
            let bytes = JournalIndex::frame_size(&Journal::SigningDelivery(record.clone()))
                .ok_or(LedgerError::Capacity)?;
            self.require_disk_space(
                Charge {
                    journal_bytes: (BUDGET.saturating_sub(old.remaining) + bytes) as u64,
                    ..Charge::default()
                },
                0,
            )?;
            self.record_signing_delivery(record)?;
            self.settle_signing_delivery_completions(now)?;
            return Ok(Some(*id));
        }
        let cursor = candidates.last().map(|(id, _)| *id).or(after);
        if candidates.len() < crate::store::signing_delivery::MAX_OPEN && supply_ready {
            self.record_signing_delivery(Record::ActivationClosed {
                generation: a.generation,
            })?;
        }
        Ok(cursor)
    }
    /// Exact routed receipts for the current announcement. An offer and its
    /// checkpoint occupy different outbox rows and each needs a relay majority.
    pub(crate) fn handed_off_offer_windows(
        &self,
        relay_hash: &[u8; 32],
        routes: u8,
    ) -> Result<BTreeSet<[u8; 16]>, LedgerError> {
        let tally = self.with_journal_index(|index| Ok(index.tally_policy.is_some()))?;
        let mut query = self.store.connection.prepare_cached(
            "SELECT f.window, a.acknowledged, COALESCE(o.relay_ok_mask,0), COALESCE(h.relay_ok_mask,0),
                    COALESCE(r.all_accepted,0), COALESCE(r.acknowledged,0)
             FROM fixed_owned_offers f
             LEFT JOIN tally_supply_announcements a ON a.allocation=f.window
             LEFT JOIN outbox o ON o.event_id=a.offer_event AND o.relay_list_hash=a.routes
             LEFT JOIN outbox h ON h.event_id=a.head_event AND h.relay_list_hash=a.routes
             LEFT JOIN signing_message_receipts r ON r.logical=f.logical AND r.relay_hash=?1 AND a.allocation IS NULL
             WHERE a.routes=?1 OR (?2=0 AND a.allocation IS NULL AND r.logical IS NOT NULL)"
        )?;
        let mut rows = query.query(rusqlite::params![relay_hash.as_slice(), tally])?;
        let majority = |mask: u8| (mask & routes).count_ones() > routes.count_ones() / 2;
        let mut handed_off = BTreeSet::new();
        while let Some(row) = rows.next()? {
            let delivered = match row.get::<_, Option<u8>>(1)? {
                Some(done) => {
                    (done & 1 != 0 || majority(row.get(2)?))
                        && (done & 2 != 0 || majority(row.get(3)?))
                }
                None => row.get::<_, bool>(4)? || majority(row.get(5)?),
            };
            if delivered {
                handed_off.insert(row.get(0)?);
            }
        }
        Ok(handed_off)
    }
}
