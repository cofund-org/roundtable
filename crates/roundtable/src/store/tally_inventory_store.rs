//! Bounded, charged peer evidence; this cache never authorizes private work.
use super::tally_projection_store::{
    Fact, Mutation, Plan, Prepared, RowKey, Scope as ProjectionScope, Table, Value,
};
use super::*;
use crate::{
    crypto::stream::StreamKey,
    motion::{
        tally_codec::{tagged, Id},
        tally_inventory::{Head, Inventory, MAX_STATE},
        tally_nonce::Offer,
        tally_policy::Policy,
    },
    table::tally_chain::View,
};
use rusqlite::params;

pub(crate) const SCHEMA:&str="
CREATE TABLE IF NOT EXISTS tally_peer_inventory (
 id BLOB PRIMARY KEY CHECK(length(id)=32), policy BLOB NOT NULL CHECK(length(policy)=32),
 owner INTEGER NOT NULL CHECK(owner BETWEEN 0 AND 19), proposer INTEGER NOT NULL CHECK(proposer BETWEEN 0 AND 19),
 body BLOB NOT NULL, UNIQUE(policy,owner,proposer)
) STRICT;
CREATE TABLE IF NOT EXISTS tally_supply_announcements (
 allocation BLOB PRIMARY KEY REFERENCES fixed_owned_offers(window) ON DELETE CASCADE,
 head BLOB NOT NULL CHECK(length(head)=32), routes BLOB NOT NULL CHECK(length(routes)=32),
 queued_at INTEGER NOT NULL CHECK(queued_at>=0),
 offer_event BLOB NOT NULL CHECK(length(offer_event)=32),
 head_event BLOB NOT NULL CHECK(length(head_event)=32),
 acknowledged INTEGER NOT NULL DEFAULT 0 CHECK(acknowledged BETWEEN 0 AND 3)
) STRICT;
";
const MAX_POLICIES: usize = 8;
const CHARGE: u64 = MAX_STATE as u64 + 4096;

/// One synchronous scan of an immutably borrowed Ledger. Only the common
/// policy binding is shared; each owner still reads its current SQL bytes.
/// This value cannot survive a mutable ledger operation or grant signing.
struct PeerRead<'a> {
    ledger: &'a Ledger,
    policy: &'a Policy,
    stream: &'a StreamKey,
    proposer: u8,
    policy_id: Id,
}

impl PeerRead<'_> {
    fn load(&self, owner: u8) -> Result<Inventory, LedgerError> {
        if owner as usize >= self.policy.roster.len() || owner == self.proposer {
            return Err(LedgerError::ContextMismatch);
        }
        let bytes: Option<Vec<u8>> = self
            .ledger
            .store
            .connection
            .query_row(
                "SELECT body FROM tally_peer_inventory WHERE id=?1",
                [identity(self.policy_id, owner, self.proposer).as_slice()],
                |r| r.get(0),
            )
            .optional()?;
        let Some(bytes) = bytes else {
            return Ok(Inventory::default());
        };
        self.ledger.inventory_decode_cache.load(
            self.policy,
            self.stream,
            owner,
            self.proposer,
            bytes,
        )
    }
}

/// Bounded parsing reuse for one Ledger opening. Every lookup follows a fresh
/// SQL row and current wallet/configuration checks. Only exact authenticated
/// bytes and their full decoding scope are reusable; availability, negative
/// evidence, protected assignments and live relay proofs are never cached here.
#[derive(Default)]
pub(super) struct DecodeCache(std::cell::RefCell<std::collections::VecDeque<Decoded>>);
struct Decoded {
    policy: Policy,
    stream: [u8; 32],
    plane: crate::crypto::stream::Plane,
    owner: u8,
    proposer: u8,
    bytes: Vec<u8>,
    inventory: Inventory,
}
impl Decoded {
    fn scope(&self, policy: &Policy, stream: &StreamKey, owner: u8, proposer: u8) -> bool {
        &self.policy == policy
            && self.stream == stream.public().serialize()
            && self.plane == stream.plane()
            && self.owner == owner
            && self.proposer == proposer
    }
}
impl DecodeCache {
    // One 20-member MuSig2 table has 19 peers. Keep its ordinary small rows
    // together without increasing the previous four-full-row encoded budget.
    // Large rows and other scopes may still evict; a miss only repeats decoding.
    const ENTRIES: usize = 19;
    const BYTES: usize = 4 * MAX_STATE;
    fn load(
        &self,
        policy: &Policy,
        stream: &StreamKey,
        owner: u8,
        proposer: u8,
        bytes: Vec<u8>,
    ) -> Result<Inventory, LedgerError> {
        if let Some(inventory) = self.get(policy, stream, owner, proposer, &bytes) {
            return Ok(inventory);
        }
        let inventory = Inventory::decode(&bytes, stream, policy, owner, proposer)
            .map_err(|_| LedgerError::ContextMismatch)?;
        self.put(policy, stream, owner, proposer, bytes, inventory.clone());
        Ok(inventory)
    }
    fn get(
        &self,
        policy: &Policy,
        stream: &StreamKey,
        owner: u8,
        proposer: u8,
        bytes: &[u8],
    ) -> Option<Inventory> {
        self.0
            .borrow()
            .iter()
            .find(|entry| entry.scope(policy, stream, owner, proposer) && entry.bytes == bytes)
            .map(|entry| entry.inventory.clone())
    }
    fn put(
        &self,
        policy: &Policy,
        stream: &StreamKey,
        owner: u8,
        proposer: u8,
        bytes: Vec<u8>,
        inventory: Inventory,
    ) {
        if bytes.len() > MAX_STATE {
            return;
        }
        let mut entries = self.0.borrow_mut();
        entries.retain(|entry| !entry.scope(policy, stream, owner, proposer));
        let mut retained_bytes = entries.iter().map(|entry| entry.bytes.len()).sum::<usize>();
        while entries.len() >= Self::ENTRIES || retained_bytes + bytes.len() > Self::BYTES {
            let Some(old) = entries.pop_front() else {
                return;
            };
            retained_bytes -= old.bytes.len();
        }
        entries.push_back(Decoded {
            policy: policy.clone(),
            stream: stream.public().serialize(),
            plane: stream.plane(),
            owner,
            proposer,
            bytes,
            inventory,
        });
    }
}

pub(crate) use roundtable_core::store::tally_evidence::Intake;
/// Selection advice, including why an otherwise nonempty inventory was fenced.
/// A conflict must not become indistinguishable from ordinary slot exhaustion.
pub(crate) struct PeerSupply {
    pub candidates: Vec<(u8, Offer, u32)>,
    pub conflicted: bool,
    pub incomplete: bool,
}
fn identity(policy: Id, owner: u8, proposer: u8) -> Id {
    let mut bytes = policy.to_vec();
    bytes.extend([owner, proposer]);
    tagged(b"Roundtable/Tally/peer-inventory", &bytes)
}
#[must_use = "validate and apply on the original Ledger, or discard before invocation"]
/// Owned inventory projection candidate. This carries neither live authority
/// nor the original Ledger's writer lease.
pub struct InventoryWrite(protocol_read::Read<Prepared<InventoryChange>>);
impl InventoryWrite {
    /// Validate the original opening/revision and return its exact plan.
    /// This performs storage I/O and belongs on the owning worker.
    pub fn plan(&self, ledger: &Ledger) -> Result<Plan, LedgerError> {
        Ok(self.0.current(ledger)?.plan)
    }
    /// Retain readback and completion independently before invoking this write.
    /// The host must retain the flight and separately admit the live operation.
    pub fn bind(
        self,
        ledger: &Ledger,
        key: roundtable_core::runtime::identity::ProjectionKey,
        deadline: roundtable_core::runtime::time::Deadline,
    ) -> Result<(ProjectionTask, ProjectionFlight), LedgerError> {
        let readback =
            ProjectionReadback::prepared(self.0.current(ledger)?, ledger.history_identity(), key)?;
        Ok(projection_task::bind(
            projection_task::Write::Inventory(self),
            readback,
            deadline,
        ))
    }
}
enum InventoryChange {
    NoChange(Intake),
    Apply {
        id: Id,
        policy: Id,
        owner: u8,
        proposer: u8,
        body: Vec<u8>,
        exists: bool,
        result: Intake,
    },
}
impl Ledger {
    /// Only already admitted, bounded inventory rows can retain pre-proposal
    /// retirement evidence. Decode/authenticate rows even for historical policy
    /// scopes; this read neither changes inventory nor grants signing authority.
    pub(crate) fn tally_inventory_headers(
        &self,
        policy: &Policy,
        stream: &StreamKey,
        owner: u8,
    ) -> Result<BTreeSet<Id>, LedgerError> {
        let pid = policy.id().map_err(|_| LedgerError::ContextMismatch)?;
        let mut query = self.store.connection.prepare(
            "SELECT proposer,body FROM tally_peer_inventory WHERE policy=?1 AND owner=?2 ORDER BY proposer LIMIT ?3",
        )?;
        let rows = query
            .query_map(
                params![pid.as_slice(), owner, policy.roster.len() + 1],
                |r| Ok((r.get::<_, u8>(0)?, r.get::<_, Vec<u8>>(1)?)),
            )?;
        let mut headers = BTreeSet::new();
        for (i, row) in rows.enumerate() {
            let (proposer, body) = row?;
            if i >= policy.roster.len()
                || proposer as usize >= policy.roster.len()
                || proposer == owner
            {
                return Err(LedgerError::ContextMismatch);
            }
            // Reuse only authentication of these exact current row bytes and
            // scope. Row enumeration, bounds and the retained set remain live.
            let state = self
                .inventory_decode_cache
                .load(policy, stream, owner, proposer, body)?;
            headers.extend(state.retained_headers());
        }
        Ok(headers)
    }
    fn tally_wallet_scope(&self, wallet: [u8; 32]) -> Result<bool, LedgerError> {
        Ok(self
            .operating_context()?
            .is_some_and(|context| context.wallet_id == wallet))
    }
    fn tally_peer_scope(&self, policy: &Policy, proposer: u8) -> Result<Id, LedgerError> {
        policy
            .validate()
            .map_err(|_| LedgerError::ContextMismatch)?;
        if proposer as usize >= policy.roster.len()
            || self.current_configuration_id()? != Some(policy.configuration)
            || !self.tally_wallet_scope(policy.wallet)?
        {
            return Err(LedgerError::ContextMismatch);
        }
        policy.id().map_err(|_| LedgerError::ContextMismatch)
    }
    /// Read-only exact public offers for preprocessing qualification. Cached
    /// checkpoint coverage here is not a fresh read or signing authority.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn tally_test_peer_preprocessing(
        &self,
        policy: &Policy,
        stream: &StreamKey,
        owner: u8,
        proposer: u8,
    ) -> Result<Vec<Offer>, LedgerError> {
        Ok(self
            .tally_peer_load(policy, stream, owner, proposer)?
            .available()
            .map_err(|_| LedgerError::ContextMismatch)?
            .into_iter()
            .map(|(offer, _)| offer)
            .collect())
    }
    fn tally_peer_load(
        &self,
        policy: &Policy,
        stream: &StreamKey,
        owner: u8,
        proposer: u8,
    ) -> Result<Inventory, LedgerError> {
        self.tally_peer_read(policy, stream, proposer)?.load(owner)
    }
    fn tally_peer_read<'a>(
        &'a self,
        policy: &'a Policy,
        stream: &'a StreamKey,
        proposer: u8,
    ) -> Result<PeerRead<'a>, LedgerError> {
        Ok(PeerRead {
            ledger: self,
            policy,
            stream,
            proposer,
            policy_id: self.tally_peer_scope(policy, proposer)?,
        })
    }
    fn tally_inventory_change(
        &self,
        policy: &Policy,
        owner: u8,
        proposer: u8,
        state: &Inventory,
    ) -> Result<InventoryChange, LedgerError> {
        self.check_durable()?;
        let pid = self.tally_peer_scope(policy, proposer)?;
        let id = identity(pid, owner, proposer);
        let bytes = state.encode().map_err(|_| LedgerError::ContextMismatch)?;
        let exists: bool = self
            .store
            .connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM tally_peer_inventory WHERE id=?1)",
                [id.as_slice()],
                |r| r.get(0),
            )?;
        if !exists {
            let (policies,known):(usize,bool)=self.store.connection.query_row("SELECT COUNT(DISTINCT policy),EXISTS(SELECT 1 FROM tally_peer_inventory WHERE policy=?1) FROM tally_peer_inventory",[pid.as_slice()],|r|Ok((r.get(0)?,r.get(1)?)))?;
            if !known && policies >= MAX_POLICIES {
                return Ok(InventoryChange::NoChange(Intake::Full));
            }
            let charge = resource_usage::PeerSqlCharge {
                id,
                owner,
                bytes: CHARGE,
            };
            match self.preflight_peer_sql_charge(&charge, &[], policy.roster.len() as u8) {
                Ok(_) => {}
                Err(LedgerError::Capacity) => return Ok(InventoryChange::NoChange(Intake::Full)),
                Err(e) => return Err(e),
            }
        }
        Ok(InventoryChange::Apply {
            id,
            policy: pid,
            owner,
            proposer,
            body: bytes,
            exists,
            result: if state.conflicted() {
                Intake::Conflict
            } else {
                Intake::Added
            },
        })
    }

    #[cfg(test)]
    pub(crate) fn complete_peer_inventory(
        &mut self,
        write: InventoryWrite,
    ) -> Result<Intake, LedgerError> {
        self.complete_peer_inventory_fact(write)
            .map(|fact| fact.plan().outcome())
    }

    #[cfg(test)]
    pub(crate) fn complete_peer_inventory_fact(
        &mut self,
        write: InventoryWrite,
    ) -> Result<Fact, LedgerError> {
        self.complete_peer_inventory_report(write).into_result()
    }
    pub(crate) fn complete_peer_inventory_report(
        &mut self,
        write: InventoryWrite,
    ) -> ProjectionReport {
        let prepared = match write.0.into_current(self) {
            Ok(prepared) => prepared,
            Err(error) => return ProjectionReport::not_invoked(error),
        };
        self.complete_projection(prepared, |tx, change| match change {
            InventoryChange::NoChange(_) => Err(LedgerError::ContextMismatch),
            InventoryChange::Apply {
                id,
                policy,
                owner,
                proposer,
                body,
                exists,
                result: _,
            } => {
                    if !exists { tx.execute("INSERT INTO peer_sql_charges(id,owner,bytes) VALUES(?1,?2,?3)",params![id.as_slice(),owner,CHARGE]).map_err(|_|LedgerError::Io)?; }
                    tx.execute("INSERT INTO tally_peer_inventory(id,policy,owner,proposer,body) VALUES(?1,?2,?3,?4,?5) ON CONFLICT(id) DO UPDATE SET body=excluded.body",params![id.as_slice(),policy.as_slice(),owner,proposer,body]).map_err(|_|LedgerError::Io)?;
                    Ok(())
            }
        })
    }

    fn inventory_prepared(
        &self,
        policy: &Policy,
        owner: u8,
        proposer: u8,
        request: &[u8],
        change: InventoryChange,
    ) -> Result<Prepared<InventoryChange>, LedgerError> {
        let pid = policy.id().map_err(|_| LedgerError::ContextMismatch)?;
        let scope = ProjectionScope::Inventory {
            policy: pid,
            owner,
            proposer,
        };
        let before = self.projection_rows(scope, &[])?;
        let mut after = before.clone();
        let (outcome, mutation) = match &change {
            InventoryChange::NoChange(outcome) => (*outcome, Mutation::NoChange),
            InventoryChange::Apply {
                id,
                policy,
                owner,
                proposer,
                body,
                exists,
                result,
            } => {
                after
                    .replace(
                        RowKey {
                            table: Table::Inventory,
                            id: *id,
                        },
                        Some(
                            Value::inventory(*policy, *owner, *proposer, body)
                                .map_err(|_| LedgerError::ContextMismatch)?,
                        ),
                    )
                    .map_err(|_| LedgerError::ContextMismatch)?;
                if !exists {
                    after
                        .replace(
                            RowKey {
                                table: Table::Charge,
                                id: *id,
                            },
                            Some(
                                Value::charge(*owner, CHARGE)
                                    .map_err(|_| LedgerError::ContextMismatch)?,
                            ),
                        )
                        .map_err(|_| LedgerError::ContextMismatch)?;
                }
                (*result, Mutation::Transaction)
            }
        };
        let plan = Plan::new(request, &before, &after, outcome, mutation)
            .map_err(|_| LedgerError::ContextMismatch)?;
        Ok(Prepared {
            change,
            expected: after,
            plan,
        })
    }
    #[cfg(test)]
    pub(crate) fn tally_peer_offer(
        &mut self,
        policy: &Policy,
        stream: &StreamKey,
        proposer: u8,
        body: &[u8],
    ) -> Result<Intake, LedgerError> {
        TallyIntake::offer(self, policy, stream, proposer, body)?.complete(self)
    }
    pub(crate) fn prepare_inventory_offer(
        &self,
        policy: &Policy,
        stream: &StreamKey,
        proposer: u8,
        body: &[u8],
    ) -> Result<InventoryWrite, LedgerError> {
        let offer = Offer::decode(body).map_err(|_| LedgerError::ContextMismatch)?;
        let owner = offer.header.owner;
        self.protocol_read(|ledger| {
            let mut state = ledger.tally_peer_load(policy, stream, owner, proposer)?;
            let change = if !state
                .observe_offer(offer, policy, owner, proposer)
                .map_err(|_| LedgerError::ContextMismatch)?
            {
                InventoryChange::NoChange(if state.conflicted() {
                    Intake::Conflict
                } else {
                    Intake::Duplicate
                })
            } else {
                ledger.tally_inventory_change(policy, owner, proposer, &state)?
            };
            ledger.inventory_prepared(policy, owner, proposer, body, change)
        })
        .map(InventoryWrite)
    }
    pub(crate) fn prepare_inventory_head(
        &self,
        policy: &Policy,
        stream: &StreamKey,
        proposer: u8,
        owner: u8,
        head: Head,
    ) -> Result<InventoryWrite, LedgerError> {
        head.checkpoint()
            .validate_for(policy, owner)
            .map_err(|_| LedgerError::ContextMismatch)?;
        let request = head.seal().to_vec();
        self.protocol_read(|ledger| {
            let mut state = ledger.tally_peer_load(policy, stream, owner, proposer)?;
            let change = if !state
                .observe_head(head)
                .map_err(|_| LedgerError::ContextMismatch)?
            {
                InventoryChange::NoChange(if state.conflicted() {
                    Intake::Conflict
                } else {
                    Intake::Duplicate
                })
            } else {
                ledger.tally_inventory_change(policy, owner, proposer, &state)?
            };
            ledger.inventory_prepared(policy, owner, proposer, &request, change)
        })
        .map(InventoryWrite)
    }
    #[cfg(test)]
    pub(crate) fn tally_peer_original(
        &mut self,
        policy: &Policy,
        stream: &StreamKey,
        proposer: u8,
        original: &crate::envelope::tally::Original,
    ) -> Result<Intake, LedgerError> {
        let owner = policy
            .roster
            .iter()
            .position(|p| p.0 == original.checkpoint().owner)
            .ok_or(LedgerError::ContextMismatch)? as u8;
        self.tally_peer_checkpoint(policy, stream, proposer, owner, original.seal())
    }
    #[cfg(test)]
    pub(crate) fn tally_peer_checkpoint(
        &mut self,
        policy: &Policy,
        stream: &StreamKey,
        proposer: u8,
        owner: u8,
        seal: &[u8],
    ) -> Result<Intake, LedgerError> {
        self.prepare_tally_peer_checkpoint(policy, stream, proposer, owner, seal)?
            .complete(self)
    }
    pub(crate) fn prepare_tally_peer_checkpoint(
        &self,
        policy: &Policy,
        stream: &StreamKey,
        proposer: u8,
        owner: u8,
        seal: &[u8],
    ) -> Result<TallyIntake, LedgerError> {
        let head =
            Head::open(seal, stream, policy, owner).map_err(|_| LedgerError::ContextMismatch)?;
        let session = self.tally_policy()?.is_some();
        // Inventory preparation happens only after the session's exact receipt.
        Ok(TallyIntake::peer(
            self, policy, stream, proposer, owner, head, session,
        ))
    }
    pub(crate) fn tally_peer_candidates(
        &self,
        policy: &Policy,
        stream: &StreamKey,
        proposer: u8,
        view: &View,
    ) -> Result<Vec<(u8, Offer, u32)>, LedgerError> {
        Ok(self
            .tally_peer_supply(policy, stream, proposer, view)?
            .candidates)
    }
    pub(crate) fn tally_peer_supply(
        &self,
        policy: &Policy,
        stream: &StreamKey,
        proposer: u8,
        view: &View,
    ) -> Result<PeerSupply, LedgerError> {
        let peers = self.tally_peer_read(policy, stream, proposer)?;
        view.creation(policy)
            .map_err(|_| LedgerError::ContextMismatch)?;
        let assigned = self.with_journal_index(|i| Ok(i.fixed_acts.proposers.assigned.clone()))?;
        let mut result = Vec::new();
        let mut conflicted = false;
        let mut incomplete = false;
        let session_evidence = self.tally_policy()?.is_some();
        for owner in 0..policy.roster.len() as u8 {
            if owner == proposer {
                continue;
            }
            let mut state = peers.load(owner)?;
            // Session evidence commits before inventory in ordinary intake and
            // can also arrive through repair alone. A later refused stage must
            // not let this older positive cache hide known negative evidence.
            if session_evidence
                && !state
                    .available()
                    .map_err(|_| LedgerError::ContextMismatch)?
                    .is_empty()
            {
                let (unknown, heads) = self.tally_session_heads(policy, stream, owner)?;
                if unknown {
                    incomplete = true;
                    continue;
                }
                state = state
                    .restricted_by(&heads)
                    .map_err(|_| LedgerError::ContextMismatch)?;
            }
            conflicted |= state.conflicted();
            for (offer, mut free) in state
                .available()
                .map_err(|_| LedgerError::ContextMismatch)?
            {
                if view.naming_eligible(&offer.header, policy).is_err() {
                    continue;
                }
                let header = offer
                    .header
                    .id()
                    .map_err(|_| LedgerError::ContextMismatch)?;
                let handle = header[..16]
                    .try_into()
                    .map_err(|_| LedgerError::ContextMismatch)?;
                free &= !assigned.get(&(owner, handle)).copied().unwrap_or(0);
                if free != 0 {
                    result.push((owner, offer, free));
                }
            }
        }
        Ok(PeerSupply {
            candidates: result,
            conflicted,
            incomplete,
        })
    }
    #[cfg(test)]
    pub(crate) fn tally_peer_reservations(
        &self,
        policy: &Policy,
        stream: &StreamKey,
        proposer: u8,
        owner: u8,
    ) -> Result<Vec<(Id, Id, Id, u32)>, LedgerError> {
        Ok(self
            .tally_peer_load(policy, stream, owner, proposer)?
            .current_reservations())
    }
    /// A recorded plan wins over every later cache update. First selection is
    /// advisory and must follow current peer reads in the application controller.
    pub(crate) fn tally_proposer_plan(
        &self,
        context: &crate::motion::signing_context::Context,
        proposal: crate::motion::sign_protocol::Proposal,
        policy: &Policy,
        stream: &StreamKey,
        view: &View,
    ) -> Result<Option<crate::motion::signing_context::PreparedProposal>, LedgerError> {
        let txid = proposal.txid().map_err(|_| LedgerError::ContextMismatch)?;
        if let Some(held) = self.fixed_proposer_for_payment(&txid, proposal.proposer)? {
            return context
                .restore_tally_proposal(&self.fixed_read(&held.plan)?, policy)
                .map(Some)
                .map_err(|_| LedgerError::ContextMismatch);
        }
        let held = self.tally_peer_candidates(policy, stream, proposal.proposer, view)?;
        let selected =
            crate::motion::nonce_selection::select_tally(context.profile(), policy, view, &held)
                .map_err(|e| match e {
                    crate::motion::signing_layout::Error::Capacity => LedgerError::Capacity,
                    _ => LedgerError::ContextMismatch,
                })?;
        let Some(selected) = selected else {
            return Ok(None);
        };
        let offers = selected
            .offers
            .into_iter()
            .map(|o| match o {
                crate::motion::sign_protocol::ManifestOffer::Tally(o) => Ok(o),
                _ => Err(LedgerError::ContextMismatch),
            })
            .collect::<Result<Vec<_>, _>>()?;
        context
            .prepare_tally_proposal(proposal, offers, selected.groups, policy, view)
            .map(Some)
            .map_err(|_| LedgerError::ContextMismatch)
    }
    #[cfg(test)]
    /// Configuration changes may discard advisory evidence; protected local
    /// allocation and immutable-plan history is not part of this cache.
    pub(crate) fn tally_forget_peer_policy(&mut self, policy: Id) -> Result<(), LedgerError> {
        self.transaction(|tx|{
            tx.execute("DELETE FROM peer_sql_charges WHERE id IN (SELECT id FROM tally_peer_inventory WHERE policy=?1)",[policy.as_slice()])?;
            tx.execute("DELETE FROM tally_peer_inventory WHERE policy=?1",[policy.as_slice()])?;Ok(())
        })
    }
}

impl Ledger {
    pub(crate) fn tally_peer_head(
        &self,
        policy: &Policy,
        stream: &StreamKey,
        owner: u8,
        proposer: u8,
    ) -> Result<Option<Id>, LedgerError> {
        self.tally_peer_load(policy, stream, owner, proposer)?
            .head_digest()
            .map_err(|_| LedgerError::ContextMismatch)
    }
    pub(crate) fn tally_peer_creation_heights(
        &self,
        policy: &Policy,
        stream: &StreamKey,
        proposer: u8,
    ) -> Result<Vec<u32>, LedgerError> {
        let peers = self.tally_peer_read(policy, stream, proposer)?;
        let mut result = std::collections::BTreeSet::new();
        for owner in 0..policy.roster.len() as u8 {
            if owner == proposer {
                continue;
            }
            for (offer, _) in peers
                .load(owner)?
                .available()
                .map_err(|_| LedgerError::ContextMismatch)?
            {
                result.insert(offer.header.created_height);
            }
        }
        Ok(result.into_iter().collect())
    }
}

#[cfg(test)]
mod decode_cache_tests {
    use super::*;
    use bitcoin::secp256k1::{Secp256k1, SecretKey};

    #[test]
    fn tally_inventory_decode_cache_bounds_count_and_bytes() {
        let secp = Secp256k1::new();
        let policy = Policy {
            network: [1; 32],
            wallet: [2; 32],
            configuration: [3; 32],
            history: [4; 32],
            relays: vec!["wss://r.example/".into()],
            roster: (1..=20)
                .map(|n| {
                    let key = SecretKey::from_slice(&[n; 32])
                        .unwrap()
                        .x_only_public_key(&secp)
                        .0
                        .serialize();
                    (key, key)
                })
                .collect(),
            page: 128,
            max_page: 1024,
            max_pages: 512,
            max_events: 8192,
            max_bytes: 67108864,
            timeout_ms: 120000,
            timing: crate::motion::tally_policy::Timing::from_interval(600).unwrap(),
        };
        policy.validate().unwrap();
        let stream = StreamKey::derive(
            crate::crypto::stream::Plane::Table,
            &[5; 32],
            &policy.wallet,
        )
        .unwrap();
        let cache = DecodeCache::default();
        // Cache-only payloads exercise resource policy. The separate ledger
        // regression authenticates real checkpoint seals and current SQL rows.
        for owner in 1..20 {
            cache.put(
                &policy,
                &stream,
                owner,
                0,
                vec![owner; 32],
                Inventory::default(),
            );
        }
        assert_eq!(cache.0.borrow().len(), 19);
        assert!((1..20).all(|owner| cache
            .get(&policy, &stream, owner, 0, &[owner; 32])
            .is_some()));
        cache.put(&policy, &stream, 0, 1, vec![20; 32], Inventory::default());
        assert_eq!(cache.0.borrow().len(), 19);
        assert!(cache.get(&policy, &stream, 1, 0, &[1; 32]).is_none());
        cache.0.borrow_mut().clear();
        for owner in 1..=5 {
            cache.put(
                &policy,
                &stream,
                owner,
                0,
                vec![owner; MAX_STATE],
                Inventory::default(),
            );
            let entries = cache.0.borrow();
            assert!(entries.len() <= 19);
            assert!(entries.iter().map(|e| e.bytes.len()).sum::<usize>() <= 4 * MAX_STATE);
        }
        assert_eq!(cache.0.borrow().len(), 4);
        assert!(cache
            .get(&policy, &stream, 1, 0, &vec![1; MAX_STATE])
            .is_none());
        // Replacement releases its old charge before a later insertion.
        cache.put(&policy, &stream, 2, 0, vec![2; 32], Inventory::default());
        cache.put(
            &policy,
            &stream,
            6,
            0,
            vec![6; MAX_STATE - 32],
            Inventory::default(),
        );
        assert_eq!(cache.0.borrow().len(), 5);
        assert_eq!(
            cache
                .0
                .borrow()
                .iter()
                .map(|e| e.bytes.len())
                .sum::<usize>(),
            4 * MAX_STATE
        );
        cache.put(
            &policy,
            &stream,
            7,
            0,
            vec![7; MAX_STATE + 1],
            Inventory::default(),
        );
        assert_eq!(cache.0.borrow().len(), 5);
        assert_eq!(
            cache
                .0
                .borrow()
                .iter()
                .map(|e| e.bytes.len())
                .sum::<usize>(),
            4 * MAX_STATE
        );
    }
}
