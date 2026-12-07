//! Bounded, rebuildable coordination evidence for admitted immutable sessions.
//! No SQL row in this module can authorize nonce use or replace a journal claim.
#[cfg(test)]
use super::tally_projection_store::Fact;
use super::tally_projection_store::{
    Mutation, Plan, Prepared, RowKey, Scope as ProjectionScope, Table, Value,
};
use super::*;
use crate::{
    crypto::stream::StreamKey,
    motion::{
        sign_protocol::ManifestOffer, tally_codec::Id, tally_inventory::Head, tally_policy::Policy,
        tally_witness::MAX_HEADS,
    },
};
use roundtable_core::store::tally_evidence::{self as shared, Intake, Selection};
use rusqlite::params;
use std::collections::{BTreeSet, VecDeque};

/// Only derived block heights are retained, for the manifests the latest scan
/// visited. A scan visits every active manifest in turn, so a cache smaller
/// than the active set would evict each entry before it is asked for again
/// and decode every manifest on every scan. Instead a scan drops only the
/// entries it did not visit: the cache holds the active set, which the
/// journal bounds, and each entry is a digest and a few heights. Every visit
/// still enumerates the active journal rows and opens the currently protected
/// original before lookup.
#[derive(Default)]
pub(super) struct CreationHeights(std::cell::RefCell<Vec<HeightEntry>>);

struct HeightEntry {
    body_digest: Id,
    policy: Id,
    session: Option<admission::SessionIdentity>,
    heights: Vec<u32>,
    visited: bool,
}

/// Retain only immutable headers from at most four decoded manifests. Each
/// entry is bounded by the manifest decoder's 76-offer limit. Callers still
/// enumerate current active journal entries and read every protected original
/// before lookup; current policy, owner and retention candidates are not cached.
#[derive(Default)]
pub(super) struct ManifestHeaders(std::cell::RefCell<VecDeque<HeaderEntry>>);

struct HeaderEntry {
    body_digest: Id,
    session: Option<admission::SessionIdentity>,
    headers: Vec<crate::motion::tally_nonce::Header>,
}

impl ManifestHeaders {
    fn load(
        &self,
        session: Option<admission::SessionIdentity>,
        body: &[u8],
    ) -> Result<Vec<crate::motion::tally_nonce::Header>, LedgerError> {
        let body_digest = bitcoin::hashes::sha256::Hash::hash(body).to_byte_array();
        if let Some(entry) = self
            .0
            .borrow()
            .iter()
            .find(|entry| entry.session == session && entry.body_digest == body_digest)
        {
            return Ok(entry.headers.clone());
        }
        let manifest = admission::decode_session_manifest(body, session)?;
        let headers = manifest
            .offers
            .into_iter()
            .filter_map(|offer| match offer {
                ManifestOffer::Tally(offer) => Some(offer.header),
                _ => None,
            })
            .collect::<Vec<_>>();
        let mut entries = self.0.borrow_mut();
        if entries.len() == 4 {
            entries.pop_back();
        }
        entries.push_front(HeaderEntry {
            body_digest,
            session,
            headers: headers.clone(),
        });
        Ok(headers)
    }
}

fn insert_creation_height(heights: &mut BTreeSet<u32>, height: u32) -> Result<(), LedgerError> {
    heights.insert(height);
    if heights.len() > crate::table::tally_chain::MAX_CREATIONS {
        return Err(LedgerError::Capacity);
    }
    Ok(())
}

impl CreationHeights {
    /// Run one scan of the active manifests, then keep only what it visited.
    fn scan(&self, visit_all: impl FnOnce() -> Result<(), LedgerError>) -> Result<(), LedgerError> {
        for entry in self.0.borrow_mut().iter_mut() {
            entry.visited = false;
        }
        let result = visit_all();
        // An unfinished scan also drops what it did not reach: that costs
        // only a decode later, and keeps the cache within one active set.
        self.0.borrow_mut().retain(|entry| entry.visited);
        result
    }
    fn extend(
        &self,
        policy: &Policy,
        policy_id: Id,
        session: Option<admission::SessionIdentity>,
        body: &[u8],
        heights: &mut BTreeSet<u32>,
    ) -> Result<(), LedgerError> {
        let body_digest = bitcoin::hashes::sha256::Hash::hash(body).to_byte_array();
        if let Some(entry) = self.0.borrow_mut().iter_mut().find(|entry| {
            entry.policy == policy_id
                && entry.session == session
                && entry.body_digest == body_digest
        }) {
            entry.visited = true;
            for &height in &entry.heights {
                insert_creation_height(heights, height)?;
            }
            return Ok(());
        }
        let manifest = admission::decode_session_manifest(body, session)?;
        let mut found = Vec::new();
        for offer in &manifest.offers {
            if let ManifestOffer::Tally(offer) = offer {
                if offer.header.policy == policy_id {
                    offer
                        .header
                        .validate_for(policy)
                        .map_err(|_| LedgerError::ContextMismatch)?;
                    let height = offer.header.created_height;
                    insert_creation_height(heights, height)?;
                    if !found.contains(&height) {
                        found.push(height);
                    }
                }
            }
        }
        self.0.borrow_mut().push(HeightEntry {
            body_digest,
            policy: policy_id,
            session,
            heights: found,
            visited: true,
        });
        Ok(())
    }
}

/// Whether some kept record is at least as new as `sequence`.
fn covers(heads: &[Head], sequence: u64) -> bool {
    heads.iter().any(|h| h.checkpoint().sequence >= sequence)
}
/// A sequence as the store holds it. One too large to store is held as the largest value,
/// which is read as "never answers again".
fn stored_sequence(sequence: u64) -> i64 {
    i64::try_from(sequence).unwrap_or(i64::MAX)
}

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS tally_session_evidence_scopes (
 id BLOB PRIMARY KEY CHECK(length(id)=32),
 policy BLOB NOT NULL CHECK(length(policy)=32),
 owner INTEGER NOT NULL CHECK(owner BETWEEN 0 AND 19),
 incomplete INTEGER NOT NULL CHECK(incomplete IN (0,1)),
 UNIQUE(policy,owner)
) STRICT;
CREATE TABLE IF NOT EXISTS tally_session_evidence_lost (
 scope BLOB PRIMARY KEY CHECK(length(scope)=32),
 sequence INTEGER NOT NULL CHECK(sequence>0)
) STRICT;
CREATE TABLE IF NOT EXISTS tally_session_evidence_heads (
 id BLOB PRIMARY KEY CHECK(length(id)=32),
 scope BLOB NOT NULL CHECK(length(scope)=32),
 seal BLOB NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS tally_session_evidence_by_scope ON tally_session_evidence_heads(scope);
";
const SCOPE_BYTES: u64 = 1024;
fn scope(policy: Id, owner: u8) -> Id {
    shared::scope(policy, owner)
}
fn identity(scope: Id, head: &Head) -> Result<Id, LedgerError> {
    shared::identity(scope, head.logical()).map_err(|_| LedgerError::ContextMismatch)
}

#[must_use = "validate and apply on the original Ledger, or discard before invocation"]
/// Owned session projection candidate; preparation and validation require the
/// original Ledger. It contains no live authority or transferable writer lease.
pub struct SessionWrite(protocol_read::Read<Prepared<SessionChange>>);
impl SessionWrite {
    /// Read the exact plan after validating its original opening and revision.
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
            projection_task::Write::Session(self),
            readback,
            deadline,
        ))
    }
}
enum SessionChange {
    NoChange(Intake),
    /// A record was refused for lack of room. The member's history is marked, whether or
    /// not a history existed: a member's first record can be the one that does not fit.
    Incomplete {
        scope: Id,
        policy: Id,
        owner: u8,
        /// The refused record's sequence, as stored (see `stored_sequence`).
        sequence: i64,
    },
    Apply {
        scope: Id,
        policy: Id,
        owner: u8,
        exists: bool,
        incoming: Id,
        seal: Option<Vec<u8>>,
        charges: Vec<resource_usage::PeerSqlCharge>,
        removed: Vec<Id>,
        result: Intake,
    },
}

/// Parsing reuse for one Ledger opening. Storage presence, row identities,
/// completeness, policy eligibility and all live decisions are read afresh.
#[derive(Default)]
pub(super) struct DecodeCache(std::cell::RefCell<std::collections::VecDeque<DecodedHeads>>);
struct DecodedHeads {
    policy: Policy,
    stream: [u8; 32],
    plane: crate::crypto::stream::Plane,
    owner: u8,
    heads: Vec<Head>,
}
impl DecodedHeads {
    fn scope(&self, policy: &Policy, stream: &StreamKey, owner: u8) -> bool {
        &self.policy == policy
            && self.stream == stream.public().serialize()
            && self.plane == stream.plane()
            && self.owner == owner
    }
}
impl DecodeCache {
    // One maximum table includes twenty owner scopes. Keep ordinary small
    // sets together while preserving the previous four-full-scope head ceiling.
    // Every retained head is still bounded by Head::open; scope metadata has
    // a separate twenty-entry bound. Eviction only repeats authentication.
    const SCOPES: usize = 20;
    const HEADS: usize = 4 * MAX_HEADS;

    fn get(
        &self,
        policy: &Policy,
        stream: &StreamKey,
        owner: u8,
        rows: &[(Vec<u8>, Vec<u8>)],
    ) -> Option<Vec<Head>> {
        self.0
            .borrow()
            .iter()
            .find(|entry| {
                entry.scope(policy, stream, owner)
                    && entry.heads.len() == rows.len()
                    && entry
                        .heads
                        .iter()
                        .zip(rows)
                        .all(|(head, (_, seal))| head.seal() == seal)
            })
            .map(|entry| entry.heads.clone())
    }

    // A changed set still needs current row membership and identity checks.
    // Reuse only an exact seal already authenticated in this full scope.
    fn head(&self, policy: &Policy, stream: &StreamKey, owner: u8, seal: &[u8]) -> Option<Head> {
        self.0
            .borrow()
            .iter()
            .find(|entry| entry.scope(policy, stream, owner))
            .and_then(|entry| entry.heads.iter().find(|head| head.seal() == seal))
            .cloned()
    }

    fn put(&self, policy: &Policy, stream: &StreamKey, owner: u8, heads: Vec<Head>) {
        debug_assert!(heads.len() <= MAX_HEADS);
        let mut entries = self.0.borrow_mut();
        entries.retain(|entry| !entry.scope(policy, stream, owner));
        let mut retained_heads = entries.iter().map(|entry| entry.heads.len()).sum::<usize>();
        while entries.len() >= Self::SCOPES || retained_heads + heads.len() > Self::HEADS {
            let Some(old) = entries.pop_front() else {
                return;
            };
            retained_heads -= old.heads.len();
        }
        entries.push_back(DecodedHeads {
            policy: policy.clone(),
            stream: stream.public().serialize(),
            plane: stream.plane(),
            owner,
            heads,
        });
    }
}

impl Ledger {
    fn tally_evidence_scope(&self, policy: &Policy, owner: u8) -> Result<Id, LedgerError> {
        if owner as usize >= policy.roster.len()
            || self.tally_policy()?.as_ref() != Some(policy)
        {
            return Err(LedgerError::ContextMismatch);
        }
        Ok(scope(
            policy.id().map_err(|_| LedgerError::ContextMismatch)?,
            owner,
        ))
    }

    /// Read only active, admitted/locally bound manifests. Unsolicited offers
    /// cannot add work here. Every original blob is read through its current
    /// protected reference; a missing or unreadable original remains an error.
    fn visit_tally_active_manifest_bytes(
        &self,
        mut visit: impl FnMut(Option<admission::SessionIdentity>, &[u8]) -> Result<(), LedgerError>,
    ) -> Result<(), LedgerError> {
        let (sessions, templates) = self.with_journal_index(|i| {
            let active = |txid: &Id| {
                !i.fixed_acts.closed.contains(txid)
                    && i.lifecycle.proposal(txid).is_none_or(|p| !p.work_closed())
                    && i.fixed_acts
                        .payments
                        .payments
                        .get(txid)
                        .is_none_or(|p| p.completion.is_none())
            };
            let mut sessions = i
                .admission
                .fixed_by_proposer
                .iter()
                .filter(|((txid, _), id)| {
                    active(txid)
                        && i.admission
                            .entries
                            .get(*id)
                            .is_some_and(|e| e.phase == admission::Phase::Applied && !e.cleaned)
                })
                .map(|(key, _)| *key)
                .collect::<BTreeSet<_>>();
            for c in i.fixed_acts.capacity.values().filter(|c| active(&c.txid)) {
                sessions.extend(c.roots.keys().map(|seat| (c.txid, *seat)));
            }
            let mut templates = Vec::new();
            for p in i
                .fixed_acts
                .proposers
                .entries
                .values()
                .filter(|p| active(&p.txid))
            {
                // The unsigned immutable template already protects all offers.
                templates.push(p.plan.clone());
            }
            Ok((sessions, templates))
        })?;
        for reference in templates {
            let bytes = self.fixed_read(&reference)?;
            visit(None, &bytes)?;
        }
        for (txid, proposer) in sessions {
            let txid = Txid::from_byte_array(txid);
            let (expected, bytes) = self
                .fixed_session_manifest_observation(&txid, proposer)?
                .ok_or(LedgerError::ContextMismatch)?;
            visit(
                Some(admission::SessionIdentity {
                    txid,
                    proposer,
                    expected,
                }),
                &bytes,
            )?;
        }
        Ok(())
    }

    /// Add creation blocks required by other proposers' admitted work as well
    /// as local immutable templates. This is a bounded acquisition hint, never
    /// a chain observation or signing permission. Keep the existing per-read
    /// budget; overflow is explicit rather than silently dropping a header.
    pub(crate) fn tally_extend_session_creation_heights(
        &self,
        policy: &Policy,
        heights: &mut BTreeSet<u32>,
    ) -> Result<(), LedgerError> {
        let pid = policy.id().map_err(|_| LedgerError::ContextMismatch)?;
        self.session_height_cache.scan(|| {
            self.visit_tally_active_manifest_bytes(|session, body| {
                self.session_height_cache
                    .extend(policy, pid, session, body, heights)
            })
        })
    }

    /// Depend only on admitted/locally bound manifests. Unsolicited peer offers
    /// cannot pin an unbounded set of historic checkpoint seals.
    fn tally_referenced_headers(
        &self,
        policy: &Policy,
        owner: u8,
        relevant: &BTreeSet<Id>,
    ) -> Result<BTreeSet<Id>, LedgerError> {
        let pid = policy.id().map_err(|_| LedgerError::ContextMismatch)?;
        let mut headers = BTreeSet::new();
        self.visit_tally_active_manifest_bytes(|session, body| {
            for header in self.session_reference_cache.load(session, body)? {
                if header.policy == pid && header.owner == owner {
                    header
                        .validate_for(policy)
                        .map_err(|_| LedgerError::ContextMismatch)?;
                    let id = header.id().map_err(|_| LedgerError::ContextMismatch)?;
                    if relevant.contains(&id) {
                        headers.insert(id);
                    }
                }
            }
            Ok(())
        })?;
        Ok(headers)
    }

    /// Missing or unreadable data remains unknown; callers must never replace
    /// an error here with a default eligible resource.
    pub(crate) fn tally_session_heads(
        &self,
        policy: &Policy,
        stream: &StreamKey,
        owner: u8,
    ) -> Result<(bool, Vec<Head>), LedgerError> {
        // A record of this seat that is being held is one this device knows of and has not
        // kept: until it is taken in, the history is not whole, whatever the saved mark says.
        let (saved, heads) = self.tally_saved_session_heads(policy, stream, owner)?;
        let held = self
            .held_sequence_of(owner)
            .is_some_and(|held| !covers(&heads, held));
        Ok((saved || held, heads))
    }
    /// The newest sequence lost from this history, if one is recorded and can be reached.
    fn tally_lost_sequence(&self, sid: Id) -> Result<Option<u64>, LedgerError> {
        let lost: Option<i64> = self
            .store
            .connection
            .query_row(
                "SELECT sequence FROM tally_session_evidence_lost WHERE scope=?1",
                [sid.as_slice()],
                |r| r.get(0),
            )
            .optional()?;
        Ok(lost.filter(|lost| *lost < i64::MAX).map(|lost| lost as u64))
    }
    /// The kept records and the saved mark alone. Admission decides from these: a held
    /// record must not make its own later admission look like a refusal.
    fn tally_saved_session_heads(
        &self,
        policy: &Policy,
        stream: &StreamKey,
        owner: u8,
    ) -> Result<(bool, Vec<Head>), LedgerError> {
        let sid = self.tally_evidence_scope(policy, owner)?;
        let incomplete: Option<bool> = self
            .store
            .connection
            .query_row(
                "SELECT incomplete FROM tally_session_evidence_scopes WHERE id=?1",
                [sid.as_slice()],
                |r| r.get(0),
            )
            .optional()?;
        let mut query = self.store.connection.prepare(
            "SELECT id,seal FROM tally_session_evidence_heads WHERE scope=?1 ORDER BY id LIMIT ?2")?;
        let rows = query
            .query_map(params![sid.as_slice(), MAX_HEADS + 1], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        if rows.len() > MAX_HEADS || incomplete.is_none() && !rows.is_empty() {
            return Err(LedgerError::ContextMismatch);
        }
        let cached = self
            .session_head_decode_cache
            .get(policy, stream, owner, &rows);
        let reused = cached.is_some();
        let heads = match cached {
            Some(heads) => heads,
            None => rows
                .iter()
                .map(|(_, seal)| {
                    self.session_head_decode_cache
                        .head(policy, stream, owner, seal)
                        .map_or_else(
                            || {
                                Head::open(seal, stream, policy, owner)
                                    .map_err(|_| LedgerError::ContextMismatch)
                            },
                            Ok,
                        )
                })
                .collect::<Result<Vec<_>, _>>()?,
        };
        // Row identities and the current incomplete flag are not cached. A
        // deleted, substituted or malformed SQL projection cannot be hidden by
        // a previously authenticated seal, even when its bytes still match.
        for ((id, _), head) in rows.iter().zip(&heads) {
            if id.as_slice() != identity(sid, head)? {
                return Err(LedgerError::ContextMismatch);
            }
        }
        if !reused {
            self.session_head_decode_cache
                .put(policy, stream, owner, heads.clone());
        }
        #[cfg(any(test, feature = "test-support"))]
        crate::envelope::inventory_observer::record(
            policy,
            owner,
            incomplete.unwrap_or(true),
            &heads,
        );
        // A history that lost a record answers again once a kept record is at least as new
        // as the newest one lost. A record lists all of its author's windows, and the newest
        // kept record is never pruned, so from then on every window is read from a record
        // that postdates the loss (or is the lost record, taken in later). What stays lost
        // is which payment used the lost record's nonces; the judge answers that as unknown.
        // A mark with no number (none was written, or one too large to store) stays.
        let mut incomplete = incomplete.unwrap_or(true);
        if incomplete && !heads.is_empty() {
            if self
                .tally_lost_sequence(sid)?
                .is_some_and(|lost| covers(&heads, lost))
            {
                incomplete = false;
            }
        }
        Ok((incomplete, heads))
    }

    #[cfg(test)]
    pub(crate) fn tally_session_checkpoint(
        &mut self,
        policy: &Policy,
        stream: &StreamKey,
        owner: u8,
        seal: &[u8],
    ) -> Result<Intake, LedgerError> {
        let write = self.prepare_session_checkpoint(policy, stream, owner, seal)?;
        self.complete_session_checkpoint(write)
    }

    /// Capture native facts and quota decisions together. The owned candidate
    /// can cross a yield, but cannot be applied after any intervening revision.
    pub(crate) fn prepare_session_checkpoint(
        &self,
        policy: &Policy,
        stream: &StreamKey,
        owner: u8,
        seal: &[u8],
    ) -> Result<SessionWrite, LedgerError> {
        let incoming =
            Head::open(seal, stream, policy, owner).map_err(|_| LedgerError::ContextMismatch)?;
        self.protocol_read(|ledger| {
            let change = (|| {
                ledger.check_durable()?;
                let sid = ledger.tally_evidence_scope(policy, owner)?;
                let pid = policy.id().map_err(|_| LedgerError::ContextMismatch)?;
                let id = identity(sid, &incoming)?;
                let (incomplete, old) = ledger.tally_saved_session_heads(policy, stream, owner)?;
                let exists: bool = ledger
                    .store
                    .connection
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM tally_session_evidence_scopes WHERE id=?1)",
                        [sid.as_slice()],
                        |r| r.get(0),
                    )
                    .map_err(|_| LedgerError::Io)?;
                if old.iter().any(|h| identity(sid, h) == Ok(id)) {
                    return Ok(SessionChange::NoChange(Intake::Duplicate));
                }
                // References absent from every candidate head cannot affect the
                // retention result. Bound the detached reference set by that input,
                // without imposing a smaller limit on admitted proposal history.
                let relevant = old
                    .iter()
                    .chain(std::iter::once(&incoming))
                    .flat_map(|h| {
                        h.checkpoint()
                            .windows
                            .iter()
                            .map(|w| w.header)
                            .chain(h.checkpoint().delta.iter().map(|d| d.header))
                    })
                    .collect::<BTreeSet<_>>();
                let referenced = ledger.tally_referenced_headers(policy, owner, &relevant)?;
                let inventory = ledger
                    .tally_inventory_headers(policy, stream, owner)?
                    .intersection(&relevant)
                    .copied()
                    .collect();
                let heads = old.iter().map(|h| h.logical().clone()).collect::<Vec<_>>();
                let selection = shared::select_with_inventory(
                    policy,
                    owner,
                    &heads,
                    incoming.logical(),
                    &referenced,
                    &inventory,
                )
                .map_err(|_| LedgerError::ContextMismatch)?;
                let Selection::Changed {
                    incoming: id,
                    keep,
                    removed,
                    conflict,
                } = selection
                else {
                    return Ok(SessionChange::NoChange(Intake::Duplicate));
                };
                let mut charges = Vec::new();
                if !exists {
                    charges.push(resource_usage::PeerSqlCharge {
                        id: sid,
                        owner,
                        bytes: SCOPE_BYTES,
                    });
                }
                if keep.contains(&id) {
                    charges.push(resource_usage::PeerSqlCharge {
                        id,
                        owner,
                        bytes: seal.len() as u64 + 1024,
                    });
                }
                ledger.capacity_check.set(None);
                let admission = if keep.len() > MAX_HEADS {
                    Err(LedgerError::Capacity)
                } else {
                    charges
                        .iter()
                        .try_fold(Vec::new(), |mut previous, c| {
                            ledger.preflight_peer_sql_charge(
                                c,
                                &previous,
                                policy.roster.len() as u8,
                            )?;
                            previous.push(c.clone());
                            Ok(previous)
                        })
                        .map(|_| ())
                };
                match admission {
                    Ok(()) => ledger.release_held_record(&id),
                    Err(LedgerError::Capacity) => {
                        // No room now may be room in a moment. The record is offered again
                        // for a bounded time (RECORD_HOLD) before it is given up. While held
                        // nothing is written, the pump does not record it as read, and this
                        // seat's history answers as incomplete (see tally_session_heads).
                        // The limit on kept records does not pass with time: a record
                        // over it is given up at once.
                        let sequence = incoming.checkpoint().sequence;
                        if keep.len() <= MAX_HEADS
                            && ledger.hold_refused_record(id, owner, sequence)
                        {
                            ledger.note_record_refusal(owner, false, false);
                            return Ok(SessionChange::NoChange(Intake::Full));
                        }
                        ledger.release_held_record(&id);
                        ledger.note_record_refusal(owner, keep.len() > MAX_HEADS, true);
                        // The mark is one small row for a seat of the table, written without
                        // a charge: it is what records that a charge was refused, and there
                        // are never more of them than members.
                        return Ok(SessionChange::Incomplete {
                            scope: sid,
                            policy: pid,
                            owner,
                            sequence: stored_sequence(sequence),
                        });
                    }
                    Err(error) => return Err(error),
                }
                Ok(SessionChange::Apply {
                    scope: sid,
                    policy: pid,
                    owner,
                    exists,
                    incoming: id,
                    seal: keep.contains(&id).then(|| seal.to_vec()),
                    charges,
                    removed,
                    result: if conflict {
                        Intake::Conflict
                    } else if incomplete
                        && exists
                        && !(keep.contains(&id)
                            && ledger
                                .tally_lost_sequence(sid)?
                                .is_some_and(|lost| incoming.checkpoint().sequence >= lost))
                    {
                        // Still missing a record newer than this one.
                        Intake::Full
                    } else {
                        Intake::Added
                    },
                })
            })()?;
            ledger.session_prepared(policy, owner, &incoming, change)
        })
        .map(SessionWrite)
    }

    fn session_prepared(
        &self,
        policy: &Policy,
        owner: u8,
        incoming: &Head,
        change: SessionChange,
    ) -> Result<Prepared<SessionChange>, LedgerError> {
        let pid = policy.id().map_err(|_| LedgerError::ContextMismatch)?;
        let scope = ProjectionScope::Session { policy: pid, owner };
        let sid = scope.id().map_err(|_| LedgerError::ContextMismatch)?;
        let incoming_id = identity(sid, incoming)?;
        let before = self.projection_rows(
            scope,
            &[RowKey {
                table: Table::SessionHead,
                id: incoming_id,
            }],
        )?;
        let mut after = before.clone();
        let mut replace = |table, id, value| {
            after
                .replace(RowKey { table, id }, value)
                .map_err(|_| LedgerError::ContextMismatch)
        };
        let (outcome, mutation) = match &change {
            SessionChange::NoChange(outcome) => (*outcome, Mutation::NoChange),
            SessionChange::Incomplete { scope, .. } => {
                replace(
                    Table::SessionScope,
                    *scope,
                    Some(
                        Value::session(pid, owner, true)
                            .map_err(|_| LedgerError::ContextMismatch)?,
                    ),
                )?;
                (Intake::Full, Mutation::Transaction)
            }
            SessionChange::Apply {
                scope,
                policy,
                owner,
                exists,
                incoming,
                seal,
                charges,
                removed,
                result,
            } => {
                if !exists {
                    replace(
                        Table::SessionScope,
                        *scope,
                        Some(
                            Value::session(*policy, *owner, false)
                                .map_err(|_| LedgerError::ContextMismatch)?,
                        ),
                    )?;
                }
                for c in charges {
                    replace(
                        Table::Charge,
                        c.id,
                        Some(
                            Value::charge(c.owner, c.bytes)
                                .map_err(|_| LedgerError::ContextMismatch)?,
                        ),
                    )?;
                }
                if let Some(seal) = seal {
                    replace(
                        Table::SessionHead,
                        *incoming,
                        Some(Value::head(*scope, seal).map_err(|_| LedgerError::ContextMismatch)?),
                    )?;
                }
                for id in removed {
                    replace(Table::SessionHead, *id, None)?;
                    replace(Table::Charge, *id, None)?;
                }
                (*result, Mutation::Transaction)
            }
        };
        let plan = Plan::new(incoming.seal(), &before, &after, outcome, mutation)
            .map_err(|_| LedgerError::ContextMismatch)?;
        Ok(Prepared {
            change,
            expected: after,
            plan,
        })
    }

    /// Serialized original-owner turn. Validation and transaction invocation
    /// are adjacent; no new reads, renewed deadline or implicit retry intervene.
    #[cfg(test)]
    pub(crate) fn complete_session_checkpoint(
        &mut self,
        write: SessionWrite,
    ) -> Result<Intake, LedgerError> {
        self.complete_session_checkpoint_fact(write)
            .map(|fact| fact.plan().outcome())
    }
    #[cfg(test)]
    pub(crate) fn complete_session_checkpoint_fact(
        &mut self,
        write: SessionWrite,
    ) -> Result<Fact, LedgerError> {
        self.complete_session_checkpoint_report(write).into_result()
    }
    pub(crate) fn complete_session_checkpoint_report(
        &mut self,
        write: SessionWrite,
    ) -> ProjectionReport {
        let prepared = match write.0.into_current(self) {
            Ok(prepared) => prepared,
            Err(error) => return ProjectionReport::not_invoked(error),
        };
        self.complete_projection(prepared, |tx, change| match change {
            SessionChange::NoChange(_) => Err(LedgerError::ContextMismatch),
            SessionChange::Incomplete {
                scope,
                policy,
                owner,
                sequence,
            } => {
                    tx.execute(
                        "INSERT INTO tally_session_evidence_scopes(id,policy,owner,incomplete) VALUES(?1,?2,?3,1)
                         ON CONFLICT(id) DO UPDATE SET incomplete=1",
                        params![scope.as_slice(), policy.as_slice(), owner],
                    )
                    .map_err(|_| LedgerError::Io)?;
                    // With the mark, in one write: the newest sequence lost. It only rises.
                    tx.execute(
                        "INSERT INTO tally_session_evidence_lost(scope,sequence) VALUES(?1,?2)
                         ON CONFLICT(scope) DO UPDATE SET sequence=MAX(sequence,excluded.sequence)",
                        params![scope.as_slice(), sequence],
                    )
                    .map_err(|_| LedgerError::Io)?;
                    Ok(())
            }
            SessionChange::Apply {
                scope,
                policy,
                owner,
                exists,
                incoming,
                seal,
                charges,
                removed,
                result: _,
            } => {
                    if !exists {
                        tx.execute("INSERT INTO tally_session_evidence_scopes(id,policy,owner,incomplete) VALUES(?1,?2,?3,0)",
                            params![scope.as_slice(), policy.as_slice(), owner]).map_err(|_| LedgerError::Io)?;
                    }
                    for c in &charges {
                        tx.execute("INSERT INTO peer_sql_charges(id,owner,bytes) VALUES(?1,?2,?3)", params![c.id.as_slice(),c.owner,c.bytes]).map_err(|_| LedgerError::Io)?;
                    }
                    if let Some(seal) = &seal {
                        tx.execute("INSERT INTO tally_session_evidence_heads(id,scope,seal) VALUES(?1,?2,?3)", params![incoming.as_slice(),scope.as_slice(),seal]).map_err(|_| LedgerError::Io)?;
                    }
                    for removed in &removed {
                        tx.execute("DELETE FROM tally_session_evidence_heads WHERE id=?1 AND scope=?2", params![removed.as_slice(),scope.as_slice()]).map_err(|_| LedgerError::Io)?;
                        tx.execute("DELETE FROM peer_sql_charges WHERE id=?1", [removed.as_slice()]).map_err(|_| LedgerError::Io)?;
                    }
                    Ok(())
            }
        })
    }
}

#[cfg(test)]
pub(crate) fn referenced_headers_for_test(
    ledger: &Ledger,
    policy: &Policy,
    owner: u8,
    relevant: &BTreeSet<Id>,
) -> Result<BTreeSet<Id>, LedgerError> {
    ledger.tally_referenced_headers(policy, owner, relevant)
}

#[cfg(test)]
pub(crate) fn check_reference_cache_binding(ledger: &Ledger, txid: Txid) {
    let (expected, body) = ledger
        .fixed_session_manifest_observation(&txid, 0)
        .unwrap()
        .unwrap();
    let identity = admission::SessionIdentity {
        expected,
        txid,
        proposer: 0,
    };
    let cache = ManifestHeaders::default();
    let template = cache.load(None, &body).unwrap();
    let headers = cache.load(Some(identity), &body).unwrap();
    assert_eq!(template, headers);
    for changed in [
        admission::SessionIdentity {
            expected: [0; 32],
            ..identity
        },
        admission::SessionIdentity {
            txid: Txid::all_zeros(),
            ..identity
        },
        admission::SessionIdentity {
            proposer: 1,
            ..identity
        },
    ] {
        assert_eq!(
            cache.load(Some(changed), &body),
            Err(LedgerError::ContextMismatch)
        );
    }
    let mut altered = body.clone();
    *altered.last_mut().unwrap() ^= 1;
    assert_eq!(
        cache.load(Some(identity), &altered),
        Err(LedgerError::ContextMismatch)
    );
    // Unsigned templates deliberately have a distinct key from bound sessions.
    // Vary only the bounded memo to exercise eviction without changing any offer
    // or installing these templates into a wallet.
    let mut manifest = crate::motion::sign_protocol::Manifest::decode(&body).unwrap();
    for i in 0..5 {
        manifest.proposal.memo = format!("header-cache-eviction-{i}");
        let bytes = manifest.encode().unwrap();
        assert_eq!(cache.load(None, &bytes).unwrap(), headers);
        assert!(cache.0.borrow().len() <= 4);
    }
    let before = admission::test_session_manifest_decodes();
    assert_eq!(cache.load(Some(identity), &body).unwrap(), headers);
    assert_eq!(admission::test_session_manifest_decodes(), before + 1);
    assert_eq!(cache.load(Some(identity), &body).unwrap(), headers);
    assert_eq!(admission::test_session_manifest_decodes(), before + 1);
}

/// A scan of more active manifests than any fixed cache size decodes each
/// once; scanning the same set again decodes nothing; a manifest that left
/// the active set is dropped and decoded again if it returns.
#[cfg(test)]
pub(crate) fn check_height_cache_holds_scanned_set(ledger: &Ledger, policy: &Policy, txid: Txid) {
    let (_, body) = ledger
        .fixed_session_manifest_observation(&txid, 0)
        .unwrap()
        .unwrap();
    // Vary only the memo: distinct bodies with the same offers.
    let mut manifest = crate::motion::sign_protocol::Manifest::decode(&body).unwrap();
    let bodies = (0..6)
        .map(|i| {
            manifest.proposal.memo = format!("height-cache-scan-{i}");
            manifest.encode().unwrap()
        })
        .collect::<Vec<_>>();
    let cache = CreationHeights::default();
    let pid = policy.id().unwrap();
    let scan = |bodies: &[Vec<u8>]| {
        let mut heights = BTreeSet::new();
        cache
            .scan(|| {
                for body in bodies {
                    cache.extend(policy, pid, None, body, &mut heights)?;
                }
                Ok(())
            })
            .map(|()| heights)
    };
    let before = admission::test_session_manifest_decodes();
    let heights = scan(&bodies).unwrap();
    assert!(heights.contains(&149));
    assert_eq!(admission::test_session_manifest_decodes(), before + 6);
    for _ in 0..3 {
        assert_eq!(scan(&bodies).unwrap(), heights);
    }
    assert_eq!(admission::test_session_manifest_decodes(), before + 6);
    assert_eq!(cache.0.borrow().len(), 6);
    assert_eq!(scan(&bodies[..2]).unwrap(), heights);
    assert_eq!(cache.0.borrow().len(), 2);
    assert_eq!(admission::test_session_manifest_decodes(), before + 6);
    assert_eq!(scan(&bodies).unwrap(), heights);
    assert_eq!(admission::test_session_manifest_decodes(), before + 10);
    // A scan that stops early keeps only what it reached. A cut-off body
    // cannot decode.
    let mut altered = bodies[3].clone();
    altered.pop();
    let mut stopped = bodies[..3].to_vec();
    stopped.push(altered);
    stopped.extend_from_slice(&bodies[4..]);
    assert!(scan(&stopped).is_err());
    assert_eq!(cache.0.borrow().len(), 3);
}

#[cfg(test)]
pub(crate) fn check_height_cache_binding(ledger: &Ledger, policy: &Policy, txid: Txid) {
    let proposer = 0;
    let (expected, body) = ledger
        .fixed_session_manifest_observation(&txid, proposer)
        .unwrap()
        .unwrap();
    let identity = admission::SessionIdentity {
        expected,
        txid,
        proposer,
    };
    let cache = CreationHeights::default();
    let pid = policy.id().unwrap();
    let read = |session, bytes: &[u8]| {
        let mut heights = BTreeSet::new();
        cache.extend(policy, pid, Some(session), bytes, &mut heights)?;
        Ok::<_, LedgerError>(heights)
    };
    let mut template = BTreeSet::new();
    cache
        .extend(policy, pid, None, &body, &mut template)
        .unwrap();
    assert!(matches!(
        read(
            admission::SessionIdentity {
                expected: [0; 32],
                ..identity
            },
            &body
        ),
        Err(LedgerError::ContextMismatch)
    ));
    let heights = read(identity, &body).unwrap();
    assert_eq!(template, heights);
    assert!(heights.contains(&149));
    for changed in [
        admission::SessionIdentity {
            proposer: 1,
            ..identity
        },
        admission::SessionIdentity {
            txid: Txid::all_zeros(),
            ..identity
        },
        admission::SessionIdentity {
            expected: [0; 32],
            ..identity
        },
    ] {
        assert!(matches!(
            read(changed, &body),
            Err(LedgerError::ContextMismatch)
        ));
    }
    let mut altered = body.clone();
    *altered.last_mut().unwrap() ^= 1;
    assert!(matches!(
        read(identity, &altered),
        Err(LedgerError::ContextMismatch)
    ));
    assert_eq!(read(identity, &body).unwrap(), heights);
}
