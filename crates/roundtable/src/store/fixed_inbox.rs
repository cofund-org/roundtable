//! Bounded authenticated fixed-session inbox. Whole objects reserve their tail
//! on first admission, so later fragments do not compete for optional space.
use super::*;
use crate::envelope::open::Opened;
use crate::envelope::payload::Payload;
use crate::motion::nonce_window::Scheme;
use crate::motion::sign_protocol::{self, Approval, Fragment};
use bitcoin::secp256k1::XOnlyPublicKey;
use rusqlite::params;

pub(crate) const SCHEMA:&str="
CREATE TABLE IF NOT EXISTS fixed_inbox_slots (
 slot BLOB PRIMARY KEY CHECK(length(slot)=32),author INTEGER NOT NULL CHECK(author BETWEEN 0 AND 19),
 kind INTEGER NOT NULL CHECK(kind BETWEEN 1 AND 3),txid BLOB NOT NULL CHECK(length(txid)=32),
 object BLOB NOT NULL CHECK(length(object)=32),parts INTEGER NOT NULL CHECK(parts BETWEEN 1 AND 16),
 length INTEGER NOT NULL CHECK(length>=1),reserved INTEGER NOT NULL CHECK(reserved>=0),
 used INTEGER NOT NULL CHECK(used>=0 AND used<=reserved),received INTEGER NOT NULL,
 state INTEGER NOT NULL DEFAULT 0 CHECK(state BETWEEN 0 AND 3),
 installation BLOB CHECK(installation IS NULL OR length(installation)=32),
 generation BLOB CHECK(generation IS NULL OR length(generation)=8),
 sealed_at BLOB CHECK(sealed_at IS NULL OR length(sealed_at)=8),
 mask INTEGER CHECK(mask IS NULL OR mask BETWEEN 1 AND 4294967295),
 CHECK((kind=3)=(installation IS NOT NULL AND generation IS NOT NULL AND sealed_at IS NOT NULL AND mask IS NOT NULL))
) STRICT;
CREATE TABLE IF NOT EXISTS fixed_inbox_parts (
 slot BLOB NOT NULL REFERENCES fixed_inbox_slots(slot) ON DELETE CASCADE,
 part INTEGER NOT NULL CHECK(part BETWEEN 0 AND 15),value BLOB NOT NULL CHECK(length(value)=32),
 body BLOB NOT NULL,seal BLOB NOT NULL,logical BLOB NOT NULL CHECK(length(logical)=32),
 PRIMARY KEY(slot,part)
) STRICT;
CREATE INDEX IF NOT EXISTS fixed_inbox_author ON fixed_inbox_slots(author,state,received);
CREATE INDEX IF NOT EXISTS fixed_inbox_session ON fixed_inbox_slots(txid,kind,object,author);
CREATE TABLE IF NOT EXISTS fixed_owned_offers (
 window BLOB PRIMARY KEY CHECK(length(window)=16),body BLOB NOT NULL,seal BLOB NOT NULL,
 logical BLOB NOT NULL CHECK(length(logical)=32),queued INTEGER NOT NULL DEFAULT 0 CHECK(queued IN (0,1))
) STRICT;
";
const ROW_ALLOWANCE: u64 = 2048;
const OBJECTS_PER_AUTHOR: usize = 8;
const OFFERS_PER_AUTHOR: usize = 8;
/// Offers a proposer keeps ready per author.
const OFFERS_KEPT: usize = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Intake {
    Added,
    Duplicate,
    Conflict,
    Full,
    /// The payment is settled here (S17); nothing was stored or charged.
    Settled,
    /// An owner's nonce offer this device has used up, or that ranks below
    /// the offers it already keeps from that owner (FR15). Nothing was stored
    /// or charged, and it cannot take the owner's places.
    Stale,
}

/// What an owner signed about one of its nonce windows. A proposer keeps and
/// uses an owner's offers by these facts, never by when a copy arrived: any
/// member can forward the owner's genuine older offers (FR15).
#[derive(Clone, Copy, Debug)]
pub(crate) struct OfferRank {
    window: [u8; 16],
    installation: [u8; 32],
    generation: u64,
    /// The owner's seal time. Only it can order two installations.
    sealed_at: u64,
    mask: u32,
}

/// One kept or waiting offer of one owner, with its rank facts. `slot` is
/// `None` for an offer still arriving.
struct HeldOffer {
    slot: Option<[u8; 32]>,
    promoted: bool,
    rank: OfferRank,
    received: u64,
    rowid: i64,
}

/// This owner's kept and waiting offers, with the facts it signed.
fn owner_offers(sql: &rusqlite::Connection, author: u8) -> Result<Vec<HeldOffer>, LedgerError> {
    let mut q = sql
        .prepare("SELECT slot,state,installation,generation,sealed_at,mask,object,received,rowid FROM fixed_inbox_slots WHERE author=?1 AND kind=3 AND state IN (0,1)")?;
    let rows = q
        .query_map([author], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, u8>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, Vec<u8>>(3)?,
                r.get::<_, Vec<u8>>(4)?,
                r.get::<_, u32>(5)?,
                r.get::<_, Vec<u8>>(6)?,
                r.get::<_, u64>(7)?,
                r.get::<_, i64>(8)?,
            ))
        })?;
    let invalid = || LedgerError::ContextMismatch;
    let mut offers = Vec::new();
    for row in rows {
        let (slot, state, installation, generation, sealed_at, mask, object, received, rowid) =
            row?;
        offers.push(HeldOffer {
            slot: Some(slot.try_into().map_err(|_| invalid())?),
            promoted: state == 1,
            rank: OfferRank {
                window: object
                    .get(..16)
                    .and_then(|w| w.try_into().ok())
                    .ok_or_else(invalid)?,
                installation: installation.try_into().map_err(|_| invalid())?,
                generation: u64::from_be_bytes(generation.try_into().map_err(|_| invalid())?),
                sealed_at: u64::from_be_bytes(sealed_at.try_into().map_err(|_| invalid())?),
                mask,
            },
            received,
            rowid,
        });
    }
    Ok(offers)
}

/// Delete one offer row and return its owner's charge.
fn drop_offer(sql: &rusqlite::Connection, slot: &[u8; 32]) -> Result<(), LedgerError> {
    sql.execute(
        "DELETE FROM fixed_inbox_slots WHERE slot=?1 AND kind=3",
        [slot.as_slice()],
    )?;
    sql.execute(
        "DELETE FROM peer_sql_charges WHERE id=?1",
        [slot.as_slice()],
    )?;
    Ok(())
}

/// Newest first: the owner's most recently sealed installation, then the
/// highest generation within it. The owner signed every fact used, so no
/// forwarder or relay can move an offer up.
fn newest_first(offers: &mut [HeldOffer]) {
    let mut sealed = std::collections::BTreeMap::<[u8; 32], u64>::new();
    for o in offers.iter() {
        let at = sealed.entry(o.rank.installation).or_default();
        *at = (*at).max(o.rank.sealed_at);
    }
    offers.sort_by(|a, b| {
        sealed[&b.rank.installation]
            .cmp(&sealed[&a.rank.installation])
            .then(b.rank.installation.cmp(&a.rank.installation))
            .then(b.rank.generation.cmp(&a.rank.generation))
            .then(b.rank.window.cmp(&a.rank.window))
    });
}

enum Room {
    Take,
    Stale,
    Full,
    Replace([u8; 32]),
}

/// These fields are independently held table facts, never sender claims.
pub(crate) struct Table<'a> {
    pub wallet: [u8; 32],
    pub configuration: [u8; 32],
    pub scheme: Scheme,
    pub owners: &'a [XOnlyPublicKey],
    pub local: Option<u8>,
}

pub(crate) struct Candidate {
    slot: [u8; 32],
    author: u8,
    kind: u8,
    txid: Txid,
    object: [u8; 32],
    part: u8,
    parts: u8,
    length: usize,
    body: Vec<u8>,
    seal: Vec<u8>,
    logical: [u8; 32],
    value: [u8; 32],
    reserve: u64,
    rank: Option<OfferRank>,
}

#[derive(Clone, Eq, PartialEq)]
pub(crate) struct Object {
    pub slot: [u8; 32],
    pub author: u8,
    pub kind: u8,
    pub txid: Txid,
    pub body: Vec<u8>,
    pub originals: Vec<Vec<u8>>,
}
impl Object {
    /// SQL is a cache. Reauthenticate originals before using a reloaded body;
    /// structural decoding alone never establishes proposer or signer identity.
    pub(crate) fn verify_origins(
        &self,
        stream: &crate::crypto::stream::StreamKey,
        table: &Table<'_>,
    ) -> Result<(), LedgerError> {
        if self.originals.is_empty() || self.originals.len() > sign_protocol::MAX_FRAGMENTS {
            return Err(LedgerError::ContextMismatch);
        }
        let mut frames = Vec::new();
        for index in 0..self.originals.len() {
            frames.push(self.verify_origin(index, stream, table)?);
        }
        self.verify_original_bodies(frames)
    }
    /// One authenticated frame. The caller must still verify the complete
    /// ordered body, under the same immutable table and stream, before use.
    pub(crate) fn verify_origin(
        &self,
        index: usize,
        stream: &crate::crypto::stream::StreamKey,
        table: &Table<'_>,
    ) -> Result<Vec<u8>, LedgerError> {
        if self.originals.is_empty() || self.originals.len() > sign_protocol::MAX_FRAGMENTS {
            return Err(LedgerError::ContextMismatch);
        }
        let seal = self
            .originals
            .get(index)
            .ok_or(LedgerError::ContextMismatch)?;
        let opened = crate::envelope::open::open_seal(stream, &table.wallet, seal)
            .map_err(|_| LedgerError::ContextMismatch)?;
        let candidate = Candidate::prepare(&opened, table)?.ok_or(LedgerError::ContextMismatch)?;
        if candidate.slot != self.slot
            || candidate.author != self.author
            || candidate.kind != self.kind
            || candidate.txid != self.txid
            || !candidate.authentic_offer()
        {
            return Err(LedgerError::ContextMismatch);
        }
        Ok(candidate.body)
    }
    pub(crate) fn verify_original_bodies(
        &self,
        mut frames: Vec<Vec<u8>>,
    ) -> Result<(), LedgerError> {
        if frames.len() != self.originals.len() || frames.is_empty() {
            return Err(LedgerError::ContextMismatch);
        }
        let body = if self.kind == 2 {
            let parts = frames
                .iter()
                .map(|b| Fragment::decode(b))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| LedgerError::ContextMismatch)?;
            Fragment::assemble(self.author, &parts).map_err(|_| LedgerError::ContextMismatch)?
        } else {
            if frames.len() != 1 {
                return Err(LedgerError::ContextMismatch);
            }
            frames.remove(0)
        };
        if body != self.body {
            return Err(LedgerError::ContextMismatch);
        }
        Ok(())
    }
}
impl Candidate {
    /// The caller opened/authenticated the original seal before this check.
    pub(crate) fn prepare(opened: &Opened, table: &Table<'_>) -> Result<Option<Self>, LedgerError> {
        let Payload::FixedSigning {
            wallet_id,
            unsigned_txid,
            body,
        } = &opened.payload
        else {
            return Err(LedgerError::ContextMismatch);
        };
        if *wallet_id != table.wallet
            || table.owners.len() > 20
            || table
                .local
                .is_some_and(|seat| seat as usize >= table.owners.len())
            || opened.seal_json.len() > crate::socket::event::MAX_EVENT_BYTES
        {
            return Err(LedgerError::ContextMismatch);
        }
        let author = table
            .owners
            .iter()
            .position(|key| *key == opened.author)
            .ok_or(LedgerError::ContextMismatch)? as u8;
        let mut rank = None;
        let (kind, object, part, parts, length) = match body.get(1) {
            Some(1) => {
                let a = Approval::decode(body).map_err(|_| LedgerError::ContextMismatch)?;
                if a.author != author {
                    return Err(LedgerError::ContextMismatch);
                }
                (1, a.manifest, 0, 1, body.len())
            }
            Some(2) => {
                let f = Fragment::decode(body).map_err(|_| LedgerError::ContextMismatch)?;
                if f.author != author {
                    return Err(LedgerError::ContextMismatch);
                }
                (
                    2,
                    f.object,
                    f.index,
                    (f.length as usize).div_ceil(sign_protocol::FRAGMENT_BYTES) as u8,
                    f.length as usize,
                )
            }
            Some(3) => {
                let o =
                    sign_protocol::decode_offer(body).map_err(|_| LedgerError::ContextMismatch)?;
                let s = &o.descriptor.scope;
                if s.wallet != table.wallet
                    || s.configuration != table.configuration
                    || s.scheme != table.scheme
                    || s.owner != opened.author.serialize()
                    || s.proposer as usize >= table.owners.len()
                    || s.proposer == author
                    || *unsigned_txid != Txid::all_zeros()
                {
                    return Err(LedgerError::ContextMismatch);
                }
                if Some(s.proposer) != table.local {
                    return Ok(None);
                }
                rank = Some(OfferRank {
                    window: o.descriptor.id(),
                    installation: o.descriptor.installation,
                    generation: o.descriptor.generation,
                    sealed_at: opened.sealed_at,
                    mask: o.descriptor.full_mask(),
                });
                (3, o.descriptor.commitment(), 0, 1, body.len())
            }
            _ => return Err(LedgerError::ContextMismatch),
        };
        if kind != 3 && *unsigned_txid == Txid::all_zeros() {
            return Err(LedgerError::ContextMismatch);
        }
        let mut identity = vec![kind, author];
        identity.extend(unsigned_txid.to_byte_array());
        identity.extend(object);
        let slot = sign_protocol::digest(b"inbox-slot", &identity);
        let value = if kind == 3 {
            sign_protocol::decode_offer(body)
                .map_err(|_| LedgerError::ContextMismatch)?
                .commitment()
                .ok_or(LedgerError::ContextMismatch)?
        } else {
            sign_protocol::digest(b"inbox-value", body)
        };
        let reserve = length as u64
            + u64::from(parts)
                * (crate::socket::event::MAX_EVENT_BYTES as u64 + ROW_ALLOWANCE + 40);
        Ok(Some(Self {
            slot,
            author,
            kind,
            txid: *unsigned_txid,
            object,
            part,
            parts,
            length,
            body: body.clone(),
            seal: opened.seal_json.clone(),
            logical: opened.logical_id,
            value,
            reserve,
            rank,
        }))
    }
    fn authentic_offer(&self) -> bool {
        self.kind != 3
            || sign_protocol::decode_offer(&self.body).is_ok_and(|o| o.verify(&o.descriptor.scope))
    }
}

fn window_has_active_work(
    index: &crate::store::proposal_journal::JournalIndex,
    window: [u8; 16],
) -> bool {
    index.tally_allocation_needed(window)
        || index.fixed_acts.acts.values().any(|act| {
            !act.tally_profile
                && !index.fixed_acts.closed.contains(&act.txid)
                && act.plan.claims.iter().any(|(id, _)| *id == window)
        })
}

fn delete_own_offer(sql: &rusqlite::Transaction<'_>, window: [u8; 16]) -> Result<(), LedgerError> {
    sql.execute(
        "DELETE FROM outbox WHERE nonce_allocation=?1",
        [window.as_slice()],
    )?;
    sql.execute(
        "DELETE FROM fixed_owned_offers WHERE window=?1",
        [window.as_slice()],
    )?;
    Ok(())
}

impl Ledger {
    /// Entries of this owner's windows that this device, as their proposer,
    /// already allocated. Protected in the journal; eviction never clears it.
    fn fixed_offer_assigned(
        &self,
        author: u8,
    ) -> Result<std::collections::BTreeMap<[u8; 16], u32>, LedgerError> {
        self.with_journal_index(|i| {
            Ok(i.fixed_acts
                .proposers
                .assigned
                .range((author, [0; 16])..=(author, [0xff; 16]))
                .map(|((_, window), mask)| (*window, *mask))
                .collect())
        })
    }
    /// FR15: whether an owner's newly arriving offer may wait here. One whose
    /// window this device used up, or that ranks below every offer it keeps
    /// from that owner, is stale. A full queue gives way only to a newer offer.
    fn fixed_offer_room(&self, author: u8, rank: &OfferRank) -> Result<Room, LedgerError> {
        let assigned = self.fixed_offer_assigned(author)?;
        let used = |r: &OfferRank| assigned.get(&r.window).copied().unwrap_or(0);
        if used(rank) == rank.mask {
            return Ok(Room::Stale);
        }
        let mut offers = owner_offers(&self.store.connection, author)?;
        // A used-up kept offer holds no place; it goes first.
        offers.retain(|o| !o.promoted || used(&o.rank) != o.rank.mask);
        offers.push(HeldOffer {
            slot: None,
            promoted: false,
            rank: *rank,
            received: u64::MAX,
            rowid: i64::MAX,
        });
        newest_first(&mut offers);
        let position = offers
            .iter()
            .position(|o| o.slot.is_none())
            .ok_or(LedgerError::ContextMismatch)?;
        if offers[..position].iter().filter(|o| o.promoted).count() >= OFFERS_KEPT {
            return Ok(Room::Stale);
        }
        let waiting = offers
            .iter()
            .enumerate()
            .filter_map(|(at, o)| {
                (!o.promoted)
                    .then_some(o.slot.map(|slot| (at, slot)))
                    .flatten()
            })
            .collect::<Vec<_>>();
        if waiting.len() < OFFERS_PER_AUTHOR {
            return Ok(Room::Take);
        }
        Ok(match waiting.last() {
            Some((at, slot)) if *at > position => Room::Replace(*slot),
            _ => Room::Full,
        })
    }
    pub(crate) fn fixed_window_has_active_work(
        &self,
        window: [u8; 16],
    ) -> Result<bool, LedgerError> {
        self.with_journal_index(|index| Ok(window_has_active_work(index, window)))
    }

    pub(crate) fn fixed_drop_retired_offer(&mut self, window: [u8; 16]) -> Result<(), LedgerError> {
        if self.with_journal_index(|index| Ok(index.nonce_windows.windows.contains_key(&window)))? {
            return Err(LedgerError::ContextMismatch);
        }
        self.transaction(|sql| delete_own_offer(sql, window))
    }

    /// Recover public offer rows left after their protected cleanup committed.
    /// A retained allocation, tally header or signing obligation still owns its row.
    pub(super) fn recover_own_offer_cache(&mut self) -> Result<(), LedgerError> {
        let stale = self.with_journal_index(|index| {
            let mut query = self
                .store
                .connection
                .prepare("SELECT window FROM fixed_owned_offers")?;
            let mut rows = query.query([])?;
            let mut stale = Vec::new();
            while let Some(row) = rows.next()? {
                let window = row.get::<_, [u8; 16]>(0)?;
                if !index.nonce_windows.windows.contains_key(&window)
                    && !index
                        .tally_supply
                        .windows
                        .values()
                        .any(|s| s.allocation == window)
                    && !window_has_active_work(index, window)
                {
                    stale.push(window);
                }
            }
            Ok(stale)
        })?;
        if stale.is_empty() {
            return Ok(());
        }
        let removal = self.transaction_report(|sql| {
            for window in stale {
                delete_own_offer(sql, window)?;
            }
            Ok(())
        });
        match removal {
            // SQLite proved the optional deletion rolled back. The inert rows
            // remain available for cleanup on the next open.
            transaction::Transaction::Aborted(LedgerError::Io) => Ok(()),
            result => result.into_result(),
        }
    }

    pub(crate) fn fixed_offer_is_owed(&self, window: [u8; 16]) -> Result<bool, LedgerError> {
        self.store
            .connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM outbox WHERE nonce_allocation=?1)",
                [window.as_slice()],
                |r| r.get(0),
            )
            .map_err(|_| LedgerError::Io)
    }
    pub(crate) fn fixed_own_offer_queued(&self, window: [u8; 16]) -> Result<bool, LedgerError> {
        Ok(self
            .store
            .connection
            .query_row(
                "SELECT queued FROM fixed_owned_offers WHERE window=?1",
                [window.as_slice()],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(false))
    }
    #[allow(clippy::type_complexity)]
    pub(crate) fn fixed_own_offer(
        &self,
        window: [u8; 16],
    ) -> Result<Option<(Vec<u8>, Vec<u8>)>, LedgerError> {
        self.store
            .connection
            .query_row(
                "SELECT body,seal FROM fixed_owned_offers WHERE window=?1",
                [window.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|_| LedgerError::Io)
    }
    pub(crate) fn fixed_save_own_offer(
        &self,
        offer: &crate::motion::nonce_window::Offer,
        opened: &Opened,
    ) -> Result<(), LedgerError> {
        let body = sign_protocol::encode_offer(offer).map_err(|_| LedgerError::ContextMismatch)?;
        let window = offer.descriptor.id();
        let expected = Payload::FixedSigning {
            wallet_id: offer.descriptor.scope.wallet,
            unsigned_txid: Txid::all_zeros(),
            body: body.clone(),
        };
        if opened.payload != expected
            || opened.author.serialize() != offer.descriptor.scope.owner
            || !offer.verify(&offer.descriptor.scope)
        {
            return Err(LedgerError::ContextMismatch);
        }
        if let Some((old, seal)) = self.fixed_own_offer(window)? {
            return if old == body && seal == opened.seal_json {
                Ok(())
            } else {
                Err(LedgerError::ContextMismatch)
            };
        }
        let owned = self
            .nonce_windows()?
            .windows
            .get(&window)
            .cloned()
            .ok_or(LedgerError::ContextMismatch)?;
        if owned.descriptor != offer.descriptor || owned.retired.is_some() {
            return Err(LedgerError::ContextMismatch);
        }
        self.preflight_optional_sql(
            (body.len() + opened.seal_json.len() + ROW_ALLOWANCE as usize) as u64,
        )?;
        self.transaction(|tx| {
            tx.execute(
                "INSERT INTO fixed_owned_offers(window,body,seal,logical) VALUES(?1,?2,?3,?4)",
                params![
                    window.as_slice(),
                    body,
                    opened.seal_json,
                    opened.logical_id.as_slice()
                ],
            )?;
            Ok(())
        })
    }
    /// Keep a bounded local supply cache. Allocation history is separately
    /// protected in the journal; evicting an offer cannot make its used entries
    /// available again. Which offers stay is decided by what their owner
    /// signed, used-up ones first (FR15); arrival order decides nothing.
    pub(crate) fn fixed_promote_offer(&self, slot: [u8; 32]) -> Result<(), LedgerError> {
        let object = self.fixed_read_object(slot)?;
        if object.kind != 3 {
            return Err(LedgerError::ContextMismatch);
        }
        let offer =
            sign_protocol::decode_offer(&object.body).map_err(|_| LedgerError::ContextMismatch)?;
        let used = self.with_journal_index(|i| {
            Ok(i.fixed_acts
                .proposers
                .assigned
                .get(&(object.author, offer.descriptor.id()))
                .copied()
                .unwrap_or(0))
        })?;
        if used == offer.descriptor.full_mask() {
            return self.fixed_inbox_outcome(slot, false);
        }
        let assigned = self.fixed_offer_assigned(object.author)?;
        // A nonce offer can make an existing approved payment's one own
        // session possible. Coalesce hints for at most the active payment cap;
        // the protected approval and original delivery deadline still govern.
        let planning = self.with_journal_index(|i| {
            Ok(i.fixed_acts
                .active
                .iter()
                .filter_map(|id| {
                    let c = i.fixed_acts.capacity.get(id)?;
                    let auth = i.authorization(&Txid::from_byte_array(*id))?;
                    (!auth.recovered
                        && auth.state != LatchState::Released
                        && !c.assigned.contains_key(&c.author)
                        && i.lifecycle.proposal(id).is_some_and(|s| {
                            s.incarnation == auth.incarnation && !s.work_closed() && !s.discarded
                        }))
                    .then_some(*id)
                })
                .collect::<Vec<_>>())
        })?;
        self.transaction(|tx|{
            let fresh:u8=tx.query_row("SELECT state FROM fixed_inbox_slots WHERE slot=?1",[slot.as_slice()],|r|r.get(0))?;
            if fresh!=0 {return Ok(());}
            let used:u64=tx.query_row("SELECT used FROM fixed_inbox_slots WHERE slot=?1",[slot.as_slice()],|r|r.get(0))?;
            tx.execute("UPDATE fixed_inbox_slots SET state=1,reserved=used WHERE slot=?1",[slot.as_slice()])?;
            tx.execute("UPDATE peer_sql_charges SET bytes=?2 WHERE id=?1",params![slot.as_slice(),used])?;
            let queued = {
                let mut q=tx.prepare("SELECT txid FROM proposal_state WHERE fixed_planning_due=1 LIMIT 33")?;
                let rows=q.query_map([],|r|r.get::<_,Vec<u8>>(0))?;
                rows.collect::<Result<Vec<_>,_>>()?
            };
            if queued.len()>crate::store::fixed_capacity::MAX_PAYMENTS {return Err(LedgerError::ContextMismatch);}
            for id in queued {
                if !planning.iter().any(|p|p.as_slice()==id.as_slice()) {
                    tx.execute("UPDATE proposal_state SET fixed_planning_due=0 WHERE txid=?1",[id.as_slice()])?;
                }
            }
            for id in &planning {
                tx.execute("UPDATE proposal_state SET fixed_planning_due=1 WHERE txid=?1 AND fixed_planning_due=0",[id.as_slice()])?;
            }
            let mut kept=owner_offers(tx,object.author)?;
            kept.retain(|o|o.promoted);
            let (spent,mut kept):(Vec<_>,Vec<_>)=kept.into_iter()
                .partition(|o|assigned.get(&o.rank.window).copied().unwrap_or(0)==o.rank.mask);
            newest_first(&mut kept);
            for o in spent.iter().chain(kept.iter().skip(OFFERS_KEPT)) {
                drop_offer(tx,&o.slot.ok_or(LedgerError::ContextMismatch)?)?;
            }Ok(())
        })
    }
    pub(crate) fn fixed_held_offers(
        &self,
    ) -> Result<Vec<(u8, crate::motion::nonce_window::Offer, u32)>, LedgerError> {
        // An owner's newest installation first: after a restore its older
        // windows are dead on the owner. Within one installation, the window
        // known longest first; a late arrival is never preferred.
        let owners = {
            let mut q = self
                .store
                .connection
                .prepare("SELECT DISTINCT author FROM fixed_inbox_slots WHERE kind=3 AND state=1 ORDER BY author")?;
            let rows = q
                .query_map([], |r| r.get::<_, u8>(0))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        let mut order = Vec::new();
        for author in owners {
            let mut offers = owner_offers(&self.store.connection, author)?;
            offers.retain(|o| o.promoted);
            let mut sealed = std::collections::BTreeMap::<[u8; 32], u64>::new();
            for o in &offers {
                let at = sealed.entry(o.rank.installation).or_default();
                *at = (*at).max(o.rank.sealed_at);
            }
            offers.sort_by(|a, b| {
                sealed[&b.rank.installation]
                    .cmp(&sealed[&a.rank.installation])
                    .then(b.rank.installation.cmp(&a.rank.installation))
                    .then(a.received.cmp(&b.received))
                    .then(a.rowid.cmp(&b.rowid))
            });
            order.extend(
                offers
                    .into_iter()
                    .filter_map(|o| o.slot)
                    .map(|slot| (author, slot)),
            );
        }
        let mut held = Vec::new();
        for (author, slot) in order {
            let bytes: Vec<u8> = self
                .store
                .connection
                .query_row(
                    "SELECT body FROM fixed_inbox_parts WHERE slot=?1 AND part=0",
                    [slot.as_slice()],
                    |r| r.get(0),
                )?;
            let offer =
                sign_protocol::decode_offer(&bytes).map_err(|_| LedgerError::ContextMismatch)?;
            let used = self.with_journal_index(|i| {
                Ok(i.fixed_acts
                    .proposers
                    .assigned
                    .get(&(author, offer.descriptor.id()))
                    .copied()
                    .unwrap_or(0))
            })?;
            let free = offer.descriptor.full_mask() & !used;
            if free != 0 {
                held.push((author, offer, free));
            }
        }
        Ok(held)
    }
    /// One ready object per author, rotated by the caller's local cursor. No
    /// peer chooses its priority or forces a complete-table rescan/reverification.
    pub(crate) fn fixed_ready_objects(
        &self,
        after: u8,
        limit: usize,
    ) -> Result<Vec<[u8; 32]>, LedgerError> {
        self.fixed_ready_for(after, limit, None)
    }
    pub(crate) fn fixed_ready_offers(
        &self,
        after: u8,
        limit: usize,
    ) -> Result<Vec<[u8; 32]>, LedgerError> {
        self.fixed_ready_for(after, limit, Some(3))
    }
    fn fixed_ready_for(
        &self,
        after: u8,
        limit: usize,
        kind: Option<u8>,
    ) -> Result<Vec<[u8; 32]>, LedgerError> {
        if after >= 20 || limit == 0 || limit > 20 {
            return Err(LedgerError::Capacity);
        }
        let mut q=self.store.connection.prepare("WITH ready AS (
            SELECT s.slot,s.author,s.received,ROW_NUMBER() OVER(PARTITION BY s.author ORDER BY s.received,s.slot) n
            FROM fixed_inbox_slots s WHERE s.state=0 AND (?3 IS NULL OR s.kind=?3) AND s.parts=(SELECT COUNT(*) FROM fixed_inbox_parts p WHERE p.slot=s.slot))
            SELECT slot FROM ready WHERE n=1 ORDER BY CASE WHEN author>?1 THEN 0 ELSE 1 END,author LIMIT ?2")?;
        let rows = q
            .query_map(params![after, limit, kind], |r| r.get::<_, Vec<u8>>(0))?;
        rows.map(|r| {
            r.map_err(|_| LedgerError::Io)
                .and_then(|b| b.try_into().map_err(|_| LedgerError::ContextMismatch))
        })
        .collect()
    }
    /// Rotate a dependency wait behind this author's other complete objects.
    /// This is local scheduling metadata, never protocol priority or validity.
    pub(crate) fn fixed_defer_object(&self, slot: [u8; 32]) -> Result<(), LedgerError> {
        self.store.connection.execute(
            "UPDATE fixed_inbox_slots SET received=(SELECT COALESCE(MAX(received),0)+1 FROM fixed_inbox_slots) WHERE slot=?1 AND state=0",
            [slot.as_slice()])?;
        Ok(())
    }
    pub(crate) fn fixed_payment_objects(
        &self,
        txid: &Txid,
        kind: u8,
    ) -> Result<Vec<[u8; 32]>, LedgerError> {
        let mut query = self.store.connection.prepare(
            "SELECT slot FROM fixed_inbox_slots WHERE txid=?1 AND kind=?2 ORDER BY author,slot LIMIT 160"
        )?;
        let rows = query
            .query_map(params![txid.to_byte_array().as_slice(), kind], |r| {
                r.get::<_, Vec<u8>>(0)
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows.into_iter()
            .map(|r| r.try_into().map_err(|_| LedgerError::ContextMismatch))
            .collect()
    }
    /// Whether this seat's own authenticated approval or manifest for the
    /// payment is held here, processed or not. It proves the seat already
    /// consented somewhere, whatever this copy's own records say.
    pub(crate) fn fixed_own_object_held(
        &self,
        txid: &Txid,
        author: u8,
    ) -> Result<bool, LedgerError> {
        self.store
            .connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM fixed_inbox_slots WHERE txid=?1 AND author=?2 AND kind IN (1,2))",
                params![txid.to_byte_array().as_slice(), author],
                |r| r.get(0),
            )
            .map_err(|_| LedgerError::Io)
    }
    pub(crate) fn fixed_session_approvals(
        &self,
        txid: &Txid,
        manifest: [u8; 32],
    ) -> Result<Vec<[u8; 32]>, LedgerError> {
        let mut query=self.store.connection.prepare("SELECT slot FROM fixed_inbox_slots WHERE txid=?1 AND kind=1 AND object=?2 ORDER BY author LIMIT 21")?;
        let slots = query
            .query_map(
                params![txid.to_byte_array().as_slice(), manifest.as_slice()],
                |r| r.get::<_, Vec<u8>>(0),
            )?
            .map(|r| {
                r.map_err(|_| LedgerError::Io)
                    .and_then(|v| v.try_into().map_err(|_| LedgerError::ContextMismatch))
            })
            .collect::<Result<Vec<_>, _>>()?;
        if slots.len() > 20 {
            return Err(LedgerError::ContextMismatch);
        }
        Ok(slots)
    }
    pub(crate) fn fixed_approval_original(
        &self,
        txid: &Txid,
        manifest: [u8; 32],
        author: u8,
    ) -> Result<Option<Object>, LedgerError> {
        if author >= 20 {
            return Err(LedgerError::ContextMismatch);
        }
        let slot = super::fixed_inputs::input_slot(txid.to_byte_array(), manifest, author);
        let exists: bool = self
            .store
            .connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM fixed_inbox_slots WHERE slot=?1)",
                [slot.as_slice()],
                |r| r.get(0),
            )?;
        if exists {
            self.fixed_read_object(slot).map(Some)
        } else {
            Ok(None)
        }
    }
    pub(crate) fn fixed_read_object(&self, slot: [u8; 32]) -> Result<Object, LedgerError> {
        let (author, kind, txid, parts): (u8, u8, Vec<u8>, usize) = self
            .store
            .connection
            .query_row(
                "SELECT author,kind,txid,parts FROM fixed_inbox_slots WHERE slot=?1",
                [slot.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?;
        let mut q = self
            .store
            .connection
            .prepare("SELECT body,seal FROM fixed_inbox_parts WHERE slot=?1 ORDER BY part")?;
        let rows = q
            .query_map([slot.as_slice()], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        if rows.len() != parts || rows.is_empty() || parts > sign_protocol::MAX_FRAGMENTS {
            return Err(LedgerError::ContextMismatch);
        }
        let body = if kind == 2 {
            let fragments = rows
                .iter()
                .map(|(b, _)| Fragment::decode(b))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| LedgerError::ContextMismatch)?;
            Fragment::assemble(author, &fragments).map_err(|_| LedgerError::ContextMismatch)?
        } else {
            rows[0].0.clone()
        };
        Ok(Object {
            slot,
            author,
            kind,
            txid: Txid::from_slice(&txid).map_err(|_| LedgerError::ContextMismatch)?,
            body,
            originals: rows.into_iter().map(|(_, s)| s).collect(),
        })
    }
    /// An applied object keeps its originals; rejected optional work can be
    /// removed without releasing any private signing or completion promise.
    pub(crate) fn fixed_inbox_outcome(
        &self,
        slot: [u8; 32],
        accepted: bool,
    ) -> Result<(), LedgerError> {
        self.transaction(|tx| {
            if accepted {
                let used: u64 = tx
                    .query_row(
                        "SELECT used FROM fixed_inbox_slots WHERE slot=?1",
                        [slot.as_slice()],
                        |r| r.get(0),
                    )?;
                tx.execute(
                    "UPDATE fixed_inbox_slots SET state=1,reserved=used WHERE slot=?1",
                    [slot.as_slice()],
                )?;
                tx.execute(
                    "UPDATE peer_sql_charges SET bytes=?2 WHERE id=?1",
                    params![slot.as_slice(), used],
                )?;
            } else {
                tx.execute(
                    "DELETE FROM fixed_inbox_slots WHERE slot=?1",
                    [slot.as_slice()],
                )?;
                tx.execute(
                    "DELETE FROM peer_sql_charges WHERE id=?1",
                    [slot.as_slice()],
                )?;
            }
            Ok(())
        })
    }
    /// Inbox commit precedes the pump's seen/cursor commit. A crash between the
    /// two can cause a duplicate delivery, never a lost authenticated object.
    pub(crate) fn fixed_intake(
        &mut self,
        c: Candidate,
        members: u8,
        received: u64,
    ) -> Result<Intake, LedgerError> {
        self.check_durable()?;
        if c.kind != 3 && self.is_settled(&c.txid)? {
            return Ok(Intake::Settled);
        }
        let existing: Option<(u8, Vec<u8>, u8, usize, u64, u64)> = self
            .store
            .connection
            .query_row(
                "SELECT kind,txid,parts,length,reserved,used FROM fixed_inbox_slots WHERE slot=?1",
                [c.slot.as_slice()],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()?;
        if let Some((kind, txid, parts, length, _, _)) = &existing {
            if *kind != c.kind
                || txid.as_slice() != c.txid.to_byte_array()
                || *parts != c.parts
                || *length != c.length
            {
                return Ok(Intake::Conflict);
            }
            let held: Option<Vec<u8>> = self
                .store
                .connection
                .query_row(
                    "SELECT value FROM fixed_inbox_parts WHERE slot=?1 AND part=?2",
                    params![c.slot.as_slice(), c.part],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(value) = held {
                return Ok(if value == c.value {
                    Intake::Duplicate
                } else {
                    Intake::Conflict
                });
            }
        } else if !((c.kind == 1 && self.fixed_input_expected(&c.txid, c.object, c.author)?)
            || (c.kind == 2 && self.fixed_root_expected(&c.txid, c.author)?))
        {
            if let Some(rank) = &c.rank {
                match self.fixed_offer_room(c.author, rank)? {
                    Room::Take => {}
                    Room::Stale => return Ok(Intake::Stale),
                    Room::Full => return Ok(Intake::Full),
                    Room::Replace(slot) => self.transaction(|tx| drop_offer(tx, &slot))?,
                }
            }
            let count: usize = self
                .store
                .connection
                .query_row(
                    "SELECT COUNT(*) FROM fixed_inbox_slots WHERE author=?1 AND state=0 AND (kind=3)=?2",
                    params![c.author, c.kind == 3],
                    |r| r.get(0),
                )?;
            if count
                >= if c.kind == 3 {
                    OFFERS_PER_AUTHOR
                } else {
                    OBJECTS_PER_AUTHOR
                }
            {
                return Ok(Intake::Full);
            }
            let charge = resource_usage::PeerSqlCharge {
                id: c.slot,
                owner: c.author,
                bytes: c.reserve,
            };
            match self.preflight_peer_sql_charge(&charge, &[], members) {
                Ok(_) => {}
                Err(LedgerError::Capacity) => return Ok(Intake::Full),
                Err(e) => return Err(e),
            }
        }
        if !c.authentic_offer() {
            return Err(LedgerError::ContextMismatch);
        }
        let charge = (c.body.len() + c.seal.len()) as u64 + ROW_ALLOWANCE;
        let (reserved, used) = existing
            .as_ref()
            .map_or((c.reserve, 0), |(_, _, _, _, r, u)| (*r, *u));
        if used.checked_add(charge).is_none_or(|n| n > reserved) {
            return Err(LedgerError::Capacity);
        }
        self.transaction(|tx|{
            if existing.is_none(){
                tx.execute("INSERT INTO fixed_inbox_slots(slot,author,kind,txid,object,parts,length,reserved,used,received,installation,generation,sealed_at,mask) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,0,?9,?10,?11,?12,?13)",
                    params![c.slot.as_slice(),c.author,c.kind,c.txid.to_byte_array().as_slice(),c.object.as_slice(),c.parts,c.length,c.reserve,received,
                        c.rank.map(|r|r.installation.to_vec()),c.rank.map(|r|r.generation.to_be_bytes().to_vec()),
                        c.rank.map(|r|r.sealed_at.to_be_bytes().to_vec()),c.rank.map(|r|r.mask)])?;
                tx.execute("INSERT INTO peer_sql_charges(id,owner,bytes) VALUES(?1,?2,?3)",params![c.slot.as_slice(),c.author,c.reserve])?;
            }
            tx.execute("INSERT INTO fixed_inbox_parts VALUES(?1,?2,?3,?4,?5,?6)",params![c.slot.as_slice(),c.part,c.value.as_slice(),c.body,c.seal,c.logical.as_slice()])?;
            tx.execute("UPDATE fixed_inbox_slots SET used=used+?2 WHERE slot=?1",params![c.slot.as_slice(),charge])?;
            Ok(())
        })?;
        Ok(Intake::Added)
    }
}

#[cfg(test)]
#[path = "fixed_inbox_tests.rs"]
mod tests;
