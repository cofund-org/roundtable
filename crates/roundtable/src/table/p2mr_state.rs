//! SHRINCS signing state of a Post-quantum table (`docs/post-quantum-multisig.md` §4).
//!
//! # The three records
//!
//! A position is one counter of one static key, and a member never signs two different
//! messages at one position. Three records say how far a key has gone:
//!
//! 1. **The journal**, in this table's own P2MR database (a sibling of the member store, whose
//!    schema does not change): the device ids this installation drew, every reservation (a
//!    position bound to `reservation_tag(setup, input, sighash)`), and every checkpoint.
//! 2. **The marker**, a [`NonceMarker`] stream of its own kind
//!    ([`roundtable_core::runtime::nonce_allocation::p2mr_state_key`]), kept outside the
//!    table's folder: the number of positions reserved.
//! 3. **The sealed checkpoint on the relays** ([`roundtable_p2mr::Checkpoint`]), exchanged as
//!    Tally exchanges its checkpoint: read the newest from every relay, publish to every relay,
//!    and every relay must accept it and return it as the newest. Each journaled checkpoint
//!    keeps its exact sealed bytes and the time it is published at, strictly later than its
//!    predecessor's, so a retry republishes the same event and a reader binds a checkpoint's
//!    sequence to its event time as Tally binds its checkpoint's timestamp. The table's Nostr
//!    relays carry it through [`crate::table::p2mr_relays`].
//!
//! # One exchange per approval, failing closed
//!
//! [`sign_approval`] covers every input of one approval. **Read**: the marker and every
//! relay; an authenticated checkpoint that is not on the journaled chain, a marker ahead of
//! the journal, or a journal ahead of a missing marker means a rollback or a clone, and the
//! key signs statelessly from then on. **Reserve**: one position per input in input order, a
//! retry for the same message reusing its position; journal, then marker by compare-and-swap,
//! then a checkpoint every relay must accept and return as newest. **Sign**: sign, verify,
//! and store the exact bytes before they leave; a later request returns the stored bytes.
//!
//! The exchange is split at its two relay rounds ([`begin`], [`check_read`], [`reserve`],
//! [`check_readback`]) so that a member can run it over several turns of its table's relays;
//! [`sign_approval`] runs it at once over a [`CheckpointRelays`].
//!
//! Whenever anything is unavailable, refused, inconsistent or uncertain, the input is signed
//! statelessly, which is always safe: a payment never waits on state. A device signs
//! statefully only with the static key of the newest device id it drew itself; keys of its
//! earlier device ids sign statelessly. Exhaustion is recorded in all three records before
//! the last position is used.

use std::path::{Path, PathBuf};

use bitcoin::hashes::{hmac, sha256, Hash as _, HashEngine as _};
use bitcoin::Txid;
use roundtable_core::runtime::nonce_allocation::{p2mr_state_key, MarkerKey};
use roundtable_p2mr::keys::STATIC_CAPACITY;
use roundtable_p2mr::records::reservation_tag;
use roundtable_p2mr::{signing, Checkpoint, Counter, P2mrKey, SigningPath};
use rusqlite::{params, Connection, OptionalExtension};

use crate::socket::seams::Entropy;
use crate::store::orderings::LedgerError;
use crate::table::nonce_marker::{MarkerError, NonceMarker};
use crate::table::p2mr_wire::Fragment;
use crate::wallet_signer::p2mr::P2mrCustody;

/// "RTPQ": a Post-quantum table's P2MR database.
const APPLICATION_ID: i32 = 0x5254_5051;
/// The P2MR database's own schema version.
const SCHEMA_VERSION: i32 = 1;

const SCHEMA: &str = "
    -- Every device id this installation drew, with its key's journaled counter.
    CREATE TABLE IF NOT EXISTS device (
        device      BLOB PRIMARY KEY CHECK (length(device) = 20),
        next        INTEGER NOT NULL CHECK (next >= 0 AND next <= 65536),
        confirmed   INTEGER NOT NULL CHECK (confirmed >= 0 AND confirmed <= next),
        exhausted   INTEGER NOT NULL CHECK (exhausted IN (0, 1)),
        rolled_back INTEGER NOT NULL CHECK (rolled_back IN (0, 1)),
        confirmed_sequence INTEGER NOT NULL DEFAULT 0 CHECK (confirmed_sequence >= 0)
    );
    -- F1 for this type: each position bound to one message, never reused for another.
    CREATE TABLE IF NOT EXISTS reservation (
        device   BLOB NOT NULL REFERENCES device (device),
        position INTEGER NOT NULL,
        tag      BLOB NOT NULL CHECK (length(tag) = 32),
        txid     BLOB NOT NULL CHECK (length(txid) = 32),
        input    INTEGER NOT NULL,
        state    INTEGER NOT NULL CHECK (state IN (0, 1, 2)),
        PRIMARY KEY (device, position),
        UNIQUE (device, tag)
    );
    -- The journaled checkpoint chain of each device id, before any is published: the exact
    -- sealed bytes and the event time they are published at, strictly increasing.
    CREATE TABLE IF NOT EXISTS checkpoint (
        device     BLOB NOT NULL REFERENCES device (device),
        sequence   INTEGER NOT NULL,
        digest     BLOB NOT NULL CHECK (length(digest) = 32),
        body       BLOB NOT NULL,
        created_at INTEGER NOT NULL,
        sealed     BLOB NOT NULL,
        PRIMARY KEY (device, sequence)
    );
    -- Proposals admitted on this device: the canonical unsigned PSBT, its origin stamp, when
    -- it was admitted, and where its lifecycle stands (0 open, 1 settled, 2 declined,
    -- 3 expired, 4 conflicted).
    CREATE TABLE IF NOT EXISTS proposal (
        txid     BLOB PRIMARY KEY CHECK (length(txid) = 32),
        proposer INTEGER NOT NULL,
        memo     TEXT NOT NULL,
        psbt     BLOB NOT NULL,
        origin   BLOB NOT NULL,
        admitted_at INTEGER NOT NULL DEFAULT 0,
        state    INTEGER NOT NULL DEFAULT 0 CHECK (state IN (0, 1, 2, 3, 4)),
        closed_at INTEGER
    );
    -- The user's consent to one exact reviewed spend, journaled before signing.
    CREATE TABLE IF NOT EXISTS approval (
        txid   BLOB PRIMARY KEY CHECK (length(txid) = 32),
        review BLOB NOT NULL CHECK (length(review) = 32)
    );
    -- Verified signatures: this member's exact released bytes, and peers' after verification.
    CREATE TABLE IF NOT EXISTS signature (
        txid  BLOB NOT NULL CHECK (length(txid) = 32),
        input INTEGER NOT NULL,
        seat  INTEGER NOT NULL,
        bytes BLOB NOT NULL,
        PRIMARY KEY (txid, input, seat)
    );
    -- Fragments of a peer's signatures, until all of them are here.
    CREATE TABLE IF NOT EXISTS fragment (
        txid   BLOB NOT NULL CHECK (length(txid) = 32),
        seat   INTEGER NOT NULL,
        digest BLOB NOT NULL CHECK (length(digest) = 32),
        idx    INTEGER NOT NULL,
        count  INTEGER NOT NULL,
        chunk  BLOB NOT NULL,
        PRIMARY KEY (txid, seat, digest, idx)
    );
    -- Wraps this device owes the relays (0 proposal, 1 signatures, 2 device record), with the
    -- relays that already acknowledged each.
    CREATE TABLE IF NOT EXISTS outbox (
        event_id BLOB PRIMARY KEY CHECK (length(event_id) = 32),
        event    BLOB NOT NULL,
        txid     BLOB NOT NULL CHECK (length(txid) = 32),
        kind     INTEGER NOT NULL CHECK (kind IN (0, 1, 2)),
        done     INTEGER NOT NULL DEFAULT 0,
        acked    INTEGER NOT NULL DEFAULT 0
    );
    -- A finalized transaction, recorded before it is sent.
    CREATE TABLE IF NOT EXISTS broadcast (
        txid        BLOB PRIMARY KEY CHECK (length(txid) = 32),
        transaction_bytes BLOB NOT NULL,
        attempts    INTEGER NOT NULL
    );
    -- Small values: the last live minimum fee rate seen, the device-record state.
    CREATE TABLE IF NOT EXISTS meta (
        name  TEXT PRIMARY KEY,
        value INTEGER NOT NULL
    );
    -- Device ids this installation drew after formation, each with its static key and tree
    -- cache, and why it was drawn (1 restore, 2 rollback or clone, 3 exhaustion).
    CREATE TABLE IF NOT EXISTS drawn (
        device     BLOB PRIMARY KEY CHECK (length(device) = 20),
        static_key BLOB NOT NULL CHECK (length(static_key) = 49),
        cache      BLOB NOT NULL,
        reason     INTEGER NOT NULL CHECK (reason IN (1, 2, 3))
    );
    -- Every device record that opened under its seat's identity key (0 waiting for an
    -- earlier epoch, 1 accepted, 2 a conflicting second record for an accepted epoch), its
    -- verified fields, and whether this installation wrote it.
    CREATE TABLE IF NOT EXISTS record (
        seat   INTEGER NOT NULL,
        epoch  INTEGER NOT NULL,
        digest BLOB NOT NULL CHECK (length(digest) = 32),
        bytes  BLOB NOT NULL,
        device BLOB NOT NULL CHECK (length(device) = 20),
        static_key BLOB NOT NULL CHECK (length(static_key) = 49),
        starts BLOB NOT NULL,
        state  INTEGER NOT NULL CHECK (state IN (0, 1, 2)),
        own    INTEGER NOT NULL CHECK (own IN (0, 1)),
        PRIMARY KEY (seat, epoch, digest)
    );
    -- Seats whose recovery words may be compromised (1 conflicting records, 2 a record for
    -- this member's own seat that this installation did not write).
    CREATE TABLE IF NOT EXISTS alarm (
        seat   INTEGER PRIMARY KEY,
        reason INTEGER NOT NULL CHECK (reason IN (1, 2))
    );
    -- Positions found in use on the chain, as the wallet reports them.
    CREATE TABLE IF NOT EXISTS used (
        keychain INTEGER NOT NULL CHECK (keychain IN (0, 1)),
        lane     INTEGER NOT NULL,
        position INTEGER NOT NULL,
        PRIMARY KEY (keychain, lane, position)
    );
    -- Authentic proposals this device could not review yet: a coin its wallet has not seen,
    -- or a fee priced at a live minimum it has not read. Retried every turn, and dropped
    -- once admitted, found invalid, or older than the proposal lifetime.
    CREATE TABLE IF NOT EXISTS held (
        txid     BLOB PRIMARY KEY CHECK (length(txid) = 32),
        proposer INTEGER NOT NULL,
        memo     TEXT NOT NULL,
        psbt     BLOB NOT NULL,
        origin   BLOB NOT NULL,
        received_at INTEGER NOT NULL
    );
";

/// At most this many partial signature blobs one seat may have in flight for one proposal.
pub(crate) const MAX_BLOBS_PER_PROPOSAL: usize = 2;
/// At most this many fragments of one seat's signatures are held at once.
pub(crate) const MAX_FRAGMENTS_PER_SEAT: usize = 512;

const RESERVED: i64 = 0;
const SIGNED: i64 = 1;
const BURNED: i64 = 2;

/// The marker value of an exhausted key: every position is spoken for.
const MARKER_EXHAUSTED: u64 = STATIC_CAPACITY;

/// A Post-quantum table's own database, beside its member store.
pub(crate) struct P2mrStore {
    pub(super) connection: Connection,
}

fn txid_bytes(txid: &Txid) -> [u8; 32] {
    txid.to_raw_hash().to_byte_array()
}

/// A stored proposal.
pub(crate) struct StoredProposal {
    pub proposer: u8,
    pub memo: String,
    pub psbt: Vec<u8>,
    pub origin: Vec<u8>,
    /// When this device admitted it.
    pub admitted_at: u64,
}

/// Where a proposal's lifecycle stands on this device.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProposalState {
    /// Still open: it can be approved, signed and broadcast.
    Open,
    /// Its transaction confirmed.
    Settled,
    /// This member declined it.
    Declined,
    /// It stayed open past its lifetime without settling.
    Expired,
    /// Another transaction spent one of its inputs.
    Conflicted,
}

impl ProposalState {
    fn code(self) -> i64 {
        match self {
            Self::Open => 0,
            Self::Settled => 1,
            Self::Declined => 2,
            Self::Expired => 3,
            Self::Conflicted => 4,
        }
    }

    fn from_code(code: i64) -> Self {
        match code {
            1 => Self::Settled,
            2 => Self::Declined,
            3 => Self::Expired,
            4 => Self::Conflicted,
            _ => Self::Open,
        }
    }
}

/// What a wrap in the P2MR outbox carries.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OutboxKind {
    Proposal,
    Signatures,
    DeviceRecord,
}

impl OutboxKind {
    fn code(self) -> i64 {
        match self {
            Self::Proposal => 0,
            Self::Signatures => 1,
            Self::DeviceRecord => 2,
        }
    }
}

impl P2mrStore {
    /// The P2MR database of the member store at `database`: `<name>-p2mr.sqlite3` beside it.
    pub(crate) fn path_beside(database: &Path) -> PathBuf {
        let name = database
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        database.with_file_name(format!("{name}-p2mr.sqlite3"))
    }

    /// Open or create the database. A file that is neither new nor this schema is refused.
    pub(crate) fn open(path: &Path) -> Result<Self, LedgerError> {
        let connection = Connection::open(path)?;
        let locking: String =
            connection.query_row("PRAGMA locking_mode = EXCLUSIVE", [], |row| row.get(0))?;
        let journal: String =
            connection.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
        if !locking.eq_ignore_ascii_case("exclusive") || !journal.eq_ignore_ascii_case("wal") {
            return Err(LedgerError::Undurable);
        }
        for (name, value) in [
            ("synchronous", "FULL"),
            ("fullfsync", "1"),
            ("checkpoint_fullfsync", "1"),
            ("foreign_keys", "1"),
            ("trusted_schema", "0"),
        ] {
            connection.pragma_update(None, name, value)?;
        }
        let application: i32 = connection.query_row("PRAGMA application_id", [], |r| r.get(0))?;
        let version: i32 = connection.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        let objects: i64 = connection.query_row(
            "SELECT COUNT(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'",
            [],
            |r| r.get(0),
        )?;
        match (application, version) {
            (APPLICATION_ID, SCHEMA_VERSION) => {}
            (0, 0) if objects == 0 => {
                connection.pragma_update(None, "application_id", APPLICATION_ID)?;
                connection.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            }
            (APPLICATION_ID, 0) => {
                connection.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            }
            _ => return Err(LedgerError::ContextMismatch),
        }
        connection.execute_batch(SCHEMA)?;
        Ok(Self { connection })
    }

    // Proposals.

    /// Keep an admitted proposal. Returns whether it was new; a different proposal under the
    /// same identity is refused.
    pub(crate) fn put_proposal(
        &self,
        txid: &Txid,
        proposal: &StoredProposal,
    ) -> Result<bool, LedgerError> {
        if let Some(stored) = self.proposal(txid)? {
            return if stored.psbt == proposal.psbt && stored.proposer == proposal.proposer {
                Ok(false)
            } else {
                Err(LedgerError::ContextMismatch)
            };
        }
        self.connection.execute(
            "INSERT INTO proposal (txid, proposer, memo, psbt, origin, admitted_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                txid_bytes(txid),
                proposal.proposer,
                proposal.memo,
                proposal.psbt,
                proposal.origin,
                proposal.admitted_at
            ],
        )?;
        Ok(true)
    }

    /// Where a held proposal's lifecycle stands, and when it closed.
    pub(crate) fn proposal_state(
        &self,
        txid: &Txid,
    ) -> Result<Option<(ProposalState, Option<u64>)>, LedgerError> {
        Ok(self
            .connection
            .query_row(
                "SELECT state, closed_at FROM proposal WHERE txid = ?1",
                [txid_bytes(txid)],
                |row| Ok((ProposalState::from_code(row.get(0)?), row.get(1)?)),
            )
            .optional()?)
    }

    /// Close an open proposal. A closed one keeps its first closure.
    /// A proposal this member declined, or that expired here, whose transaction the others
    /// completed and the chain confirmed: settled, since the chain's fact wins.
    pub(crate) fn settle_closed(&self, txid: &Txid, now: u64) -> Result<bool, LedgerError> {
        let changed = self.connection.execute(
            "UPDATE proposal SET state = ?2, closed_at = ?3 WHERE txid = ?1 AND state IN (?4, ?5)",
            params![
                txid_bytes(txid),
                ProposalState::Settled.code(),
                now,
                ProposalState::Declined.code(),
                ProposalState::Expired.code()
            ],
        )?;
        Ok(changed > 0)
    }

    pub(crate) fn close_proposal(
        &self,
        txid: &Txid,
        state: ProposalState,
        now: u64,
    ) -> Result<bool, LedgerError> {
        let changed = self.connection.execute(
            "UPDATE proposal SET state = ?2, closed_at = ?3 WHERE txid = ?1 AND state = 0",
            params![txid_bytes(txid), state.code(), now],
        )?;
        if changed > 0 {
            // Nothing more is owed for it, and partial peer signatures are no longer needed.
            self.connection.execute(
                "UPDATE outbox SET done = 1 WHERE txid = ?1 AND kind IN (0, 1)",
                [txid_bytes(txid)],
            )?;
            self.connection
                .execute("DELETE FROM fragment WHERE txid = ?1", [txid_bytes(txid)])?;
        }
        Ok(changed > 0)
    }

    /// How many open proposals the member at `proposer` has on this device.
    pub(crate) fn open_proposals_by(&self, proposer: u8) -> Result<usize, LedgerError> {
        let count: i64 = self.connection.query_row(
            "SELECT COUNT(*) FROM proposal WHERE proposer = ?1 AND state = 0",
            [proposer],
            |row| row.get(0),
        )?;
        Ok(count as usize)
    }

    pub(crate) fn proposal(&self, txid: &Txid) -> Result<Option<StoredProposal>, LedgerError> {
        Ok(self
            .connection
            .query_row(
                "SELECT proposer, memo, psbt, origin, admitted_at FROM proposal WHERE txid = ?1",
                [txid_bytes(txid)],
                |row| {
                    Ok(StoredProposal {
                        proposer: row.get(0)?,
                        memo: row.get(1)?,
                        psbt: row.get(2)?,
                        origin: row.get(3)?,
                        admitted_at: row.get(4)?,
                    })
                },
            )
            .optional()?)
    }

    /// Keep an authentic proposal this device cannot review yet. Returns whether it was new;
    /// `received_at` is the proposal's `admitted_at`.
    pub(crate) fn hold_proposal(
        &self,
        txid: &Txid,
        proposal: &StoredProposal,
    ) -> Result<bool, LedgerError> {
        let inserted = self.connection.execute(
            "INSERT OR IGNORE INTO held (txid, proposer, memo, psbt, origin, received_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                txid_bytes(txid),
                proposal.proposer,
                proposal.memo,
                proposal.psbt,
                proposal.origin,
                proposal.admitted_at
            ],
        )?;
        Ok(inserted == 1)
    }

    /// A held proposal, if this device holds one under `txid`.
    pub(crate) fn held_proposal(&self, txid: &Txid) -> Result<Option<StoredProposal>, LedgerError> {
        Ok(self
            .connection
            .query_row(
                "SELECT proposer, memo, psbt, origin, received_at FROM held WHERE txid = ?1",
                [txid_bytes(txid)],
                |row| {
                    Ok(StoredProposal {
                        proposer: row.get(0)?,
                        memo: row.get(1)?,
                        psbt: row.get(2)?,
                        origin: row.get(3)?,
                        admitted_at: row.get(4)?,
                    })
                },
            )
            .optional()?)
    }

    /// Every held proposal, oldest first.
    pub(crate) fn held_proposals(&self) -> Result<Vec<Txid>, LedgerError> {
        let mut statement = self
            .connection
            .prepare("SELECT txid FROM held ORDER BY rowid")?;
        let rows = statement.query_map([], |row| row.get::<_, [u8; 32]>(0))?;
        rows.map(|row| Ok(Txid::from_byte_array(row?)))
            .collect::<Result<_, rusqlite::Error>>()
            .map_err(Into::into)
    }

    /// How many proposals by `proposer` this device holds unreviewed.
    pub(crate) fn held_by(&self, proposer: u8) -> Result<usize, LedgerError> {
        let count: i64 = self.connection.query_row(
            "SELECT COUNT(*) FROM held WHERE proposer = ?1",
            [proposer],
            |row| row.get(0),
        )?;
        Ok(usize::try_from(count).unwrap_or(usize::MAX))
    }

    /// Forget a held proposal: admitted, invalid or expired.
    pub(crate) fn drop_held(&self, txid: &Txid) -> Result<(), LedgerError> {
        self.connection
            .execute("DELETE FROM held WHERE txid = ?1", [txid_bytes(txid)])?;
        Ok(())
    }

    /// Every proposal held, oldest first.
    pub(crate) fn proposals(&self) -> Result<Vec<Txid>, LedgerError> {
        let mut statement = self
            .connection
            .prepare("SELECT txid FROM proposal ORDER BY rowid")?;
        let rows = statement.query_map([], |row| row.get::<_, [u8; 32]>(0))?;
        rows.map(|row| Ok(Txid::from_byte_array(row?)))
            .collect::<Result<_, rusqlite::Error>>()
            .map_err(Into::into)
    }

    // Consent.

    /// Journal the user's consent to the exact review `review`. The same consent again is
    /// accepted; consent to a different review of the same proposal is refused.
    pub(crate) fn journal_consent(&self, txid: &Txid, review: [u8; 32]) -> Result<(), LedgerError> {
        match self.consent(txid)? {
            Some(stored) if stored == review => Ok(()),
            Some(_) => Err(LedgerError::ProposalIneligible),
            None => {
                self.connection.execute(
                    "INSERT INTO approval (txid, review) VALUES (?1, ?2)",
                    params![txid_bytes(txid), review],
                )?;
                Ok(())
            }
        }
    }

    /// Open proposals whose consent `seat` journaled and whose first input it has not
    /// signed, oldest first: approvals whose signing has not finished.
    pub(crate) fn consented_unsigned(&self, seat: u8) -> Result<Vec<Txid>, LedgerError> {
        let mut statement = self.connection.prepare(
            "SELECT approval.txid FROM approval JOIN proposal ON proposal.txid = approval.txid
             WHERE proposal.state = 0 AND NOT EXISTS (
                 SELECT 1 FROM signature
                 WHERE signature.txid = approval.txid AND signature.input = 0
                   AND signature.seat = ?1)
             ORDER BY approval.rowid",
        )?;
        let rows = statement.query_map([seat], |row| row.get::<_, [u8; 32]>(0))?;
        rows.map(|row| Ok(Txid::from_byte_array(row?)))
            .collect::<Result<_, rusqlite::Error>>()
            .map_err(Into::into)
    }

    pub(crate) fn consent(&self, txid: &Txid) -> Result<Option<[u8; 32]>, LedgerError> {
        Ok(self
            .connection
            .query_row(
                "SELECT review FROM approval WHERE txid = ?1",
                [txid_bytes(txid)],
                |row| row.get(0),
            )
            .optional()?)
    }

    // Signatures.

    /// Keep a verified signature. The first one kept for an input and seat stays.
    pub(crate) fn put_signature(
        &self,
        txid: &Txid,
        input: u32,
        seat: u8,
        bytes: &[u8],
    ) -> Result<(), LedgerError> {
        self.connection.execute(
            "INSERT OR IGNORE INTO signature (txid, input, seat, bytes) VALUES (?1, ?2, ?3, ?4)",
            params![txid_bytes(txid), input, seat, bytes],
        )?;
        Ok(())
    }

    pub(crate) fn signature(
        &self,
        txid: &Txid,
        input: u32,
        seat: u8,
    ) -> Result<Option<Vec<u8>>, LedgerError> {
        Ok(self
            .connection
            .query_row(
                "SELECT bytes FROM signature WHERE txid = ?1 AND input = ?2 AND seat = ?3",
                params![txid_bytes(txid), input, seat],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// Every kept signature of a proposal: `(input, seat, bytes)`.
    pub(crate) fn signatures(&self, txid: &Txid) -> Result<Vec<(u32, u8, Vec<u8>)>, LedgerError> {
        let mut statement = self.connection.prepare(
            "SELECT input, seat, bytes FROM signature WHERE txid = ?1 ORDER BY input, seat",
        )?;
        let rows = statement.query_map([txid_bytes(txid)], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })?;
        rows.collect::<Result<_, _>>().map_err(Into::into)
    }

    /// Forget this device's own stored signatures of a proposal: only to model a crash between
    /// signing and storing, in tests.
    #[cfg(test)]
    pub(crate) fn forget_signatures(&self, txid: &Txid, seat: u8) -> Result<(), LedgerError> {
        self.connection.execute(
            "DELETE FROM signature WHERE txid = ?1 AND seat = ?2",
            params![txid_bytes(txid), seat],
        )?;
        Ok(())
    }

    // Fragments.

    /// Keep a fragment of a peer's signatures. Returns every fragment of its blob once all
    /// of them are here. A seat may hold at most [`MAX_BLOBS_PER_PROPOSAL`] partial blobs for
    /// one proposal and [`MAX_FRAGMENTS_PER_SEAT`] fragments in all: beyond either, the
    /// fragment is refused with [`LedgerError::Capacity`].
    pub(crate) fn put_fragment(
        &self,
        txid: &Txid,
        fragment: &Fragment,
    ) -> Result<Option<Vec<Fragment>>, LedgerError> {
        let (held, blobs, total): (i64, i64, i64) = self.connection.query_row(
            "SELECT
                 (SELECT COUNT(*) FROM fragment
                  WHERE txid = ?1 AND seat = ?2 AND digest = ?3 AND idx = ?4),
                 (SELECT COUNT(DISTINCT digest) FROM fragment
                  WHERE txid = ?1 AND seat = ?2 AND digest != ?3),
                 (SELECT COUNT(*) FROM fragment WHERE seat = ?2)",
            params![
                txid_bytes(txid),
                fragment.seat,
                fragment.digest,
                fragment.index
            ],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        if held == 0
            && (blobs as usize >= MAX_BLOBS_PER_PROPOSAL
                || total as usize >= MAX_FRAGMENTS_PER_SEAT)
        {
            return Err(LedgerError::Capacity);
        }
        self.connection.execute(
            "INSERT OR IGNORE INTO fragment (txid, seat, digest, idx, count, chunk)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                txid_bytes(txid),
                fragment.seat,
                fragment.digest,
                fragment.index,
                fragment.count,
                fragment.chunk
            ],
        )?;
        let fragments = self.fragments(txid, fragment.seat, &fragment.digest)?;
        Ok((fragments.len() == usize::from(fragment.count)
            && fragments.iter().all(|f| f.count == fragment.count))
        .then_some(fragments))
    }

    fn fragments(
        &self,
        txid: &Txid,
        seat: u8,
        digest: &[u8; 32],
    ) -> Result<Vec<Fragment>, LedgerError> {
        let mut statement = self.connection.prepare(
            "SELECT idx, count, chunk FROM fragment
             WHERE txid = ?1 AND seat = ?2 AND digest = ?3 ORDER BY idx",
        )?;
        let rows = statement.query_map(params![txid_bytes(txid), seat, digest], |row| {
            Ok(Fragment {
                seat,
                index: row.get(0)?,
                count: row.get(1)?,
                digest: *digest,
                chunk: row.get(2)?,
            })
        })?;
        rows.collect::<Result<_, _>>().map_err(Into::into)
    }

    /// Every complete blob of a proposal's fragments.
    pub(crate) fn complete_fragments(
        &self,
        txid: &Txid,
    ) -> Result<Vec<Vec<Fragment>>, LedgerError> {
        let mut statement = self.connection.prepare(
            "SELECT seat, digest FROM fragment WHERE txid = ?1
             GROUP BY seat, digest HAVING COUNT(*) = MAX(count)",
        )?;
        let keys = statement
            .query_map([txid_bytes(txid)], |row| {
                Ok((row.get::<_, u8>(0)?, row.get::<_, [u8; 32]>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        keys.iter()
            .map(|(seat, digest)| self.fragments(txid, *seat, digest))
            .collect()
    }

    /// Drop the fragments of one blob once it was used or refused.
    pub(crate) fn drop_fragments(
        &self,
        txid: &Txid,
        seat: u8,
        digest: &[u8; 32],
    ) -> Result<(), LedgerError> {
        self.connection.execute(
            "DELETE FROM fragment WHERE txid = ?1 AND seat = ?2 AND digest = ?3",
            params![txid_bytes(txid), seat, digest],
        )?;
        Ok(())
    }

    // Outbox.

    /// Owe the relays a wrap: a proposal, a fragment of own signatures, or a device record
    /// (under the all-zero txid).
    pub(crate) fn queue(
        &self,
        event_id: &[u8; 32],
        event: &[u8],
        txid: &Txid,
        kind: OutboxKind,
    ) -> Result<(), LedgerError> {
        self.connection.execute(
            "INSERT OR IGNORE INTO outbox (event_id, event, txid, kind) VALUES (?1, ?2, ?3, ?4)",
            params![event_id, event, txid_bytes(txid), kind.code()],
        )?;
        Ok(())
    }

    /// Whether this device already queued its signatures of a proposal.
    pub(crate) fn signatures_queued(&self, txid: &Txid) -> Result<bool, LedgerError> {
        Ok(self.connection.query_row(
            "SELECT EXISTS (SELECT 1 FROM outbox WHERE txid = ?1 AND kind = 1)",
            [txid_bytes(txid)],
            |row| row.get(0),
        )?)
    }

    /// Every wrap not yet taken by every relay: `(event id, event, acknowledged relays)`.
    pub(crate) fn owed(&self) -> Result<Vec<([u8; 32], Vec<u8>, u8)>, LedgerError> {
        let mut statement = self
            .connection
            .prepare("SELECT event_id, event, acked FROM outbox WHERE done = 0 ORDER BY rowid")?;
        let rows = statement.query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get::<_, i64>(2)? as u8))
        })?;
        rows.collect::<Result<_, _>>().map_err(Into::into)
    }

    /// Relays that acknowledged owed wraps, as the courier reports each row's mask. Rows this
    /// database does not owe are ignored.
    pub(crate) fn acknowledge(&self, masks: &[([u8; 32], u8)]) -> Result<(), LedgerError> {
        for (id, mask) in masks {
            self.connection.execute(
                "UPDATE outbox SET acked = acked | ?2 WHERE event_id = ?1",
                params![id, i64::from(*mask)],
            )?;
        }
        Ok(())
    }

    /// The wraps of a proposal this device queued, sent or not: `(event id, event)`.
    pub(crate) fn wraps(&self, txid: &Txid) -> Result<Vec<([u8; 32], Vec<u8>)>, LedgerError> {
        let mut statement = self
            .connection
            .prepare("SELECT event_id, event FROM outbox WHERE txid = ?1 ORDER BY rowid")?;
        let rows = statement.query_map([txid_bytes(txid)], |row| Ok((row.get(0)?, row.get(1)?)))?;
        rows.collect::<Result<_, _>>().map_err(Into::into)
    }

    /// Every relay took these wraps.
    pub(crate) fn published(&self, ids: &[[u8; 32]]) -> Result<(), LedgerError> {
        for id in ids {
            self.connection
                .execute("UPDATE outbox SET done = 1 WHERE event_id = ?1", [id])?;
        }
        Ok(())
    }

    // Broadcast.

    /// Record a finalized transaction before an attempt to send it. Returns the attempt's
    /// ordinal.
    pub(crate) fn record_broadcast(
        &self,
        txid: &Txid,
        transaction: &[u8],
    ) -> Result<u64, LedgerError> {
        self.connection.execute(
            "INSERT INTO broadcast (txid, transaction_bytes, attempts) VALUES (?1, ?2, 1)
             ON CONFLICT (txid) DO UPDATE SET attempts = attempts + 1",
            params![txid_bytes(txid), transaction],
        )?;
        Ok(self.connection.query_row(
            "SELECT attempts FROM broadcast WHERE txid = ?1",
            [txid_bytes(txid)],
            |row| row.get(0),
        )?)
    }

    /// How many times this device tried to send a proposal's finalized transaction.
    pub(crate) fn broadcast_attempts(&self, txid: &Txid) -> Result<u64, LedgerError> {
        Ok(self
            .connection
            .query_row(
                "SELECT attempts FROM broadcast WHERE txid = ?1",
                [txid_bytes(txid)],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or(0))
    }

    // Meta.

    pub(crate) fn meta(&self, name: &str) -> Result<Option<u64>, LedgerError> {
        Ok(self
            .connection
            .query_row("SELECT value FROM meta WHERE name = ?1", [name], |row| {
                row.get(0)
            })
            .optional()?)
    }

    pub(crate) fn set_meta(&self, name: &str, value: u64) -> Result<(), LedgerError> {
        self.connection.execute(
            "INSERT INTO meta (name, value) VALUES (?1, ?2)
             ON CONFLICT (name) DO UPDATE SET value = excluded.value",
            params![name, value],
        )?;
        Ok(())
    }

    // The journal of signing state.

    fn device(&self, device: &[u8; 20]) -> Result<Option<DeviceRow>, LedgerError> {
        Ok(self
            .connection
            .query_row(
                "SELECT next, confirmed, exhausted, rolled_back, confirmed_sequence
                 FROM device WHERE device = ?1",
                [device],
                |row| {
                    Ok(DeviceRow {
                        next: row.get(0)?,
                        confirmed: row.get(1)?,
                        exhausted: row.get::<_, i64>(2)? == 1,
                        rolled_back: row.get::<_, i64>(3)? == 1,
                        confirmed_sequence: row.get(4)?,
                    })
                },
            )
            .optional()?)
    }

    pub(crate) fn insert_device(
        &self,
        device: &[u8; 20],
        rolled_back: bool,
    ) -> Result<(), LedgerError> {
        self.connection.execute(
            "INSERT OR IGNORE INTO device (device, next, confirmed, exhausted, rolled_back)
             VALUES (?1, 0, 0, 0, ?2)",
            params![device, i64::from(rolled_back)],
        )?;
        Ok(())
    }

    pub(crate) fn mark_rolled_back(&self, device: &[u8; 20]) -> Result<(), LedgerError> {
        self.connection.execute(
            "UPDATE device SET rolled_back = 1 WHERE device = ?1",
            [device],
        )?;
        Ok(())
    }

    /// Whether this device's key was found rolled back or cloned: it signs statelessly.
    pub(crate) fn rolled_back(&self, device: &[u8; 20]) -> Result<bool, LedgerError> {
        Ok(self.device(device)?.is_some_and(|row| row.rolled_back))
    }

    /// How many positions a device id's key has reserved, and whether it is exhausted.
    pub(crate) fn positions_used(&self, device: &[u8; 20]) -> Result<(u64, bool), LedgerError> {
        Ok(self
            .device(device)?
            .map_or((0, false), |row| (row.next, row.exhausted)))
    }

    /// The position reserved for a message, and its state.
    fn reservation(
        &self,
        device: &[u8; 20],
        tag: &[u8; 32],
    ) -> Result<Option<(u64, i64)>, LedgerError> {
        Ok(self
            .connection
            .query_row(
                "SELECT position, state FROM reservation WHERE device = ?1 AND tag = ?2",
                params![device, tag],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?)
    }

    fn set_reservation_state(
        &self,
        device: &[u8; 20],
        position: u64,
        state: i64,
    ) -> Result<(), LedgerError> {
        self.connection.execute(
            "UPDATE reservation SET state = ?3 WHERE device = ?1 AND position = ?2",
            params![device, position, state],
        )?;
        Ok(())
    }

    /// Every position reserved for a device's key, in order: `(position, txid, input)`.
    #[cfg(test)]
    pub(crate) fn reservations(
        &self,
        device: &[u8; 20],
    ) -> Result<Vec<(u64, Txid, u32)>, LedgerError> {
        let mut statement = self.connection.prepare(
            "SELECT position, txid, input FROM reservation WHERE device = ?1 ORDER BY position",
        )?;
        let rows = statement.query_map([device], |row| {
            Ok((row.get(0)?, Txid::from_byte_array(row.get(1)?), row.get(2)?))
        })?;
        rows.collect::<Result<_, _>>().map_err(Into::into)
    }

    /// The newest journaled checkpoint of a device, with its event time and sealed bytes.
    fn newest_checkpoint(
        &self,
        device: &[u8; 20],
    ) -> Result<Option<(Checkpoint, Held)>, LedgerError> {
        let row: Option<(Vec<u8>, u64, Vec<u8>)> = self
            .connection
            .query_row(
                "SELECT body, created_at, sealed FROM checkpoint
                 WHERE device = ?1 ORDER BY sequence DESC LIMIT 1",
                [device],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        row.map(|(body, created_at, sealed)| {
            Checkpoint::from_body(&body)
                .map(|checkpoint| (checkpoint, Held { sealed, created_at }))
                .map_err(|_| LedgerError::Io)
        })
        .transpose()
    }

    /// The digest and event time journaled for a device's checkpoint at `sequence`.
    fn journaled(
        &self,
        device: &[u8; 20],
        sequence: u64,
    ) -> Result<Option<([u8; 32], u64)>, LedgerError> {
        Ok(self
            .connection
            .query_row(
                "SELECT digest, created_at FROM checkpoint WHERE device = ?1 AND sequence = ?2",
                params![device, sequence],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?)
    }
}

struct DeviceRow {
    next: u64,
    confirmed: u64,
    exhausted: bool,
    rolled_back: bool,
    confirmed_sequence: u64,
}

/// A relay did not answer, or did not accept, within the attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelayUnavailable;

/// One sealed checkpoint as a relay holds it: the sealed bytes and the event time they were
/// published at.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Held {
    /// The sealed checkpoint ([`roundtable_p2mr::Checkpoint::seal`]).
    pub sealed: Vec<u8>,
    /// The time of the event that carries it, as a relay orders events.
    pub created_at: u64,
}

/// The relays that keep a member's sealed state checkpoints: the table's relay list.
///
/// An implementation answers within the attempt's bound or reports
/// [`RelayUnavailable`]; any such answer makes the approval sign statelessly.
pub trait CheckpointRelays: Send + Sync {
    /// The number of relays in the table's list.
    fn relays(&self) -> usize;
    /// The newest sealed checkpoint relay `relay` holds at `address`, as a relay orders
    /// events by their time (NIP-01 `limit: 1`), or `None` if it holds none.
    fn read(&self, relay: usize, address: &[u8; 32]) -> Result<Option<Held>, RelayUnavailable>;
    /// Publish a sealed checkpoint at `address`; `Ok` only if the relay accepted it.
    fn publish(
        &self,
        relay: usize,
        address: &[u8; 32],
        checkpoint: &Held,
    ) -> Result<(), RelayUnavailable>;
}

/// In-memory relays for tests: each keeps what it accepts, and each can be made to stop
/// answering or to refuse.
#[cfg(any(test, feature = "test-support"))]
#[derive(Default)]
pub struct MemoryRelays {
    relays: std::sync::Mutex<Vec<MemoryRelay>>,
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Default, Clone)]
struct MemoryRelay {
    down: bool,
    refusing: bool,
    held: std::collections::BTreeMap<[u8; 32], Vec<Held>>,
}

#[cfg(any(test, feature = "test-support"))]
impl MemoryRelays {
    /// `count` relays, all answering.
    pub fn new(count: usize) -> Self {
        Self {
            relays: std::sync::Mutex::new(vec![MemoryRelay::default(); count]),
        }
    }
    /// Make a relay stop answering, or answer again.
    pub fn set_down(&self, relay: usize, down: bool) {
        self.relays.lock().expect("relays")[relay].down = down;
    }
    /// Make a relay refuse every publication, or accept again.
    pub fn set_refusing(&self, relay: usize, refusing: bool) {
        self.relays.lock().expect("relays")[relay].refusing = refusing;
    }
    /// Put a sealed checkpoint in place directly, as another installation would publish it.
    pub fn insert(&self, relay: usize, address: [u8; 32], sealed: Vec<u8>, created_at: u64) {
        self.relays.lock().expect("relays")[relay]
            .held
            .entry(address)
            .or_default()
            .push(Held { sealed, created_at });
    }
    /// Every sealed checkpoint a relay holds at an address, in the order it took them.
    pub fn held(&self, relay: usize, address: &[u8; 32]) -> Vec<Vec<u8>> {
        self.relays.lock().expect("relays")[relay]
            .held
            .get(address)
            .map(|held| held.iter().map(|h| h.sealed.clone()).collect())
            .unwrap_or_default()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl CheckpointRelays for MemoryRelays {
    fn relays(&self) -> usize {
        self.relays.lock().map(|r| r.len()).unwrap_or(0)
    }
    fn read(&self, relay: usize, address: &[u8; 32]) -> Result<Option<Held>, RelayUnavailable> {
        let relays = self.relays.lock().map_err(|_| RelayUnavailable)?;
        let relay = relays.get(relay).ok_or(RelayUnavailable)?;
        if relay.down {
            return Err(RelayUnavailable);
        }
        // The newest by event time; of equal times, the one taken last.
        Ok(relay
            .held
            .get(address)
            .and_then(|held| held.iter().rev().max_by_key(|h| h.created_at).cloned()))
    }
    fn publish(
        &self,
        relay: usize,
        address: &[u8; 32],
        checkpoint: &Held,
    ) -> Result<(), RelayUnavailable> {
        let mut relays = self.relays.lock().map_err(|_| RelayUnavailable)?;
        let relay = relays.get_mut(relay).ok_or(RelayUnavailable)?;
        if relay.down || relay.refusing {
            return Err(RelayUnavailable);
        }
        let held = relay.held.entry(*address).or_default();
        // A relay keeps one copy of an event.
        if !held.contains(checkpoint) {
            held.push(checkpoint.clone());
        }
        Ok(())
    }
}

/// A static key of one of this seat's device ids. Only the newest one this installation drew
/// signs statefully; every other signs statelessly.
#[derive(Clone)]
pub(crate) struct OwnKey {
    /// The device id.
    pub device: [u8; 20],
    /// Its static key.
    pub static_key: P2mrKey,
    /// The key's stored tree cache; empty for a key this installation did not draw (the
    /// seat's keys from before a restore), which never signs statefully here.
    pub cache: Vec<u8>,
}

/// The seat's signing material: whose key, and where its state lives.
pub(crate) struct SigningSeat<'a> {
    /// The setup id.
    pub setup: [u8; 32],
    /// This member's seat.
    pub seat: u8,
    /// The newest device id this installation drew: from its formation snapshot, or from
    /// its newest own device record.
    pub device: [u8; 20],
    /// The static key of that device id.
    pub static_key: P2mrKey,
    /// The key's stored tree cache; empty if this installation did not draw the device id,
    /// and then nothing signs statefully.
    pub cache: &'a [u8],
    /// The static keys of this seat's earlier device ids, which sign statelessly.
    pub older: &'a [OwnKey],
    /// The wallet holding the recovery words.
    pub custody: &'a dyn P2mrCustody,
    /// The table's immutable history identity, the marker's namespace.
    pub history: [u8; 32],
}

impl SigningSeat<'_> {
    fn marker_key(&self) -> MarkerKey {
        p2mr_state_key(self.history, &self.device)
    }

    /// Where the relays keep this device id's checkpoints.
    pub(crate) fn checkpoint_address(&self) -> [u8; 32] {
        checkpoint_address(&self.setup, self.seat, &self.device)
    }

    /// The device id and tree cache whose static key is `key`.
    fn material(&self, key: &P2mrKey) -> Option<([u8; 20], &[u8])> {
        if *key == self.static_key {
            return Some((self.device, self.cache));
        }
        self.older
            .iter()
            .rev()
            .find(|own| own.static_key == *key)
            .map(|own| (own.device, own.cache.as_slice()))
    }
}

/// The relay address of a member's checkpoints for one device id.
pub(crate) fn checkpoint_address(setup: &[u8; 32], seat: u8, device: &[u8; 20]) -> [u8; 32] {
    let mut engine = sha256::Hash::engine();
    engine.input(b"RoundTable/P2MR/checkpoint-address/v3");
    engine.input(setup);
    engine.input(&[seat]);
    engine.input(device);
    sha256::Hash::from_engine(engine).to_byte_array()
}

/// One input to sign: its index, its signature hash and this member's key in its leaf.
#[derive(Clone)]
pub(crate) struct SignInput {
    pub index: u32,
    pub sighash: [u8; 32],
    pub key: P2mrKey,
}

/// Why an approval's inputs were signed statelessly.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fallback {
    /// No checkpoint relays are configured on this device.
    NoRelays,
    /// No marker is installed, or it did not answer or refused.
    Marker,
    /// A relay did not answer or accept within the attempt, or did not return the new
    /// checkpoint as the newest.
    Relay,
    /// A rollback or a clone was found: this key signs statelessly from now on.
    Rollback,
    /// The key's positions are used up.
    Exhausted,
    /// The input's key is not the static key of the newest device id this device drew.
    NotOwnDevice,
    /// A stateful signature failed its check before release; its position is burned.
    Check,
    /// The journal could not be read or written.
    Store,
}

/// One approval's signatures.
#[derive(Debug)]
pub(crate) struct Signed {
    /// Each input's signature, with its hash type, in input order.
    pub signatures: Vec<Vec<u8>>,
    /// Each input's position, for a stateful signature.
    pub positions: Vec<Option<u64>>,
    /// Why some input was signed statelessly, if any was.
    pub fallback: Option<Fallback>,
}

/// What an approval's inputs need before anything is read from a relay: the signatures
/// already stored, and the inputs that may sign statefully.
pub(crate) struct Plan {
    stored: Vec<Option<Vec<u8>>>,
    eligible: Vec<usize>,
    fallback: Option<Fallback>,
}

impl Plan {
    /// Whether some input may sign statefully, so the state exchange must run.
    pub(crate) fn needs_exchange(&self) -> bool {
        !self.eligible.is_empty()
    }

    /// The inputs that may sign statefully, in input order.
    pub(crate) fn eligible<'a>(&self, inputs: &'a [SignInput]) -> Vec<&'a SignInput> {
        self.eligible.iter().map(|i| &inputs[*i]).collect()
    }
}

/// Which inputs of an approval are already signed, and which may sign statefully: only those
/// of the static key of the newest device id this device drew.
pub(crate) fn plan(
    store: &P2mrStore,
    seat: &SigningSeat<'_>,
    txid: &Txid,
    inputs: &[SignInput],
) -> Result<Plan, LedgerError> {
    let mut stored = Vec::with_capacity(inputs.len());
    for input in inputs {
        stored.push(store.signature(txid, input.index, seat.seat)?);
    }
    let mut fallback = None;
    let eligible = (0..inputs.len())
        .filter(|i| stored[*i].is_none())
        .filter(|i| {
            // A key this installation holds no tree cache for is not one it drew: a
            // restored seat's old keys sign statelessly only.
            let own = inputs[*i].key == seat.static_key && !seat.cache.is_empty();
            if !own {
                fallback = Some(Fallback::NotOwnDevice);
            }
            own
        })
        .collect();
    Ok(Plan {
        stored,
        eligible,
        fallback,
    })
}

/// Sign every input of one approval for the proposal `txid` (design §4: Read, Reserve,
/// Sign) over relays that answer at once, storing each signature's exact bytes before
/// returning it. A signature already stored for an input is returned as it is.
#[expect(
    clippy::too_many_arguments,
    reason = "The state records, the relays, the clock and the approval's inputs are separate."
)]
pub(crate) fn sign_approval(
    store: &P2mrStore,
    seat: &SigningSeat<'_>,
    marker: Option<&dyn NonceMarker>,
    relays: Option<&dyn CheckpointRelays>,
    entropy: &mut impl Entropy,
    txid: &Txid,
    inputs: &[SignInput],
    now: u64,
) -> Result<Signed, LedgerError> {
    let plan = plan(store, seat, txid, inputs)?;
    let exchanged = if plan.needs_exchange() {
        let wanted = plan.eligible(inputs);
        Some(exchange_now(
            store, seat, marker, relays, entropy, txid, &wanted, now,
        ))
    } else {
        None
    };
    finish(store, seat, txid, inputs, plan, exchanged)
}

#[expect(
    clippy::too_many_arguments,
    reason = "The state records, the relays, the clock and the approval's inputs are separate."
)]
fn exchange_now(
    store: &P2mrStore,
    seat: &SigningSeat<'_>,
    marker: Option<&dyn NonceMarker>,
    relays: Option<&dyn CheckpointRelays>,
    entropy: &mut impl Entropy,
    txid: &Txid,
    inputs: &[&SignInput],
    now: u64,
) -> Result<Vec<Option<u64>>, Exchange> {
    let relays = relays
        .filter(|r| r.relays() > 0)
        .ok_or(Exchange::Fallback(Fallback::NoRelays))?;
    let marker = marker.ok_or(Exchange::Fallback(Fallback::Marker))?;
    let start = begin(store, seat, Some(marker))?;
    let address = seat.checkpoint_address();
    let read = |relays: &dyn CheckpointRelays| {
        (0..relays.relays())
            .map(|relay| relays.read(relay, &address))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| Exchange::Fallback(Fallback::Relay))
    };
    check_read(store, seat, &start, &read(relays)?)?;
    let reserved = reserve(store, seat, marker, &start, entropy, txid, inputs, now)?;
    if let Some(checkpoint) = &reserved.publish {
        // Every relay must accept it, and then return it as the newest.
        for relay in 0..relays.relays() {
            relays
                .publish(relay, &address, checkpoint)
                .map_err(|_| Exchange::Fallback(Fallback::Relay))?;
        }
        return check_readback(store, seat, &reserved, &read(relays)?);
    }
    check_readback(store, seat, &reserved, &[])
}

/// Sign every input once the exchange ran (`Some`) or was not needed (`None`): statefully at
/// each reserved position, statelessly otherwise, storing every signature's exact bytes after
/// checking it.
pub(crate) fn finish(
    store: &P2mrStore,
    seat: &SigningSeat<'_>,
    txid: &Txid,
    inputs: &[SignInput],
    plan: Plan,
    exchanged: Option<Result<Vec<Option<u64>>, Exchange>>,
) -> Result<Signed, LedgerError> {
    let Plan {
        mut stored,
        eligible,
        mut fallback,
    } = plan;
    let mut positions = vec![None; inputs.len()];
    match exchanged {
        None => {}
        Some(Ok(reserved)) => {
            for (i, position) in eligible.iter().zip(reserved) {
                match position {
                    Some(position) => positions[*i] = Some(position),
                    None => fallback = Some(Fallback::Exhausted),
                }
            }
        }
        Some(Err(Exchange::Fallback(reason))) => fallback = Some(reason),
        // The journal itself failed: nothing stateful happens, and the approval still
        // signs statelessly below if the store can keep the bytes.
        Some(Err(Exchange::Store(error))) => {
            let _ = error;
            fallback = Some(Fallback::Store);
        }
    }
    let mut out = Vec::with_capacity(inputs.len());
    for (i, input) in inputs.iter().enumerate() {
        if let Some(stored) = stored[i].take() {
            positions[i] = signing::signature_position(&stored);
            out.push(stored);
            continue;
        }
        let (device, cache) = seat
            .material(&input.key)
            .ok_or(LedgerError::ProposalIneligible)?;
        let mut signature = None;
        if let Some(position) = positions[i] {
            let signed = seat
                .custody
                .sign(
                    seat.setup,
                    device,
                    cache,
                    &input.sighash,
                    SigningPath::Stateful { position },
                )
                .ok()
                .filter(|sig| {
                    signing::verify(&input.key, &input.sighash, sig)
                        && signing::signature_position(sig) == Some(position)
                });
            match signed {
                Some(sig) => {
                    store.put_signature(txid, input.index, seat.seat, &sig)?;
                    store.set_reservation_state(&seat.device, position, SIGNED)?;
                    signature = Some(sig);
                }
                None => {
                    // A failed check burns the position; the input is signed statelessly.
                    store.set_reservation_state(&seat.device, position, BURNED)?;
                    positions[i] = None;
                    fallback = Some(Fallback::Check);
                }
            }
        }
        let signature = match signature {
            Some(sig) => sig,
            None => {
                // Rebuilt from the words and the public key alone: no tree, no cache.
                let sig = seat
                    .custody
                    .sign_stateless(seat.setup, device, input.key.as_bytes(), &input.sighash)
                    .map_err(|_| LedgerError::ProposalIneligible)?;
                if !signing::verify(&input.key, &input.sighash, &sig)
                    || signing::signature_position(&sig).is_some()
                {
                    return Err(LedgerError::ProposalIneligible);
                }
                store.put_signature(txid, input.index, seat.seat, &sig)?;
                sig
            }
        };
        out.push(signature);
    }
    Ok(Signed {
        signatures: out,
        positions,
        fallback,
    })
}

/// Why a state exchange stopped.
pub(crate) enum Exchange {
    /// Sign statelessly, for this reason.
    Fallback(Fallback),
    /// The journal failed.
    Store(LedgerError),
}

impl From<rusqlite::Error> for Exchange {
    fn from(error: rusqlite::Error) -> Self {
        Self::Store(error.into())
    }
}

impl From<LedgerError> for Exchange {
    fn from(error: LedgerError) -> Self {
        Self::Store(error)
    }
}

fn marker_fault(_: MarkerError) -> Exchange {
    Exchange::Fallback(Fallback::Marker)
}

/// The installation nonce of a checkpoint (spec §5): `HMAC-SHA256(marker root,
/// "RoundTable/P2MR/installation/v3" ‖ setup id ‖ seat)[0:16]`.
fn installation_nonce(binding: &[u8; 32], setup: &[u8; 32], seat: u8) -> [u8; 16] {
    let mut engine = hmac::HmacEngine::<sha256::Hash>::new(binding);
    engine.input(b"RoundTable/P2MR/installation/v3");
    engine.input(setup);
    engine.input(&[seat]);
    let mac = hmac::Hmac::from_engine(engine).to_byte_array();
    mac[..16].try_into().expect("16 bytes")
}

/// The counter a checkpoint records after `next` positions were reserved.
fn counter(next: u64, exhausted: bool) -> Counter {
    if exhausted || next >= STATIC_CAPACITY {
        Counter::Exhausted
    } else {
        Counter::Issued(next as u16)
    }
}

/// What the journal and the marker said before any relay was read.
pub(crate) struct Start {
    marked: u64,
    confirmed_sequence: u64,
}

/// Before the relays: the journal and the marker must agree. The first use of a device id
/// journals it, then marks it.
pub(crate) fn begin(
    store: &P2mrStore,
    seat: &SigningSeat<'_>,
    marker: Option<&dyn NonceMarker>,
) -> Result<Start, Exchange> {
    let marker = marker.ok_or(Exchange::Fallback(Fallback::Marker))?;
    let key = seat.marker_key();
    let device = &seat.device;
    let marked = marker.read(key).map_err(marker_fault)?;
    let row = match store.device(device)? {
        Some(row) => row,
        None => {
            if marked.is_some() {
                // The marker knows this key and the journal does not: the table's folder
                // was rolled back or copied.
                store.insert_device(device, true)?;
                return Err(Exchange::Fallback(Fallback::Rollback));
            }
            store.insert_device(device, false)?;
            store.device(device)?.ok_or(LedgerError::Io)?
        }
    };
    if row.rolled_back {
        return Err(Exchange::Fallback(Fallback::Rollback));
    }
    if row.exhausted && row.next >= STATIC_CAPACITY && row.confirmed >= STATIC_CAPACITY {
        return Err(Exchange::Fallback(Fallback::Exhausted));
    }
    let marked = match marked {
        None if row.next == 0 => {
            marker.advance(key, 0).map_err(marker_fault)?;
            0
        }
        None => {
            store.mark_rolled_back(device)?;
            return Err(Exchange::Fallback(Fallback::Rollback));
        }
        Some(value) if value > row.next => {
            // The journal is behind the marker: the table's folder was rolled back.
            store.mark_rolled_back(device)?;
            return Err(Exchange::Fallback(Fallback::Rollback));
        }
        Some(value) => value,
    };
    Ok(Start {
        marked,
        confirmed_sequence: row.confirmed_sequence,
    })
}

/// Read: the newest checkpoint each relay returned. Every authenticated one must be on the
/// journaled chain, with its journaled event time, or this is a rollback or a clone; and as
/// Tally requires, some relay must return the newest confirmed checkpoint or a later one.
pub(crate) fn check_read(
    store: &P2mrStore,
    seat: &SigningSeat<'_>,
    start: &Start,
    newest: &[Option<Held>],
) -> Result<(), Exchange> {
    let device = &seat.device;
    let mut covered = start.confirmed_sequence == 0;
    for held in newest.iter().flatten() {
        // Only this member signs events at this address, so a newest checkpoint that does
        // not open hides the real one: fail closed.
        let checkpoint = seat
            .custody
            .open_checkpoint(seat.setup, seat.seat, *device, &held.sealed)
            .map_err(|_| Exchange::Fallback(Fallback::Relay))?;
        let digest = checkpoint.digest().map_err(|_| LedgerError::Io)?;
        if store.journaled(device, checkpoint.sequence)? != Some((digest, held.created_at)) {
            store.mark_rolled_back(device)?;
            return Err(Exchange::Fallback(Fallback::Rollback));
        }
        covered |= checkpoint.sequence >= start.confirmed_sequence;
    }
    if !covered {
        // Every relay lost the checkpoint that burned the newest positions.
        return Err(Exchange::Fallback(Fallback::Relay));
    }
    Ok(())
}

/// Positions reserved for an approval, and the checkpoint the relays must take for them.
pub(crate) struct Reserved {
    positions: Vec<Option<u64>>,
    /// The checkpoint to publish to every relay; `None` when no position was reserved.
    pub publish: Option<Held>,
    confirmed: u64,
    sequence: u64,
}

/// Reserve: one position per input in input order, a retry reusing its position; journal,
/// then the marker by compare-and-swap, then a journaled checkpoint covering every
/// reservation, sealed and timed strictly after its predecessor.
#[expect(
    clippy::too_many_arguments,
    reason = "The state records, the clock and the approval's inputs are separate."
)]
pub(crate) fn reserve(
    store: &P2mrStore,
    seat: &SigningSeat<'_>,
    marker: &dyn NonceMarker,
    start: &Start,
    entropy: &mut impl Entropy,
    txid: &Txid,
    inputs: &[&SignInput],
    now: u64,
) -> Result<Reserved, Exchange> {
    let key = seat.marker_key();
    let device = &seat.device;
    let row = store.device(device)?.ok_or(LedgerError::Io)?;
    if row.rolled_back {
        return Err(Exchange::Fallback(Fallback::Rollback));
    }
    let mut positions = Vec::with_capacity(inputs.len());
    let mut next = row.next;
    let mut exhausted = row.exhausted;
    {
        let transaction = store.connection.unchecked_transaction()?;
        for input in inputs {
            let tag = reservation_tag(&seat.setup, input.index, &input.sighash);
            match store.reservation(device, &tag)? {
                Some((position, state)) if state != BURNED => positions.push(Some(position)),
                Some(_) => positions.push(None),
                None if exhausted || next >= STATIC_CAPACITY => positions.push(None),
                None => {
                    let position = next;
                    next += 1;
                    if next == STATIC_CAPACITY {
                        // The last position: exhaustion goes on record before it is used.
                        exhausted = true;
                    }
                    transaction.execute(
                        "INSERT INTO reservation (device, position, tag, txid, input, state)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                        params![
                            device,
                            position,
                            tag,
                            txid_bytes(txid),
                            input.index,
                            RESERVED
                        ],
                    )?;
                    positions.push(Some(position));
                }
            }
        }
        transaction.execute(
            "UPDATE device SET next = ?2, exhausted = ?3 WHERE device = ?1",
            params![device, next, i64::from(exhausted)],
        )?;
        transaction.commit()?;
    }
    let confirmed = if exhausted { STATIC_CAPACITY } else { next };
    if positions.iter().all(Option::is_none) {
        return Ok(Reserved {
            positions,
            publish: None,
            confirmed,
            sequence: 0,
        });
    }

    // Then the marker, by compare-and-swap from what it held.
    let marker_value = if exhausted { MARKER_EXHAUSTED } else { next };
    if marker_value > start.marked {
        marker
            .consume(key, start.marked, marker_value)
            .map_err(marker_fault)?;
    }

    // Then a checkpoint covering every reservation, journaled before it is published.
    let wanted = counter(next, exhausted);
    let (checkpoint, held) = match store.newest_checkpoint(device)? {
        Some((c, held))
            if c.entries
                .iter()
                .any(|(d, n)| d.0 == *device && *n == wanted) =>
        {
            // A retry publishes exactly the journaled event again.
            (c, held)
        }
        previous => {
            let binding = marker
                .installation_binding(seat.history)
                .map_err(marker_fault)?;
            let (sequence, predecessor, created_at) = match &previous {
                Some((p, held)) => (
                    p.sequence + 1,
                    p.digest().map_err(|_| LedgerError::Io)?,
                    now.max(held.created_at + 1),
                ),
                None => (1, [0; 32], now),
            };
            let checkpoint = Checkpoint {
                installation_nonce: installation_nonce(&binding, &seat.setup, seat.seat),
                sequence,
                predecessor,
                entries: vec![(roundtable_p2mr::DeviceId(*device), wanted)],
            };
            let body = checkpoint.body().map_err(|_| LedgerError::Io)?;
            let digest = checkpoint.digest().map_err(|_| LedgerError::Io)?;
            let mut nonce = [0; 12];
            entropy
                .fill(&mut nonce)
                .ok_or(Exchange::Fallback(Fallback::Relay))?;
            let sealed = seat
                .custody
                .seal_checkpoint(seat.setup, seat.seat, *device, &checkpoint, nonce)
                .map_err(|_| Exchange::Fallback(Fallback::Relay))?;
            store.connection.execute(
                "INSERT INTO checkpoint (device, sequence, digest, body, created_at, sealed)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![device, sequence, digest, body, created_at, sealed],
            )?;
            (checkpoint, Held { sealed, created_at })
        }
    };
    Ok(Reserved {
        positions,
        publish: Some(held),
        confirmed,
        sequence: checkpoint.sequence,
    })
}

/// Readback: every relay must return exactly the published checkpoint as its newest. Then
/// the positions are confirmed and may sign statefully.
pub(crate) fn check_readback(
    store: &P2mrStore,
    seat: &SigningSeat<'_>,
    reserved: &Reserved,
    newest: &[Option<Held>],
) -> Result<Vec<Option<u64>>, Exchange> {
    let Some(published) = &reserved.publish else {
        return Ok(reserved.positions.clone());
    };
    if newest.is_empty() || newest.iter().any(|held| held.as_ref() != Some(published)) {
        return Err(Exchange::Fallback(Fallback::Relay));
    }
    store.connection.execute(
        "UPDATE device SET confirmed = MAX(confirmed, ?2),
                           confirmed_sequence = MAX(confirmed_sequence, ?3)
         WHERE device = ?1",
        params![seat.device, reserved.confirmed, reserved.sequence],
    )?;
    Ok(reserved.positions.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(name: &str) -> P2mrStore {
        let directory = std::env::temp_dir().join(format!(
            "p2mr-state-{name}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        P2mrStore::open(&directory.join("table-p2mr.sqlite3")).unwrap()
    }

    #[test]
    fn the_database_refuses_a_foreign_file_and_reopens_its_own() {
        let directory =
            std::env::temp_dir().join(format!("p2mr-state-open-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let path = P2mrStore::path_beside(&directory.join("table.db"));
        assert_eq!(path, directory.join("table-p2mr.sqlite3"));
        let opened = P2mrStore::open(&path).unwrap();
        opened.set_meta("fee", 3).unwrap();
        drop(opened);
        assert_eq!(
            P2mrStore::open(&path).unwrap().meta("fee").unwrap(),
            Some(3)
        );
        let foreign = directory.join("foreign.sqlite3");
        let connection = Connection::open(&foreign).unwrap();
        connection.execute_batch("CREATE TABLE t (x)").unwrap();
        drop(connection);
        assert!(P2mrStore::open(&foreign).is_err());
    }

    #[test]
    fn consent_is_journaled_once_and_signatures_keep_their_first_bytes() {
        let store = store("consent");
        let txid = Txid::from_byte_array([4; 32]);
        store.journal_consent(&txid, [1; 32]).unwrap();
        store.journal_consent(&txid, [1; 32]).unwrap();
        assert_eq!(
            store.journal_consent(&txid, [2; 32]),
            Err(LedgerError::ProposalIneligible)
        );
        store.put_signature(&txid, 0, 1, &[7; 3]).unwrap();
        store.put_signature(&txid, 0, 1, &[8; 3]).unwrap();
        assert_eq!(store.signature(&txid, 0, 1).unwrap(), Some(vec![7; 3]));
    }

    #[test]
    fn a_seat_holds_a_bounded_number_of_partial_signature_blobs() {
        let store = store("fragments");
        let fragment = |txid: u16, digest: u8, index: u8| {
            let mut id = [0; 32];
            id[..2].copy_from_slice(&txid.to_be_bytes());
            (
                Txid::from_byte_array(id),
                Fragment {
                    seat: 2,
                    index,
                    count: 2,
                    digest: [digest; 32],
                    chunk: vec![0; 8],
                },
            )
        };
        // Two partial blobs for one proposal; a third is refused, a missing fragment of a
        // held one is not.
        for digest in [1, 2] {
            let (txid, f) = fragment(1, digest, 0);
            assert_eq!(store.put_fragment(&txid, &f).unwrap(), None);
        }
        let (txid, f) = fragment(1, 3, 0);
        assert_eq!(store.put_fragment(&txid, &f), Err(LedgerError::Capacity));
        let (txid, f) = fragment(1, 1, 1);
        assert_eq!(
            store.put_fragment(&txid, &f).unwrap().map(|f| f.len()),
            Some(2)
        );
        // At most MAX_FRAGMENTS_PER_SEAT fragments of one seat in all.
        for n in 0..(MAX_FRAGMENTS_PER_SEAT - 3) {
            let (txid, f) = fragment(10 + (n / 2) as u16, 1, (n % 2) as u8);
            let _ = store.put_fragment(&txid, &f).unwrap();
        }
        let (txid, f) = fragment(9, 1, 0);
        assert_eq!(store.put_fragment(&txid, &f), Err(LedgerError::Capacity));
        // A redelivered fragment is no new fragment.
        let (txid, f) = fragment(10, 1, 0);
        assert!(store.put_fragment(&txid, &f).is_ok());
    }

    #[test]
    fn exhaustion_is_recorded_everywhere_before_the_last_position_is_used() {
        use crate::table::nonce_marker::MemoryMarker;
        let store = store("exhaustion");
        let custody = crate::table::negotiation::test_support::p2mr_custody(0);
        let cache = custody.cache_bytes();
        let device = [5; 20];
        let seat = SigningSeat {
            setup: [6; 32],
            seat: 0,
            device,
            static_key: P2mrKey::from_slice(&custody.static_key).unwrap(),
            cache: &cache,
            older: &[],
            custody: &custody,
            history: [7; 32],
        };
        // The key has issued all but its last two positions.
        store
            .connection
            .execute(
                "INSERT INTO device (device, next, confirmed, exhausted, rolled_back)
                 VALUES (?1, 65534, 65534, 0, 0)",
                [device],
            )
            .unwrap();
        let marker = MemoryMarker::default();
        marker.advance(seat.marker_key(), 65_534).unwrap();
        let relays = MemoryRelays::new(1);
        let txid = Txid::from_byte_array([8; 32]);
        let inputs = (0..3u32)
            .map(|index| SignInput {
                index,
                sighash: [index as u8 + 1; 32],
                key: seat.static_key,
            })
            .collect::<Vec<_>>();
        let signed = sign_approval(
            &store,
            &seat,
            Some(&marker),
            Some(&relays),
            &mut crate::table::member::OsEntropy,
            &txid,
            &inputs,
            1_000,
        )
        .unwrap();
        assert_eq!(signed.positions, vec![Some(65_534), Some(65_535), None]);
        assert_eq!(signed.fallback, Some(Fallback::Exhausted));
        assert_eq!(
            signing::signature_position(&signed.signatures[1]),
            Some(65_535)
        );
        assert_eq!(signing::signature_position(&signed.signatures[2]), None);
        // The marker and the relay's newest checkpoint say exhausted.
        assert_eq!(marker.get(seat.marker_key()), Some(MARKER_EXHAUSTED));
        let held = relays.held(0, &seat.checkpoint_address());
        let newest = custody
            .open_checkpoint(seat.setup, 0, device, held.last().unwrap())
            .unwrap();
        assert_eq!(
            newest.entries,
            vec![(roundtable_p2mr::DeviceId(device), Counter::Exhausted)]
        );
        // From then on the key signs statelessly.
        let later = sign_approval(
            &store,
            &seat,
            Some(&marker),
            Some(&relays),
            &mut crate::table::member::OsEntropy,
            &Txid::from_byte_array([9; 32]),
            &inputs[..1],
            1_001,
        )
        .unwrap();
        assert_eq!(later.positions, vec![None]);
        assert_eq!(later.fallback, Some(Fallback::Exhausted));
    }
}
