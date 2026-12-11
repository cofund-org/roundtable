//! The Post-quantum (P2MR) wallet model: the engine's second wallet model, beside BDK's.
//!
//! A P2MR table has no output descriptor, so BDK cannot track it. This module tracks the
//! table's addresses itself (`docs/post-quantum-multisig.md` §3, §6.6, §6.8):
//!
//! - **Watching.** Every keychain (0 receive, 1 change) of every lane (one per seat) is
//!   watched from position 0 up to the highest position in use plus the gap limit of 20, and
//!   from every device record's start position up to that position plus 20. At each watched
//!   position the wallet watches every candidate script the table gives
//!   ([`P2mrTable::candidates`]): the keys in force, and for each seat whose key there comes
//!   from a device record, the leaf with that seat's previous key. A script that received
//!   coins keeps its script whatever later records say: the first script found funded at a
//!   position is pinned, and stays watched.
//! - **Chain access** is by script hash, through a [`ChainSource`]: a subscription status per
//!   script (the history is read again only when its status changed), the script's history,
//!   and the transactions it names. Unspent outputs, balances and confirmations follow from
//!   the stored history; nothing is taken from the server's own balance answers.
//! - **Storage** is written by hand, in one SQLite database per table
//!   (`wallet-v3-p2mr.sqlite3` in the table's folder), bound to the wallet id.
//! - **The receive address** is lane 0's receive keychain at the newest position where a
//!   member's key changed (position 0 when the table forms). **Change** goes to a fresh
//!   position in the proposer's change lane: beyond every position in use and every position
//!   this device already reserved for its own proposals.
//!
//! - **The mempool.** Electrum's script history lists mempool transactions too (height 0, or
//!   -1 with an unconfirmed parent), so the history read is the history-with-mempool read:
//!   unconfirmed receipts and payments show as pending, and a coin with a mempool spender is
//!   neither unspent nor actionable ([`ChainFacts`]).
//! - **The page.** [`P2mrTracker::recent_transactions`] gives the same transaction rows as the
//!   BDK wallets', and [`ChainFacts`] the chain facts the coordinator's payment statuses need,
//!   without a connection.
//!
//! The recovery file (`RTBLPQ03`) and the watch-only export (`RTBLPQW1`) of spec §6 are
//! built here too, from the public Agreement, the device records and the address secret.
//!
//! Nothing here signs, holds a private key or opens a socket.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use bitcoin::consensus::{deserialize, serialize};
use bitcoin::hashes::Hash;
use bitcoin::{OutPoint, Script, ScriptBuf, Transaction, TxOut, Txid};
use roundtable::app::observations::WalletTransaction;
use roundtable_core::spend_verification::script::p2mr::P2mrTable;
use roundtable_p2mr::records::{RecoveryFile, GAP_LIMIT};
use roundtable_p2mr::{AddressSecret, Coordinates, Keychain, LaneStarts, P2mrAddress};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};

/// The gap limit: positions watched beyond the highest in use, per lane and keychain.
pub const GAP: u32 = GAP_LIMIT;
/// The most scripts one table watches. A table that would need more is refused rather than
/// scanned without bound.
pub const MAX_WATCHED_SCRIPTS: usize = 20_000;
/// The most history entries kept for one script.
pub const MAX_HISTORY_PER_SCRIPT: usize = 2_000;
/// Scripts asked about in one batch.
pub const BATCH: usize = 50;
/// The wallet database's name in the table's folder.
pub const WALLET_STORE: &str = "wallet-v3-p2mr.sqlite3";

const SCHEMA_VERSION: i64 = 1;

/// Why tracking failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrackingError {
    /// The chain source failed or answered inconsistently.
    Source(String),
    /// The wallet database failed, or belongs to another table or schema.
    Store(String),
    /// The table refused coordinates or a script.
    Table,
    /// More scripts or history than the limits allow.
    Limit,
    /// A recovery file or watch-only export is malformed or of another network.
    File,
}

impl std::fmt::Display for TrackingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "P2MR wallet: {self:?}")
    }
}

impl std::error::Error for TrackingError {}

impl From<rusqlite::Error> for TrackingError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Store(error.to_string())
    }
}

/// One history entry of a script: a transaction and its height, Electrum style (0 or less
/// for the mempool).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HistoryEntry {
    /// The transaction.
    pub txid: Txid,
    /// Its confirmation height, or 0 (or -1, unconfirmed parent) in the mempool.
    pub height: i32,
}

/// Where the wallet reads the chain: Electrum, by script hash.
pub trait ChainSource {
    /// The chain tip's height.
    fn tip(&mut self) -> Result<u32, TrackingError>;
    /// The subscription status of each script (`blockchain.scripthash.subscribe`): an opaque
    /// value that changes whenever the script's history changes, `None` with no history.
    fn statuses(&mut self, scripts: &[ScriptBuf]) -> Result<Vec<Option<String>>, TrackingError>;
    /// The history of each script (`blockchain.scripthash.get_history`).
    fn histories(&mut self, scripts: &[ScriptBuf])
        -> Result<Vec<Vec<HistoryEntry>>, TrackingError>;
    /// One transaction (`blockchain.transaction.get`).
    fn transaction(&mut self, txid: &Txid) -> Result<Transaction, TrackingError>;
}

/// One unspent output of the table.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Utxo {
    /// The coin.
    pub outpoint: OutPoint,
    /// Its value and script.
    pub txout: TxOut,
    /// The address's coordinates.
    pub at: Coordinates,
    /// Its confirmation height; `None` in the mempool.
    pub height: Option<u32>,
}

impl Utxo {
    /// Confirmations at `tip`: 0 in the mempool.
    pub fn confirmations(&self, tip: u32) -> u32 {
        match self.height {
            Some(height) if height <= tip => tip - height + 1,
            _ => 0,
        }
    }
}

/// The table's balance, in satoshis.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Balance {
    /// Confirmed and unspent: what a payment may spend.
    pub confirmed_sat: u64,
    /// Unspent outputs of transactions still in the mempool.
    pub pending_sat: u64,
    /// Both.
    pub total_sat: u64,
}

/// One transaction of the table's history.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HistoryItem {
    /// The transaction.
    pub txid: Txid,
    /// Its confirmation height; `None` in the mempool.
    pub height: Option<u32>,
    /// Confirmations at the stored tip.
    pub confirmations: u32,
    /// The value it paid to the table's addresses.
    pub received_sat: u64,
    /// The value of the table's coins it spent.
    pub sent_sat: u64,
    /// Its fee, when every input is a coin this wallet knows.
    pub fee_sat: Option<u64>,
}

/// What one [`P2mrTracker::sync`] did.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SyncReport {
    /// The tip the sync ended at.
    pub tip: u32,
    /// Scripts watched.
    pub watched: usize,
    /// Scripts whose history was read again.
    pub changed: usize,
    /// Transactions fetched.
    pub fetched: usize,
    /// Every position in use, for the coordinator's device records.
    pub used: Vec<Coordinates>,
}

fn keychain_code(keychain: Keychain) -> u8 {
    keychain.code()
}

fn keychain_from(code: u8) -> Result<Keychain, TrackingError> {
    match code {
        0 => Ok(Keychain::Receive),
        1 => Ok(Keychain::Change),
        _ => Err(TrackingError::Store("unknown keychain".into())),
    }
}

/// The table's wallet database: watched scripts, their statuses and histories, the
/// transactions they name, pinned scripts and this device's reserved change positions.
pub struct P2mrWalletStore {
    connection: Connection,
}

impl P2mrWalletStore {
    /// Open or create the database at `path` for the table `wallet_id`. A database of
    /// another table or another schema is refused.
    pub fn open(path: &Path, wallet_id: [u8; 32]) -> Result<Self, TrackingError> {
        let connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_FULL_MUTEX
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        connection.busy_timeout(std::time::Duration::from_secs(5))?;
        connection.pragma_update(None, "foreign_keys", true)?;
        connection.pragma_update(None, "secure_delete", true)?;
        Self::initialize(connection, wallet_id)
    }

    /// A database in memory, for tests.
    #[allow(dead_code)]
    pub fn in_memory(wallet_id: [u8; 32]) -> Result<Self, TrackingError> {
        Self::initialize(Connection::open_in_memory()?, wallet_id)
    }

    fn initialize(connection: Connection, wallet_id: [u8; 32]) -> Result<Self, TrackingError> {
        connection.execute_batch(
            "BEGIN IMMEDIATE;
            CREATE TABLE IF NOT EXISTS p2mr_meta(name TEXT PRIMARY KEY, value BLOB NOT NULL) STRICT;
            CREATE TABLE IF NOT EXISTS p2mr_script(script BLOB PRIMARY KEY, keychain INTEGER NOT NULL, lane INTEGER NOT NULL, position INTEGER NOT NULL, status TEXT) STRICT;
            CREATE INDEX IF NOT EXISTS p2mr_script_at ON p2mr_script(keychain, lane, position);
            CREATE TABLE IF NOT EXISTS p2mr_history(script BLOB NOT NULL, txid BLOB NOT NULL, height INTEGER NOT NULL, PRIMARY KEY(script, txid)) STRICT;
            CREATE TABLE IF NOT EXISTS p2mr_tx(txid BLOB PRIMARY KEY, raw BLOB NOT NULL) STRICT;
            CREATE TABLE IF NOT EXISTS p2mr_pinned(keychain INTEGER NOT NULL, lane INTEGER NOT NULL, position INTEGER NOT NULL, script BLOB NOT NULL, PRIMARY KEY(keychain, lane, position)) STRICT;
            CREATE TABLE IF NOT EXISTS p2mr_reserved(lane INTEGER NOT NULL, position INTEGER NOT NULL, txid BLOB NOT NULL, PRIMARY KEY(lane, position)) STRICT;
            CREATE TABLE IF NOT EXISTS p2mr_seen(txid BLOB PRIMARY KEY, at INTEGER NOT NULL) STRICT;
            COMMIT;",
        )?;
        let store = Self { connection };
        match store.meta("schema")? {
            None => store.set_meta("schema", &SCHEMA_VERSION.to_be_bytes())?,
            Some(value) if value == SCHEMA_VERSION.to_be_bytes() => {}
            Some(_) => return Err(TrackingError::Store("another schema version".into())),
        }
        match store.meta("wallet")? {
            None => store.set_meta("wallet", &wallet_id)?,
            Some(value) if value == wallet_id => {}
            Some(_) => return Err(TrackingError::Store("the database of another table".into())),
        }
        Ok(store)
    }

    fn meta(&self, name: &str) -> Result<Option<Vec<u8>>, TrackingError> {
        Ok(self
            .connection
            .query_row(
                "SELECT value FROM p2mr_meta WHERE name = ?1",
                params![name],
                |row| row.get(0),
            )
            .optional()?)
    }

    fn set_meta(&self, name: &str, value: &[u8]) -> Result<(), TrackingError> {
        self.connection.execute(
            "INSERT INTO p2mr_meta(name, value) VALUES (?1, ?2)
             ON CONFLICT(name) DO UPDATE SET value = excluded.value",
            params![name, value],
        )?;
        Ok(())
    }

    /// The tip of the last completed sync.
    pub fn tip(&self) -> Result<Option<u32>, TrackingError> {
        Ok(self
            .meta("tip")?
            .and_then(|value| <[u8; 4]>::try_from(value.as_slice()).ok())
            .map(u32::from_be_bytes))
    }

    fn set_tip(&self, tip: u32) -> Result<(), TrackingError> {
        self.set_meta("tip", &tip.to_be_bytes())
    }

    fn watch(&self, at: Coordinates, script: &Script) -> Result<bool, TrackingError> {
        Ok(self.connection.execute(
            "INSERT OR IGNORE INTO p2mr_script(script, keychain, lane, position, status)
             VALUES (?1, ?2, ?3, ?4, NULL)",
            params![
                script.as_bytes(),
                keychain_code(at.keychain),
                at.lane,
                at.position
            ],
        )? == 1)
    }

    fn watched_count(&self) -> Result<usize, TrackingError> {
        let count: i64 =
            self.connection
                .query_row("SELECT COUNT(*) FROM p2mr_script", [], |row| row.get(0))?;
        Ok(count as usize)
    }

    /// Every watched script with its coordinates and stored status.
    fn scripts(&self) -> Result<Vec<(ScriptBuf, Coordinates, Option<String>)>, TrackingError> {
        let mut statement = self.connection.prepare(
            "SELECT script, keychain, lane, position, status FROM p2mr_script
             ORDER BY keychain, lane, position, script",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, u8>(1)?,
                row.get::<_, u8>(2)?,
                row.get::<_, u32>(3)?,
                row.get::<_, Option<String>>(4)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (script, keychain, lane, position, status) = row?;
            out.push((
                ScriptBuf::from_bytes(script),
                Coordinates {
                    keychain: keychain_from(keychain)?,
                    lane,
                    position,
                },
                status,
            ));
        }
        Ok(out)
    }

    /// Replace a script's history and status in one transaction.
    fn put_history(
        &mut self,
        script: &Script,
        status: Option<&str>,
        history: &[HistoryEntry],
    ) -> Result<(), TrackingError> {
        let tx = self.connection.transaction()?;
        tx.execute(
            "DELETE FROM p2mr_history WHERE script = ?1",
            params![script.as_bytes()],
        )?;
        for entry in history {
            tx.execute(
                "INSERT OR REPLACE INTO p2mr_history(script, txid, height) VALUES (?1, ?2, ?3)",
                params![
                    script.as_bytes(),
                    entry.txid.to_byte_array().to_vec(),
                    entry.height
                ],
            )?;
        }
        tx.execute(
            "UPDATE p2mr_script SET status = ?2 WHERE script = ?1",
            params![script.as_bytes(), status],
        )?;
        tx.commit()?;
        Ok(())
    }

    fn put_transaction(&self, tx: &Transaction) -> Result<(), TrackingError> {
        self.connection.execute(
            "INSERT OR IGNORE INTO p2mr_tx(txid, raw) VALUES (?1, ?2)",
            params![tx.compute_txid().to_byte_array().to_vec(), serialize(tx)],
        )?;
        Ok(())
    }

    /// Every transaction some watched script's current history names, with its height
    /// (`None` in the mempool). Transactions a server no longer lists drop out.
    fn live_transactions(&self) -> Result<Vec<(Transaction, Option<u32>)>, TrackingError> {
        let mut statement = self.connection.prepare(
            "SELECT t.raw, MAX(h.height) FROM p2mr_history h JOIN p2mr_tx t ON t.txid = h.txid
             GROUP BY h.txid ORDER BY MAX(h.height) <= 0, MAX(h.height), h.txid",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (raw, height) = row?;
            let tx: Transaction = deserialize(&raw)
                .map_err(|_| TrackingError::Store("a stored transaction is unreadable".into()))?;
            let height = u32::try_from(height).ok().filter(|h| *h > 0);
            out.push((tx, height));
        }
        Ok(out)
    }

    /// Every txid some history names but whose transaction is not stored.
    fn missing_transactions(&self) -> Result<Vec<Txid>, TrackingError> {
        let mut statement = self.connection.prepare(
            "SELECT DISTINCT h.txid FROM p2mr_history h LEFT JOIN p2mr_tx t ON t.txid = h.txid
             WHERE t.txid IS NULL",
        )?;
        let rows = statement.query_map([], |row| row.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for row in rows {
            let bytes: [u8; 32] = row?
                .try_into()
                .map_err(|_| TrackingError::Store("a stored txid is malformed".into()))?;
            out.push(Txid::from_byte_array(bytes));
        }
        Ok(out)
    }

    /// Every coordinate one of whose scripts has history, with the script that received
    /// first there: the lowest confirmation height, the mempool last.
    fn funded(&self) -> Result<BTreeMap<CoordKey, ScriptBuf>, TrackingError> {
        let mut statement = self.connection.prepare(
            "SELECT s.keychain, s.lane, s.position, s.script,
                    MIN(CASE WHEN h.height > 0 THEN h.height ELSE 2147483647 END) AS first
             FROM p2mr_history h JOIN p2mr_script s ON s.script = h.script
             GROUP BY s.script ORDER BY s.keychain, s.lane, s.position, first, s.script",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, u8>(0)?,
                row.get::<_, u8>(1)?,
                row.get::<_, u32>(2)?,
                row.get::<_, Vec<u8>>(3)?,
            ))
        })?;
        let mut out = BTreeMap::new();
        for row in rows {
            let (keychain, lane, position, script) = row?;
            out.entry((keychain, lane, position))
                .or_insert_with(|| ScriptBuf::from_bytes(script));
        }
        Ok(out)
    }

    fn pinned(&self) -> Result<BTreeMap<CoordKey, ScriptBuf>, TrackingError> {
        let mut statement = self
            .connection
            .prepare("SELECT keychain, lane, position, script FROM p2mr_pinned")?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, u8>(0)?,
                row.get::<_, u8>(1)?,
                row.get::<_, u32>(2)?,
                row.get::<_, Vec<u8>>(3)?,
            ))
        })?;
        let mut out = BTreeMap::new();
        for row in rows {
            let (keychain, lane, position, script) = row?;
            out.insert((keychain, lane, position), ScriptBuf::from_bytes(script));
        }
        Ok(out)
    }

    fn pin(&self, at: CoordKey, script: &Script) -> Result<(), TrackingError> {
        self.connection.execute(
            "INSERT OR IGNORE INTO p2mr_pinned(keychain, lane, position, script)
             VALUES (?1, ?2, ?3, ?4)",
            params![at.0, at.1, at.2, script.as_bytes()],
        )?;
        Ok(())
    }

    /// Change positions this device reserved in `lane` for its own proposals.
    fn reserved(&self, lane: u8) -> Result<Option<u32>, TrackingError> {
        Ok(self.connection.query_row(
            "SELECT MAX(position) FROM p2mr_reserved WHERE lane = ?1",
            params![lane],
            |row| row.get(0),
        )?)
    }

    /// When this device first saw each transaction, in Unix seconds.
    fn seen(&self) -> Result<BTreeMap<Txid, u64>, TrackingError> {
        let mut statement = self.connection.prepare("SELECT txid, at FROM p2mr_seen")?;
        let rows = statement.query_map([], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?))
        })?;
        let mut out = BTreeMap::new();
        for row in rows {
            let (txid, at) = row?;
            let txid: [u8; 32] = txid
                .try_into()
                .map_err(|_| TrackingError::Store("a stored txid is malformed".into()))?;
            out.insert(Txid::from_byte_array(txid), u64::try_from(at).unwrap_or(0));
        }
        Ok(out)
    }

    fn note_seen(&self, txid: &Txid, now: u64) -> Result<(), TrackingError> {
        self.connection.execute(
            "INSERT OR IGNORE INTO p2mr_seen(txid, at) VALUES (?1, ?2)",
            params![
                txid.to_byte_array().to_vec(),
                i64::try_from(now).unwrap_or(i64::MAX)
            ],
        )?;
        Ok(())
    }

    fn reserve(&self, lane: u8, position: u32, txid: &Txid) -> Result<(), TrackingError> {
        self.connection.execute(
            "INSERT OR REPLACE INTO p2mr_reserved(lane, position, txid) VALUES (?1, ?2, ?3)",
            params![lane, position, txid.to_byte_array().to_vec()],
        )?;
        Ok(())
    }
}

/// Coordinates as stored: keychain code, lane, position.
type CoordKey = (u8, u8, u32);

fn coordinates_of(key: CoordKey) -> Result<Coordinates, TrackingError> {
    Ok(Coordinates {
        keychain: keychain_from(key.0)?,
        lane: key.1,
        position: key.2,
    })
}

/// The newest position where a member's key changed in lane 0's receive keychain: the table's
/// one receive address (design §6.8). `starts` holds every accepted device record's starts.
pub fn receive_position(starts: &[Vec<LaneStarts>]) -> u32 {
    starts
        .iter()
        .filter_map(|record| record.first())
        .map(|lane| lane.receive)
        .max()
        .unwrap_or(0)
}

/// Merge half-open ranges.
fn merge(mut ranges: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    ranges.retain(|(start, end)| start < end);
    ranges.sort_unstable();
    let mut out: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        match out.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => out.push((start, end)),
        }
    }
    out
}

/// One table's P2MR wallet: the table's keys and address secret, the start positions of its
/// device records, and the database.
pub struct P2mrTracker {
    table: P2mrTable,
    starts: Vec<Vec<LaneStarts>>,
    store: P2mrWalletStore,
}

impl P2mrTracker {
    /// The wallet of `table`, whose accepted device records start their keys at `starts`
    /// (one entry per record, each with every lane's starts). Every pinned script is applied
    /// to the table, so that an address with history keeps its script.
    pub fn new(
        mut table: P2mrTable,
        starts: Vec<Vec<LaneStarts>>,
        store: P2mrWalletStore,
    ) -> Result<Self, TrackingError> {
        for (key, script) in store.pinned()? {
            let at = coordinates_of(key)?;
            let address = table
                .address_with_history(at, &script)
                .map_err(|_| TrackingError::Table)?;
            table
                .pin_history(at, address.leaf)
                .map_err(|_| TrackingError::Table)?;
        }
        Ok(Self {
            table,
            starts,
            store,
        })
    }

    /// The table, with every pinned history applied.
    pub fn table(&self) -> &P2mrTable {
        &self.table
    }

    fn lanes(&self) -> u8 {
        self.table.members()
    }

    fn highest_used(&self, keychain: Keychain, lane: u8) -> Result<Option<u32>, TrackingError> {
        let code = keychain_code(keychain);
        Ok(self
            .store
            .funded()?
            .keys()
            .filter(|(k, l, _)| *k == code && *l == lane)
            .map(|(_, _, position)| *position)
            .max())
    }

    /// The positions watched in `keychain` of `lane`, as merged half-open ranges: from 0 up
    /// to the highest in use plus the gap limit, and from each device record's start up to
    /// that start plus the gap limit.
    pub fn windows(&self, keychain: Keychain, lane: u8) -> Result<Vec<(u32, u32)>, TrackingError> {
        let base = self
            .highest_used(keychain, lane)?
            .map_or(0, |highest| highest.saturating_add(1));
        let mut ranges = vec![(0, base.saturating_add(GAP))];
        for record in &self.starts {
            if let Some(lane_starts) = record.get(usize::from(lane)) {
                let start = match keychain {
                    Keychain::Receive => lane_starts.receive,
                    Keychain::Change => lane_starts.change,
                };
                ranges.push((start, start.saturating_add(GAP)));
            }
        }
        Ok(merge(ranges))
    }

    /// Every script to watch now: each candidate at each watched position, and each pinned
    /// script.
    pub fn watch_list(&self) -> Result<Vec<(Coordinates, ScriptBuf)>, TrackingError> {
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        for keychain in [Keychain::Receive, Keychain::Change] {
            for lane in 0..self.lanes() {
                for (start, end) in self.windows(keychain, lane)? {
                    for position in start..end {
                        let at = Coordinates {
                            keychain,
                            lane,
                            position,
                        };
                        for candidate in self
                            .table
                            .candidates(at)
                            .map_err(|_| TrackingError::Table)?
                        {
                            let script = candidate.script_pubkey();
                            if seen.insert(script.clone()) {
                                out.push((at, script));
                            }
                        }
                        if out.len() > MAX_WATCHED_SCRIPTS {
                            return Err(TrackingError::Limit);
                        }
                    }
                }
            }
        }
        for (key, script) in self.store.pinned()? {
            if seen.insert(script.clone()) {
                out.push((coordinates_of(key)?, script));
            }
        }
        Ok(out)
    }

    /// Read the chain: watch every script the gap limit calls for, read the history of each
    /// script whose status changed, fetch the transactions they name, and repeat while new
    /// positions in use widen the windows. Then pin the first funded script of each position.
    pub fn sync(&mut self, source: &mut impl ChainSource) -> Result<SyncReport, TrackingError> {
        let tip = source.tip()?;
        let mut report = SyncReport::default();
        let mut asked: BTreeSet<ScriptBuf> = BTreeSet::new();
        loop {
            for (at, script) in self.watch_list()? {
                self.store.watch(at, &script)?;
            }
            if self.store.watched_count()? > MAX_WATCHED_SCRIPTS {
                return Err(TrackingError::Limit);
            }
            let fresh: Vec<(ScriptBuf, Option<String>)> = self
                .store
                .scripts()?
                .into_iter()
                .filter(|(script, _, _)| !asked.contains(script))
                .map(|(script, _, status)| (script, status))
                .collect();
            if fresh.is_empty() {
                break;
            }
            for chunk in fresh.chunks(BATCH) {
                let scripts: Vec<ScriptBuf> = chunk.iter().map(|(s, _)| s.clone()).collect();
                let statuses = source.statuses(&scripts)?;
                if statuses.len() != scripts.len() {
                    return Err(TrackingError::Source("status count mismatch".into()));
                }
                let mut changed = Vec::new();
                for ((script, stored), status) in chunk.iter().zip(statuses) {
                    asked.insert(script.clone());
                    if *stored != status {
                        changed.push((script.clone(), status));
                    }
                }
                if changed.is_empty() {
                    continue;
                }
                let scripts: Vec<ScriptBuf> = changed.iter().map(|(s, _)| s.clone()).collect();
                let histories = source.histories(&scripts)?;
                if histories.len() != scripts.len() {
                    return Err(TrackingError::Source("history count mismatch".into()));
                }
                for ((script, status), history) in changed.iter().zip(histories) {
                    if history.len() > MAX_HISTORY_PER_SCRIPT {
                        return Err(TrackingError::Limit);
                    }
                    self.store
                        .put_history(script, status.as_deref(), &history)?;
                    report.changed += 1;
                }
            }
            for txid in self.store.missing_transactions()? {
                let tx = source.transaction(&txid)?;
                if tx.compute_txid() != txid {
                    return Err(TrackingError::Source(
                        "a transaction has another txid".into(),
                    ));
                }
                self.store.put_transaction(&tx)?;
                report.fetched += 1;
            }
        }
        // History wins: the first script funded at a position keeps it.
        let pinned = self.store.pinned()?;
        for (key, script) in self.store.funded()? {
            if pinned.contains_key(&key) {
                continue;
            }
            let at = coordinates_of(key)?;
            let address = self
                .table
                .address_with_history(at, &script)
                .map_err(|_| TrackingError::Table)?;
            self.table
                .pin_history(at, address.leaf)
                .map_err(|_| TrackingError::Table)?;
            self.store.pin(key, &script)?;
        }
        self.store.set_tip(tip)?;
        report.tip = tip;
        report.watched = self.store.watched_count()?;
        report.used = self.used_positions()?;
        Ok(report)
    }

    /// Every position with history: the coordinator starts a new device record's key beyond
    /// them (`Member::p2mr_note_used_positions`).
    pub fn used_positions(&self) -> Result<Vec<Coordinates>, TrackingError> {
        self.store
            .funded()?
            .into_keys()
            .map(coordinates_of)
            .collect()
    }

    /// Every watched script with its coordinates.
    fn script_coordinates(&self) -> Result<BTreeMap<ScriptBuf, Coordinates>, TrackingError> {
        Ok(self
            .store
            .scripts()?
            .into_iter()
            .map(|(script, at, _)| (script, at))
            .collect())
    }

    /// The table's unspent outputs: outputs to watched scripts of live transactions that no
    /// live transaction spends, confirmed first.
    pub fn utxos(&self) -> Result<Vec<Utxo>, TrackingError> {
        let ours = self.script_coordinates()?;
        let live = self.store.live_transactions()?;
        let spent: BTreeSet<OutPoint> = live
            .iter()
            .flat_map(|(tx, _)| tx.input.iter().map(|txin| txin.previous_output))
            .collect();
        let mut out = Vec::new();
        for (tx, height) in &live {
            let txid = tx.compute_txid();
            for (vout, txout) in tx.output.iter().enumerate() {
                let Some(at) = ours.get(&txout.script_pubkey) else {
                    continue;
                };
                let outpoint = OutPoint::new(txid, vout as u32);
                if spent.contains(&outpoint) {
                    continue;
                }
                out.push(Utxo {
                    outpoint,
                    txout: txout.clone(),
                    at: *at,
                    height: *height,
                });
            }
        }
        Ok(out)
    }

    /// The table's balance.
    pub fn balance(&self) -> Result<Balance, TrackingError> {
        let mut balance = Balance::default();
        for utxo in self.utxos()? {
            let value = utxo.txout.value.to_sat();
            if utxo.height.is_some() {
                balance.confirmed_sat += value;
            } else {
                balance.pending_sat += value;
            }
        }
        balance.total_sat = balance.confirmed_sat + balance.pending_sat;
        Ok(balance)
    }

    /// The tip of the last completed sync.
    pub fn tip(&self) -> Result<Option<u32>, TrackingError> {
        self.store.tip()
    }

    /// Record that a sync completed at `now` (Unix seconds): every transaction not seen
    /// before is first seen now.
    pub fn note_synced(&self, now: u64) -> Result<(), TrackingError> {
        for (tx, _) in self.store.live_transactions()? {
            self.store.note_seen(&tx.compute_txid(), now)?;
        }
        self.store.set_meta("synced_at", &now.to_be_bytes())
    }

    /// When the last sync completed, in Unix seconds; `None` before the first.
    pub fn synced_at(&self) -> Result<Option<u64>, TrackingError> {
        Ok(self
            .store
            .meta("synced_at")?
            .and_then(|value| <[u8; 8]>::try_from(value.as_slice()).ok())
            .map(u64::from_be_bytes))
    }

    /// The table's newest transactions as the page lists every wallet's, at most `limit`:
    /// pending first, then by first-seen time, newest first. The amount is the change in the
    /// table's balance, the fee included for a payment; change never shows as a receipt. A
    /// confirmed row's time is when this device first saw it: block times are not read.
    pub fn recent_transactions(
        &self,
        network: bitcoin::Network,
        limit: usize,
    ) -> Result<Vec<WalletTransaction>, TrackingError> {
        let ours = self.script_coordinates()?;
        let seen = self.store.seen()?;
        let live = self.store.live_transactions()?;
        let by_txid: BTreeMap<Txid, &Transaction> =
            live.iter().map(|(tx, _)| (tx.compute_txid(), tx)).collect();
        let mut out = Vec::new();
        for item in self.history()? {
            let Some(tx) = by_txid.get(&item.txid) else {
                continue;
            };
            let change = i128::from(item.received_sat) - i128::from(item.sent_sat);
            let self_transfer = item.sent_sat > 0
                && tx
                    .output
                    .iter()
                    .all(|output| ours.contains_key(&output.script_pubkey));
            // The one identifiable destination: the receive address of an all-owned
            // transaction, or the one outside output of a payment.
            let destination = if self_transfer {
                let mut receive = tx.output.iter().filter(|output| {
                    ours.get(&output.script_pubkey)
                        .is_some_and(|at| at.keychain == Keychain::Receive)
                });
                match (receive.next(), receive.next(), tx.output.as_slice()) {
                    (Some(output), None, _) | (_, _, [output]) => Some(output),
                    _ => None,
                }
            } else if change < 0 {
                let mut outside = tx
                    .output
                    .iter()
                    .filter(|output| !ours.contains_key(&output.script_pubkey));
                match (outside.next(), outside.next()) {
                    (Some(output), None) => Some(output),
                    _ => None,
                }
            } else {
                None
            };
            let first_seen = seen.get(&item.txid).copied();
            out.push(WalletTransaction {
                txid: item.txid.to_string(),
                balance_change_sat: i64::try_from(change)
                    .map_err(|_| TrackingError::Store("an amount is out of range".into()))?,
                fee_sat: item.fee_sat,
                self_transfer,
                confirmed: item.height.is_some(),
                timestamp: first_seen,
                confirmations: Some(item.confirmations),
                self_transfer_sat: destination
                    .filter(|_| self_transfer)
                    .map(|output| output.value.to_sat()),
                first_seen,
                recipient_address: destination
                    .filter(|_| !self_transfer)
                    .and_then(|output| {
                        bitcoin::Address::from_script(&output.script_pubkey, network).ok()
                    })
                    .map(|address| address.to_string()),
            });
        }
        out.sort_by(|a, b| {
            a.confirmed
                .cmp(&b.confirmed)
                .then_with(|| b.timestamp.cmp(&a.timestamp))
                .then_with(|| a.txid.cmp(&b.txid))
        });
        out.truncate(limit);
        Ok(out)
    }

    /// Every confirmed output to the table's watched scripts, spent or not, as the
    /// coordinator resolves inputs ([`roundtable::table::seams::WalletView`]); and every
    /// watched script with its keychain and position. The session's wallet evidence.
    pub fn evidence(&self) -> Result<Evidence, TrackingError> {
        let ours = self.script_coordinates()?;
        let mut coins = Vec::new();
        for (tx, height) in self.store.live_transactions()? {
            if height.is_none() {
                continue;
            }
            let txid = tx.compute_txid();
            for (vout, txout) in tx.output.iter().enumerate() {
                if let Some(at) = ours.get(&txout.script_pubkey) {
                    let outpoint = OutPoint::new(txid, vout as u32);
                    coins.push(resolved(outpoint, txout.clone(), *at));
                }
            }
        }
        let scripts = ours
            .into_iter()
            .map(|(script, at)| (script, core_keychain(at.keychain), at.position))
            .collect();
        Ok(Evidence { coins, scripts })
    }

    /// What the last sync read of the chain, for the coordinator's payment statuses and
    /// approval gate, without a connection. `fresh` says whether it was read just now.
    pub fn chain_facts(&self, fresh: bool) -> Result<ChainFacts, TrackingError> {
        let ours = self.script_coordinates()?;
        let live = self.store.live_transactions()?;
        let mut heights = BTreeMap::new();
        let mut spenders = BTreeMap::new();
        let mut coins = BTreeMap::new();
        for (tx, height) in &live {
            let txid = tx.compute_txid();
            heights.insert(txid, *height);
            for txin in &tx.input {
                spenders.insert(txin.previous_output, txid);
            }
            for (vout, txout) in tx.output.iter().enumerate() {
                if ours.contains_key(&txout.script_pubkey) {
                    coins.insert(OutPoint::new(txid, vout as u32), *height);
                }
            }
        }
        Ok(ChainFacts {
            tip: self.store.tip()?.unwrap_or(0),
            heights,
            spenders,
            coins,
            fresh,
        })
    }

    /// The table's transactions, newest first (the mempool before every confirmed one).
    pub fn history(&self) -> Result<Vec<HistoryItem>, TrackingError> {
        let ours = self.script_coordinates()?;
        let live = self.store.live_transactions()?;
        let tip = self.store.tip()?.unwrap_or(0);
        let outputs: BTreeMap<OutPoint, &TxOut> = live
            .iter()
            .flat_map(|(tx, _)| {
                let txid = tx.compute_txid();
                tx.output
                    .iter()
                    .enumerate()
                    .map(move |(vout, txout)| (OutPoint::new(txid, vout as u32), txout))
            })
            .collect();
        let mut out = Vec::new();
        for (tx, height) in &live {
            let received_sat = tx
                .output
                .iter()
                .filter(|txout| ours.contains_key(&txout.script_pubkey))
                .map(|txout| txout.value.to_sat())
                .sum();
            let mut sent_sat = 0;
            let mut every_input_known = true;
            let mut input_sum = 0u64;
            for txin in &tx.input {
                match outputs.get(&txin.previous_output) {
                    Some(prev) => {
                        input_sum += prev.value.to_sat();
                        if ours.contains_key(&prev.script_pubkey) {
                            sent_sat += prev.value.to_sat();
                        }
                    }
                    None => every_input_known = false,
                }
            }
            let output_sum: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
            out.push(HistoryItem {
                txid: tx.compute_txid(),
                height: *height,
                confirmations: height.map_or(0, |h| tip.saturating_sub(h) + 1),
                received_sat,
                sent_sat,
                fee_sat: every_input_known
                    .then(|| input_sum.checked_sub(output_sum))
                    .flatten(),
            });
        }
        out.reverse();
        Ok(out)
    }

    /// An output of this table, spent or not: its value and script, coordinates and
    /// confirmation height (`None` in the mempool).
    pub fn coin(
        &self,
        outpoint: &OutPoint,
    ) -> Result<Option<(TxOut, Coordinates, Option<u32>)>, TrackingError> {
        let ours = self.script_coordinates()?;
        for (tx, height) in self.store.live_transactions()? {
            if tx.compute_txid() != outpoint.txid {
                continue;
            }
            let Some(txout) = tx.output.get(outpoint.vout as usize) else {
                return Ok(None);
            };
            return Ok(ours
                .get(&txout.script_pubkey)
                .map(|at| (txout.clone(), *at, height)));
        }
        Ok(None)
    }

    /// The table's one receive address: lane 0's receive keychain at the newest position
    /// where a member's key changed (design §6.8).
    pub fn receive_coordinates(&self) -> Coordinates {
        Coordinates {
            keychain: Keychain::Receive,
            lane: 0,
            position: receive_position(&self.starts),
        }
    }

    /// The address at [`Self::receive_coordinates`], keeping its script if it has history.
    pub fn receive_address(&self) -> Result<P2mrAddress, TrackingError> {
        self.table
            .address(self.receive_coordinates())
            .map_err(|_| TrackingError::Table)
    }

    /// A fresh change position in `lane` (the proposer's own): beyond every position in use
    /// and every position this device reserved.
    pub fn next_change(&self, lane: u8) -> Result<Coordinates, TrackingError> {
        if lane >= self.lanes() {
            return Err(TrackingError::Table);
        }
        let used = self.highest_used(Keychain::Change, lane)?;
        let reserved = self.store.reserved(lane)?;
        let position = match used.max(reserved) {
            Some(highest) => highest.checked_add(1).ok_or(TrackingError::Limit)?,
            None => 0,
        };
        Ok(Coordinates {
            keychain: Keychain::Change,
            lane,
            position,
        })
    }

    /// Reserve a change position for this device's proposal `txid`, so the next proposal
    /// takes a fresh one.
    pub fn reserve_change(&self, at: Coordinates, txid: &Txid) -> Result<(), TrackingError> {
        if at.keychain != Keychain::Change {
            return Err(TrackingError::Table);
        }
        self.store.reserve(at.lane, at.position, txid)
    }
}

fn core_keychain(keychain: Keychain) -> roundtable_core::spend_verification::script::Keychain {
    match keychain {
        Keychain::Receive => roundtable_core::spend_verification::script::Keychain::External,
        Keychain::Change => roundtable_core::spend_verification::script::Keychain::Internal,
    }
}

fn resolved(
    outpoint: OutPoint,
    txout: TxOut,
    at: Coordinates,
) -> roundtable::table::seams::ResolvedInput {
    roundtable::table::seams::ResolvedInput {
        outpoint,
        txout,
        keychain: core_keychain(at.keychain),
        derivation_index: at.position,
    }
}

/// The table's coins and scripts as the session's wallet evidence: what the coordinator
/// resolves when it reviews, signs and finalizes a proposal in the member's turns.
#[derive(Clone, Debug, Default)]
pub struct Evidence {
    /// Every confirmed output to a watched script, spent or not.
    pub coins: Vec<roundtable::table::seams::ResolvedInput>,
    /// Every watched script, with its keychain and position.
    pub scripts: Vec<(
        ScriptBuf,
        roundtable_core::spend_verification::script::Keychain,
        u32,
    )>,
}

/// The chain as the last sync read it: every live transaction's height (`None` in the
/// mempool), what spends each outpoint, and the table's outputs. A [`ChainView`] that never
/// opens a connection and never broadcasts.
///
/// [`ChainView`]: roundtable::table::seams::ChainView
#[derive(Clone, Debug, Default)]
pub struct ChainFacts {
    tip: u32,
    heights: BTreeMap<Txid, Option<u32>>,
    spenders: BTreeMap<OutPoint, Txid>,
    coins: BTreeMap<OutPoint, Option<u32>>,
    fresh: bool,
}

impl ChainFacts {
    fn depth(&self, txid: &Txid) -> u32 {
        match self.heights.get(txid).copied().flatten() {
            Some(height) if height <= self.tip => self.tip - height + 1,
            _ => 0,
        }
    }

    /// The same facts, no longer read just now.
    pub fn aged(mut self) -> Self {
        self.fresh = false;
        self
    }

    /// Whether `outpoint` is a confirmed coin of the table that nothing spends, in a block
    /// or in the mempool: what a payment may spend.
    pub fn spendable(&self, outpoint: &OutPoint) -> bool {
        self.coins.get(outpoint).is_some_and(Option::is_some)
            && !self.spenders.contains_key(outpoint)
    }

    /// Whether the chain, a block or the mempool, holds the transaction `txid`.
    pub fn holds(&self, txid: &Txid) -> bool {
        self.heights.contains_key(txid)
    }
}

/// The proposals to finalize and broadcast now: open ones with a verified signature from at
/// least `threshold` seats for every input, which the chain as last read does not hold. A
/// proposal sent earlier that the chain still does not hold is sent again.
pub fn broadcast_due(
    statuses: &[roundtable::table::member::P2mrProposalStatus],
    chain: &ChainFacts,
) -> Vec<Txid> {
    statuses
        .iter()
        .filter(|status| {
            status.state == roundtable::table::p2mr_state::ProposalState::Open
                && status.signers.len() >= usize::from(status.threshold)
                && !chain.holds(&status.txid)
        })
        .map(|status| status.txid)
        .collect()
}

impl roundtable::table::seams::ChainView for ChainFacts {
    fn observe(&self, txid: &Txid) -> roundtable::table::seams::ChainSnapshot {
        roundtable::table::seams::ChainSnapshot {
            tip_height: self.tip,
            confirmations: self.depth(txid),
            spender: None,
            spender_confirmations: None,
            is_fresh: self.fresh,
        }
    }

    fn observe_inputs(
        &self,
        txid: &Txid,
        outpoints: &[OutPoint],
    ) -> roundtable::table::seams::ChainSnapshot {
        let mut snapshot = self.observe(txid);
        // Another transaction spending an input: the deepest one.
        if let Some(spender) = outpoints
            .iter()
            .filter_map(|outpoint| self.spenders.get(outpoint))
            .filter(|spender| *spender != txid)
            .max_by_key(|spender| self.depth(spender))
        {
            snapshot.spender = Some(*spender);
            snapshot.spender_confirmations = Some(self.depth(spender));
        }
        snapshot
    }

    fn inputs_actionable(&self, outpoints: &[OutPoint]) -> bool {
        self.fresh && outpoints.iter().all(|outpoint| self.spendable(outpoint))
    }

    fn broadcast(&self, _transaction: &Transaction) -> roundtable::table::seams::BroadcastOutcome {
        roundtable::table::seams::BroadcastOutcome::Unknown
    }
}

/// The coordinator's view of this wallet's coins, for reviews of Post-quantum proposals:
/// confirmed outputs to the table's watched scripts, spent or not (a spend's late signatures
/// are still checked against its inputs). An unconfirmed coin resolves to nothing, so no
/// member approves a proposal spending one (design §3, "confirmed coins only").
impl roundtable::table::seams::WalletView for P2mrTracker {
    fn resolve(&self, outpoint: &OutPoint) -> Option<roundtable::table::seams::ResolvedInput> {
        let (txout, at, height) = self.coin(outpoint).ok().flatten()?;
        height?;
        Some(resolved(*outpoint, txout, at))
    }
}

/// Electrum's status of a script history: the SHA-256 of `"txid:height:"` for each entry in
/// the server's order, in hex; `None` without history.
pub fn electrum_status(history: &[HistoryEntry]) -> Option<String> {
    if history.is_empty() {
        return None;
    }
    let mut engine = bitcoin::hashes::sha256::Hash::engine();
    for entry in history {
        bitcoin::hashes::HashEngine::input(
            &mut engine,
            format!("{}:{}:", entry.txid, entry.height).as_bytes(),
        );
    }
    let digest = bitcoin::hashes::sha256::Hash::from_engine(engine);
    Some(
        digest
            .to_byte_array()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    )
}

/// [`ChainSource`] over an Electrum client. The engine's shared client refuses a second
/// subscription to a script, so statuses are computed from each script's history
/// (`blockchain.scripthash.get_history`), which is kept for the following
/// [`ChainSource::histories`] call rather than read twice.
pub struct ElectrumSource<'a, C> {
    client: &'a C,
    read: BTreeMap<ScriptBuf, Vec<HistoryEntry>>,
}

impl<'a, C: electrum_client::ElectrumApi> ElectrumSource<'a, C> {
    /// A source reading through `client`.
    pub fn new(client: &'a C) -> Self {
        Self {
            client,
            read: BTreeMap::new(),
        }
    }

    /// The live minimum fee rate, satoshis per 1,000 vbytes: the larger of
    /// `blockchain.relayfee` and `mempool.get_info`'s mempool and relay minimums.
    pub fn minimum_fee_rate_sat_per_kvb(&self) -> u64 {
        let relay = self.client.relay_fee().ok();
        let info = self.client.mempool_get_info().ok();
        super::p2mr_payment::live_minimum_fee_rate(&[
            relay,
            info.as_ref().map(|info| info.mempoolminfee),
            info.as_ref().map(|info| info.minrelaytxfee),
        ])
    }

    fn read(&self, scripts: &[ScriptBuf]) -> Result<Vec<Vec<HistoryEntry>>, TrackingError> {
        let answers = self
            .client
            .batch_script_get_history(scripts.iter().map(|s| s.as_script()))
            .map_err(|error| TrackingError::Source(error.to_string()))?;
        if answers.len() != scripts.len() {
            return Err(TrackingError::Source("history count mismatch".into()));
        }
        Ok(answers
            .into_iter()
            .map(|history| {
                history
                    .into_iter()
                    .map(|entry| HistoryEntry {
                        txid: entry.tx_hash,
                        height: entry.height,
                    })
                    .collect()
            })
            .collect())
    }
}

impl<C: electrum_client::ElectrumApi> ChainSource for ElectrumSource<'_, C> {
    fn tip(&mut self) -> Result<u32, TrackingError> {
        let tip = self
            .client
            .block_headers_subscribe()
            .map_err(|error| TrackingError::Source(error.to_string()))?;
        u32::try_from(tip.height).map_err(|_| TrackingError::Source("tip height".into()))
    }

    fn statuses(&mut self, scripts: &[ScriptBuf]) -> Result<Vec<Option<String>>, TrackingError> {
        let histories = self.read(scripts)?;
        let mut out = Vec::with_capacity(scripts.len());
        for (script, history) in scripts.iter().zip(histories) {
            out.push(electrum_status(&history));
            self.read.insert(script.clone(), history);
        }
        Ok(out)
    }

    fn histories(
        &mut self,
        scripts: &[ScriptBuf],
    ) -> Result<Vec<Vec<HistoryEntry>>, TrackingError> {
        let missing: Vec<ScriptBuf> = scripts
            .iter()
            .filter(|s| !self.read.contains_key(*s))
            .cloned()
            .collect();
        if !missing.is_empty() {
            for (script, history) in missing.iter().zip(self.read(&missing)?) {
                self.read.insert(script.clone(), history);
            }
        }
        Ok(scripts
            .iter()
            .map(|s| self.read.remove(s).unwrap_or_default())
            .collect())
    }

    fn transaction(&mut self, txid: &Txid) -> Result<Transaction, TrackingError> {
        self.client
            .transaction_get(txid)
            .map_err(|error| TrackingError::Source(error.to_string()))
    }
}

/// The recovery file of spec §6 (`RTBLPQ03`): the network as its invitation context code
/// (6 Shrincsnet, 3 regtest), rules version 1, the Agreement and every device record.
pub fn encode_recovery_file(
    network: u8,
    agreement: Vec<u8>,
    records: Vec<Vec<u8>>,
) -> Result<Vec<u8>, TrackingError> {
    if ![
        roundtable_p2mr::NETWORK_SHRINCSNET,
        roundtable_p2mr::NETWORK_REGTEST,
    ]
    .contains(&network)
        || agreement.is_empty()
    {
        return Err(TrackingError::File);
    }
    RecoveryFile {
        network,
        rules_version: roundtable_p2mr::RULES_VERSION,
        agreement,
        records,
    }
    .encode()
    .map_err(|_| TrackingError::File)
}

/// Parse a recovery file of `network`, refusing another network or rules version and
/// anything over the type's 1 MiB limit.
pub fn decode_recovery_file(
    bytes: &[u8],
    network: Option<u8>,
) -> Result<RecoveryFile, TrackingError> {
    let file = RecoveryFile::decode(bytes).map_err(|_| TrackingError::File)?;
    check_file(&file, network)?;
    Ok(file)
}

fn check_file(file: &RecoveryFile, network: Option<u8>) -> Result<(), TrackingError> {
    if file.rules_version != roundtable_p2mr::RULES_VERSION
        || ![
            roundtable_p2mr::NETWORK_SHRINCSNET,
            roundtable_p2mr::NETWORK_REGTEST,
        ]
        .contains(&file.network)
        || network.is_some_and(|network| network != file.network)
        || file.agreement.is_empty()
    {
        return Err(TrackingError::File);
    }
    Ok(())
}

/// The watch-only export (`RTBLPQW1`): the recovery file and the address secret. It reveals
/// every address of the table: the caller shows it only after the user acknowledged a
/// warning, and never publishes it.
pub fn encode_watch_only(
    network: u8,
    agreement: Vec<u8>,
    records: Vec<Vec<u8>>,
    secret: &AddressSecret,
) -> Result<Vec<u8>, TrackingError> {
    let file = RecoveryFile::decode(&encode_recovery_file(network, agreement, records)?)
        .map_err(|_| TrackingError::File)?;
    roundtable_p2mr::records::encode_watch_only(&file, secret).map_err(|_| TrackingError::File)
}

/// Parse a watch-only export. No import path uses it yet: a watch-only wallet is a later
/// stage's.
#[allow(dead_code)]
pub fn decode_watch_only(
    bytes: &[u8],
    network: Option<u8>,
) -> Result<(RecoveryFile, AddressSecret), TrackingError> {
    let (file, secret) =
        roundtable_p2mr::records::decode_watch_only(bytes).map_err(|_| TrackingError::File)?;
    check_file(&file, network)?;
    Ok((file, secret))
}
