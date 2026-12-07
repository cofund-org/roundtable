//! Application-owned BDK persistence. Each wallet database belongs to the
//! descriptor pair and wallet ID checked at open. A commit visits only changed
//! keys. Reopening reads one snapshot of the current records.
use bdk_wallet::{ChangeSet, WalletPersister};
use bitcoin::{consensus, Transaction as BitcoinTransaction, Txid};
pub use rusqlite::*;
use serde::{de::DeserializeOwned, Serialize};
use std::{
    ops::{Deref, DerefMut},
    path::Path,
    str::FromStr,
    sync::Arc,
};

#[derive(Debug)]
pub struct Connection(rusqlite::Connection);

impl Deref for Connection {
    type Target = rusqlite::Connection;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl DerefMut for Connection {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}
impl Connection {
    pub fn open_with_flags(path: impl AsRef<Path>, flags: OpenFlags) -> Result<Self> {
        rusqlite::Connection::open_with_flags(path, flags).map(Self)
    }
}

/// Wallet databases share a transaction with the mutation revision, scan
/// cursor, wall-clock observations and operation receipt.
pub struct InTransaction<'a>(pub &'a rusqlite::Connection);

fn schema(c: &rusqlite::Connection) -> Result<()> {
    c.execute_batch("
        CREATE TABLE IF NOT EXISTS wallet_meta(name TEXT PRIMARY KEY, value BLOB NOT NULL) STRICT;
        CREATE TABLE IF NOT EXISTS wallet_checkpoint(height INTEGER PRIMARY KEY, hash BLOB NOT NULL) STRICT;
        CREATE TABLE IF NOT EXISTS wallet_tx(wtxid TEXT PRIMARY KEY, data BLOB NOT NULL) STRICT;
        CREATE TABLE IF NOT EXISTS wallet_txout(outpoint BLOB PRIMARY KEY, data BLOB NOT NULL) STRICT;
        CREATE TABLE IF NOT EXISTS wallet_anchor(anchor BLOB NOT NULL, txid BLOB NOT NULL, PRIMARY KEY(anchor,txid)) STRICT;
        CREATE TABLE IF NOT EXISTS wallet_observation(txid TEXT PRIMARY KEY, first_seen INTEGER, last_seen INTEGER, last_evicted INTEGER) STRICT;
        CREATE TABLE IF NOT EXISTS wallet_reveal(descriptor BLOB PRIMARY KEY, child INTEGER NOT NULL) STRICT;
        CREATE TABLE IF NOT EXISTS wallet_script(descriptor BLOB NOT NULL, child INTEGER NOT NULL, script BLOB NOT NULL, PRIMARY KEY(descriptor,child)) STRICT;
        CREATE TABLE IF NOT EXISTS wallet_lock(outpoint BLOB PRIMARY KEY) STRICT;
        CREATE TABLE IF NOT EXISTS published_wallet(id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL, completed INTEGER NOT NULL, confirmed INTEGER NOT NULL, pending INTEGER NOT NULL, activity BLOB NOT NULL, scan BLOB NOT NULL) STRICT;
        CREATE TABLE IF NOT EXISTS rt_seen(txid TEXT PRIMARY KEY, wall_time INTEGER NOT NULL CHECK(wall_time>=0)) STRICT;
        CREATE TABLE IF NOT EXISTS rt_clock(id INTEGER PRIMARY KEY CHECK(id=1),tick INTEGER NOT NULL CHECK(tick>=0)) STRICT;")
}

fn encode<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(v).map_err(|e| Error::ToSqlConversionFailure(Box::new(e)))
}
fn decode<T: DeserializeOwned>(row: &Row<'_>, col: usize) -> Result<T> {
    serde_json::from_slice(row.get_ref(col)?.as_blob()?)
        .map_err(|e| Error::FromSqlConversionFailure(col, types::Type::Blob, Box::new(e)))
}
fn load_rows(
    c: &rusqlite::Connection,
    sql: &str,
    mut visit: impl FnMut(&Row<'_>) -> Result<()>,
) -> Result<()> {
    let mut statement = c.prepare(sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        visit(row)?;
    }
    Ok(())
}
fn read(c: &rusqlite::Connection) -> Result<ChangeSet> {
    let mut state = ChangeSet::default();
    load_rows(c, "SELECT name,value FROM wallet_meta", |r| {
        match r.get_ref(0)?.as_str()? {
            "external" => state.descriptor = Some(decode(r, 1)?),
            "internal" => state.change_descriptor = Some(decode(r, 1)?),
            "network" => state.network = Some(decode(r, 1)?),
            _ => return Err(Error::InvalidQuery),
        }
        Ok(())
    })?;
    load_rows(c, "SELECT height,hash FROM wallet_checkpoint", |r| {
        state
            .local_chain
            .blocks
            .insert(r.get(0)?, Some(decode(r, 1)?));
        Ok(())
    })?;
    load_rows(c, "SELECT wtxid,data FROM wallet_tx", |r| {
        let tx: BitcoinTransaction = consensus::deserialize(r.get_ref(1)?.as_blob()?)
            .map_err(|e| Error::FromSqlConversionFailure(1, types::Type::Blob, Box::new(e)))?;
        if tx.compute_wtxid().to_string() != r.get_ref(0)?.as_str()? {
            return Err(Error::InvalidQuery);
        }
        state.tx_graph.txs.insert(Arc::new(tx));
        Ok(())
    })?;
    load_rows(c, "SELECT outpoint,data FROM wallet_txout", |r| {
        state.tx_graph.txouts.insert(decode(r, 0)?, decode(r, 1)?);
        Ok(())
    })?;
    load_rows(c, "SELECT anchor,txid FROM wallet_anchor", |r| {
        state
            .tx_graph
            .anchors
            .insert((decode(r, 0)?, decode(r, 1)?));
        Ok(())
    })?;
    load_rows(
        c,
        "SELECT txid,first_seen,last_seen,last_evicted FROM wallet_observation",
        |r| {
            let id = parse_txid(r)?;
            if let Some(t) = r.get(1)? {
                state.tx_graph.first_seen.insert(id, t);
            }
            if let Some(t) = r.get(2)? {
                state.tx_graph.last_seen.insert(id, t);
            }
            if let Some(t) = r.get(3)? {
                state.tx_graph.last_evicted.insert(id, t);
            }
            Ok(())
        },
    )?;
    load_rows(c, "SELECT txid,wall_time FROM rt_seen", |r| {
        state.tx_graph.first_seen.insert(parse_txid(r)?, r.get(1)?);
        Ok(())
    })?;
    load_rows(c, "SELECT descriptor,child FROM wallet_reveal", |r| {
        state.indexer.last_revealed.insert(decode(r, 0)?, r.get(1)?);
        Ok(())
    })?;
    load_rows(
        c,
        "SELECT descriptor,child,script FROM wallet_script",
        |r| {
            state
                .indexer
                .spk_cache
                .entry(decode(r, 0)?)
                .or_default()
                .insert(r.get(1)?, bitcoin::ScriptBuf::from_bytes(r.get(2)?));
            Ok(())
        },
    )?;
    load_rows(c, "SELECT outpoint FROM wallet_lock", |r| {
        state.locked_outpoints.outpoints.insert(decode(r, 0)?, true);
        Ok(())
    })?;
    Ok(state)
}
fn parse_txid(r: &Row<'_>) -> Result<Txid> {
    Txid::from_str(r.get_ref(0)?.as_str()?)
        .map_err(|e| Error::FromSqlConversionFailure(0, types::Type::Text, Box::new(e)))
}
fn write(c: &rusqlite::Connection, delta: &ChangeSet) -> Result<()> {
    for (name, value) in [
        (
            "external",
            delta.descriptor.as_ref().map(encode).transpose()?,
        ),
        (
            "internal",
            delta.change_descriptor.as_ref().map(encode).transpose()?,
        ),
        ("network", delta.network.as_ref().map(encode).transpose()?),
    ] {
        if let Some(bytes) = value {
            // A repeated identical identity is idempotent. A conflicting identity
            // must roll back with the rest of the operation.
            if c.execute("INSERT INTO wallet_meta VALUES(?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value WHERE value=excluded.value", params![name,bytes])? != 1 {
                return Err(Error::InvalidQuery);
            }
        }
    }
    for (height, block) in &delta.local_chain.blocks {
        if let Some(hash) = block {
            c.execute(
                "INSERT OR REPLACE INTO wallet_checkpoint VALUES(?,?)",
                params![height, encode(hash)?],
            )?;
        } else {
            c.execute("DELETE FROM wallet_checkpoint WHERE height=?", [height])?;
        }
    }
    for tx in &delta.tx_graph.txs {
        c.execute(
            "INSERT OR IGNORE INTO wallet_tx VALUES(?,?)",
            params![
                tx.compute_wtxid().to_string(),
                consensus::serialize(tx.as_ref())
            ],
        )?;
    }
    for (outpoint, output) in &delta.tx_graph.txouts {
        c.execute(
            "INSERT OR REPLACE INTO wallet_txout VALUES(?,?)",
            params![encode(outpoint)?, encode(output)?],
        )?;
    }
    for (anchor, id) in &delta.tx_graph.anchors {
        c.execute(
            "INSERT OR IGNORE INTO wallet_anchor VALUES(?,?)",
            params![encode(anchor)?, encode(id)?],
        )?;
    }
    for (id, t) in &delta.tx_graph.first_seen {
        c.execute("INSERT INTO wallet_observation(txid,first_seen) VALUES(?,?) ON CONFLICT(txid) DO UPDATE SET first_seen=excluded.first_seen WHERE first_seen IS NULL OR first_seen>excluded.first_seen", params![id.to_string(),t])?;
    }
    for (id, t) in &delta.tx_graph.last_seen {
        c.execute("INSERT INTO wallet_observation(txid,last_seen) VALUES(?,?) ON CONFLICT(txid) DO UPDATE SET last_seen=excluded.last_seen WHERE last_seen IS NULL OR last_seen<excluded.last_seen", params![id.to_string(),t])?;
    }
    for (id, t) in &delta.tx_graph.last_evicted {
        c.execute("INSERT INTO wallet_observation(txid,last_evicted) VALUES(?,?) ON CONFLICT(txid) DO UPDATE SET last_evicted=excluded.last_evicted WHERE last_evicted IS NULL OR last_evicted<excluded.last_evicted", params![id.to_string(),t])?;
    }
    if let Some(t) = delta
        .tx_graph
        .last_seen
        .values()
        .chain(delta.tx_graph.last_evicted.values())
        .max()
    {
        c.execute("INSERT INTO rt_clock VALUES(1,?) ON CONFLICT(id) DO UPDATE SET tick=max(tick,excluded.tick)",[t])?;
    }
    for (descriptor, child) in &delta.indexer.last_revealed {
        c.execute("INSERT INTO wallet_reveal VALUES(?,?) ON CONFLICT(descriptor) DO UPDATE SET child=max(child,excluded.child)", params![encode(descriptor)?,child])?;
    }
    for (descriptor, scripts) in &delta.indexer.spk_cache {
        let key = encode(descriptor)?;
        for (child, script) in scripts {
            c.execute(
                "INSERT OR REPLACE INTO wallet_script VALUES(?,?,?)",
                params![&key, child, script.as_bytes()],
            )?;
        }
    }
    for (outpoint, locked) in &delta.locked_outpoints.outpoints {
        if *locked {
            c.execute(
                "INSERT OR IGNORE INTO wallet_lock VALUES(?)",
                [encode(outpoint)?],
            )?;
        } else {
            c.execute(
                "DELETE FROM wallet_lock WHERE outpoint=?",
                [encode(outpoint)?],
            )?;
        }
    }
    Ok(())
}

/// Chain identity and BDK balance buckets from the completed scan.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanFacts {
    pub wallet_id: [u8; 32],
    pub network: String,
    pub tip_height: u32,
    pub tip_hash: bitcoin::BlockHash,
    pub trusted_pending: u64,
    pub untrusted_pending: u64,
    pub immature: u64,
    pub trusted_spendable: u64,
    pub total: u64,
}
/// Last complete scan as a single revision-bound display record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Published {
    pub revision: i64,
    pub completed: u64,
    pub confirmed: u64,
    pub pending: u64,
    pub activity: Vec<u8>,
    pub scan: ScanFacts,
}

pub fn last_published(c: &rusqlite::Connection) -> Result<Option<Published>> {
    c.query_row(
        "SELECT revision,completed,confirmed,pending,activity,scan FROM published_wallet WHERE id=1",
        [],
        |r| {
            Ok(Published {
                revision: r.get(0)?,
                completed: r.get(1)?,
                confirmed: r.get(2)?,
                pending: r.get(3)?,
                activity: r.get(4)?,
                scan: decode(r,5)?,
            })
        },
    )
    .optional()
}

pub fn publish(c: &rusqlite::Connection, view: &Published) -> Result<bool> {
    Ok(c.execute(
        "INSERT INTO published_wallet(id,revision,completed,confirmed,pending,activity,scan)
        SELECT 1,?1,?2,?3,?4,?5,?6 FROM roundtable_wallet WHERE singleton=1 AND mutation_revision=?1
        ON CONFLICT(id) DO UPDATE SET revision=excluded.revision,completed=excluded.completed,
        confirmed=excluded.confirmed,pending=excluded.pending,activity=excluded.activity,scan=excluded.scan
        WHERE revision<=excluded.revision",
        params![
            view.revision,
            view.completed,
            view.confirmed,
            view.pending,
            &view.activity,encode(&view.scan)?
        ],
    )? == 1)
}

pub fn claim_revision(
    c: &rusqlite::Transaction<'_>,
    expected: i64,
    resulting: i64,
) -> Result<bool> {
    if expected < 0 {
        return Err(Error::InvalidQuery);
    }
    if resulting == expected {
        return c.query_row(
            "SELECT mutation_revision=? FROM roundtable_wallet WHERE singleton=1",
            [expected],
            |r| r.get(0),
        );
    }
    if expected.checked_add(1) != Some(resulting) {
        return Err(Error::InvalidQuery);
    }
    Ok(c.execute("UPDATE roundtable_wallet SET mutation_revision=?1 WHERE singleton=1 AND mutation_revision=?2",params![resulting,expected])? == 1)
}
pub fn advance_clock(c: &rusqlite::Connection, tick: u64) -> Result<()> {
    c.execute("INSERT INTO rt_clock VALUES(1,?) ON CONFLICT(id) DO UPDATE SET tick=max(tick,excluded.tick)", [tick])?;
    Ok(())
}

pub fn clock(c: &rusqlite::Connection) -> Result<Option<u64>> {
    c.query_row("SELECT tick FROM rt_clock WHERE id=1", [], |r| r.get(0))
        .optional()
}

pub fn observe_wall(c: &rusqlite::Connection, id: Txid, time: u64) -> Result<()> {
    c.execute("INSERT INTO rt_seen VALUES(?,?) ON CONFLICT(txid) DO UPDATE SET wall_time=min(wall_time,excluded.wall_time)",params![id.to_string(),time])?;
    Ok(())
}
impl WalletPersister for InTransaction<'_> {
    type Error = Error;
    fn initialize(p: &mut Self) -> Result<ChangeSet> {
        schema(p.0)?;
        read(p.0)
    }
    fn persist(p: &mut Self, delta: &ChangeSet) -> Result<()> {
        write(p.0, delta)
    }
}
impl WalletPersister for Connection {
    type Error = Error;
    fn initialize(p: &mut Self) -> Result<ChangeSet> {
        let tx = p.0.transaction()?;
        schema(&tx)?;
        let snapshot = read(&tx)?;
        tx.commit()?;
        Ok(snapshot)
    }
    fn persist(p: &mut Self, delta: &ChangeSet) -> Result<()> {
        let tx = p.0.transaction()?;
        write(&tx, delta)?;
        tx.commit()
    }
}
