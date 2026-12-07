//! Conflict retention contains immutable transaction bytes only. Original chain
//! and range metadata is advisory and never becomes current spend evidence.
use super::*;
use bdk_wallet::bitcoin::hashes::{sha256, Hash, HashEngine};
use roundtable::elapsed::Deadline as NativeDeadline;
use std::io::{Cursor as ByteCursor, Read};

use crate::changes::retention::MAX_TRANSACTION_BYTES as MAX_RANGE_BYTES;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    schema: u8,
    cursor: Cursor,
    generation: u64,
    network_epoch: u64,
}
pub(super) struct HeldRange {
    metadata: Metadata,
    transactions: Vec<Arc<Transaction>>,
}
fn limited() -> BrowserError {
    BrowserError::Execution {
        status: BrowserExecutionStatus::Limited,
        details: "incomplete scan: held evidence capacity exceeded".into(),
    }
}
fn corrupt() -> BrowserError {
    BrowserError::database("held Electrum evidence failed integrity validation")
}

pub(super) fn ensure_schema(connection: &rusqlite::Connection) -> Result<(), BrowserError> {
    connection.execute_batch("CREATE TABLE IF NOT EXISTS roundtable_scan_held (
        id BLOB PRIMARY KEY CHECK(length(id)=32), metadata TEXT NOT NULL CHECK(length(metadata)<=32768),
        transactions BLOB NOT NULL CHECK(length(transactions)<=8388608)
    )").map_err(BrowserError::database)
}

impl HeldRange {
    pub(super) fn capture(
        update: &bdk_core::TxUpdate<bdk_core::ConfirmationBlockTime>,
        cursor: &Cursor,
        token: &network_runtime::ExecutionToken,
        network_epoch: u64,
        memory: &crate::wallet::electrum_memory::MemoryGuard,
    ) -> Result<Self, BrowserError> {
        memory.require(update.txs.len().saturating_mul(64).saturating_add(32768))?;
        Ok(Self {
            metadata: Metadata {
                schema: 1,
                cursor: cursor.clone(),
                generation: token.generation(),
                network_epoch,
            },
            transactions: update.txs.clone(),
        })
    }
    fn encode(
        &self,
        memory: &crate::wallet::electrum_memory::MemoryGuard,
    ) -> Result<(String, Vec<u8>, [u8; 32]), BrowserError> {
        let size = self
            .transactions
            .iter()
            .try_fold(4usize, |size, tx| {
                size.checked_add(36)?.checked_add(tx.total_size())
            })
            .ok_or_else(limited)?;
        if size > MAX_RANGE_BYTES {
            return Err(limited());
        }
        memory.require(size.saturating_mul(2).saturating_add(65536))?;
        let metadata = serde_json::to_string(&self.metadata).map_err(BrowserError::database)?;
        if metadata.len() > 32768 {
            return Err(limited());
        }
        let mut bytes = Vec::with_capacity(size);
        let count = u32::try_from(self.transactions.len()).map_err(|_| limited())?;
        bytes.extend_from_slice(&count.to_le_bytes());
        for tx in &self.transactions {
            let raw = serialize(tx.as_ref());
            bytes.extend_from_slice(&tx.compute_txid().to_byte_array());
            let length = u32::try_from(raw.len()).map_err(|_| limited())?;
            bytes.extend_from_slice(&length.to_le_bytes());
            bytes.extend_from_slice(&raw);
        }
        let mut digest = sha256::Hash::engine();
        digest.input(metadata.as_bytes());
        digest.input(&bytes);
        Ok((
            metadata,
            bytes,
            sha256::Hash::from_engine(digest).to_byte_array(),
        ))
    }
    pub(super) fn persist(
        &self,
        state: &mut WalletRuntime,
        memory: &crate::wallet::electrum_memory::MemoryGuard,
    ) -> Result<(), BrowserError> {
        wallet_store::ensure_resolved(state)?;
        let (metadata, bytes, _) = self.encode(memory)?;
        wallet_store::retain_evidence(state, metadata, bytes)
    }
    pub(super) fn resolve_commit(
        &self,
        result: Result<bool, BrowserError>,
        state: &mut WalletRuntime,
        memory: &crate::wallet::electrum_memory::MemoryGuard,
    ) -> Result<bool, BrowserError> {
        match result {
            Err(error) if is_conflict(&error) => {
                self.persist(state, memory)?;
                Err(BrowserError::Execution { status: BrowserExecutionStatus::NeedsReconcile,
                    details: "wallet changed; verified range transactions retained for immutable merge and fresh chain validation".into() })
            }
            other => other,
        }
    }
}
fn is_conflict(error: &BrowserError) -> bool {
    matches!(error, BrowserError::Database { details } if details.contains("wallet changed"))
        || matches!(
            error,
            BrowserError::Execution {
                status: BrowserExecutionStatus::NeedsReconcile,
                ..
            }
        )
}

fn decode(bytes: &[u8]) -> Result<Vec<Arc<Transaction>>, BrowserError> {
    fn word(reader: &mut ByteCursor<&[u8]>) -> Result<u32, BrowserError> {
        let mut value = [0; 4];
        reader.read_exact(&mut value).map_err(|_| corrupt())?;
        Ok(u32::from_le_bytes(value))
    }
    let mut reader = ByteCursor::new(bytes);
    let count = word(&mut reader)? as usize;
    if count > bytes.len() / 36 {
        return Err(corrupt());
    }
    let mut txs = Vec::with_capacity(count);
    for _ in 0..count {
        let mut id = [0; 32];
        reader.read_exact(&mut id).map_err(|_| corrupt())?;
        let size = word(&mut reader)? as usize;
        let start = reader.position() as usize;
        let end = start
            .checked_add(size)
            .filter(|end| *end <= bytes.len())
            .ok_or_else(corrupt)?;
        let tx: Transaction = deserialize(&bytes[start..end]).map_err(|_| corrupt())?;
        if tx.compute_txid().to_byte_array() != id {
            return Err(corrupt());
        }
        txs.push(Arc::new(tx));
        reader.set_position(end as u64);
    }
    if reader.position() as usize != bytes.len() {
        return Err(corrupt());
    }
    Ok(txs)
}

pub(super) fn start_merge_pending(
    wallet: &wallet_store::Handle,
    token: &network_runtime::ExecutionToken,
    deadline: NativeDeadline,
) -> Result<wallet_store::CompletionTask<()>, BrowserError> {
    let owner = token.clone();
    wallet_store::Completion::reserve_for(wallet)?
        .start(move |state| merge_pending_owned(state, &owner, deadline))
}

fn merge_pending_owned(
    state: &mut WalletRuntime,
    token: &network_runtime::ExecutionToken,
    deadline: NativeDeadline,
) -> Result<(), BrowserError> {
    loop {
        token.check()?;
        if deadline.remaining().is_err() {
            return Err(deadline_error());
        }
        let memory = crate::wallet::electrum_memory::MemoryGuard::new();
        let row: Option<(Vec<u8>,i64,i64)> = state.connection.query_row("SELECT id,length(metadata),length(transactions) FROM roundtable_scan_held ORDER BY id LIMIT 1", [], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?))).optional().map_err(BrowserError::database)?;
        let Some((id, metadata_size, size)) = row else {
            return Ok(());
        };
        if id.len() != 32
            || !(0..=32768).contains(&metadata_size)
            || !(4..=MAX_RANGE_BYTES as i64).contains(&size)
        {
            return Err(corrupt());
        }
        memory.require((size as usize).saturating_mul(6).saturating_add(131072))?;
        memory.reserve_candidate(&state.wallet)?;
        let (metadata, bytes): (String, Vec<u8>) = state
            .connection
            .query_row(
                "SELECT metadata,transactions FROM roundtable_scan_held WHERE id=?1",
                [id.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(BrowserError::database)?;
        let mut digest = sha256::Hash::engine();
        digest.input(metadata.as_bytes());
        digest.input(&bytes);
        if sha256::Hash::from_engine(digest).to_byte_array().as_slice() != id {
            return Err(corrupt());
        }
        let metadata: Metadata = serde_json::from_str(&metadata).map_err(|_| corrupt())?;
        let mut candidate = state.mutation_candidate()?;
        let wanted = Cursor::new(&candidate, state.network()?, metadata.cursor.stop_gap);
        if metadata.schema != 1
            || metadata.cursor.schema != 1
            || metadata.cursor.network != wanted.network
            || metadata.cursor.descriptor != wanted.descriptor
        {
            return Err(corrupt());
        }
        // An immutable-only graph merge does not invalidate observations made
        // at the current checkpoint. Carry forward only the currently committed
        // cursor, never the advisory cursor from a conflicted held range.
        let current_cursor = read_cursor(&state.connection)?;
        let mut preserved_cursor = current_cursor.filter(|saved| {
            let mut current = Cursor::new(
                &candidate,
                state.network().expect("validated network"),
                saved.stop_gap,
            );
            if saved.kind == "incremental" {
                current.kind = saved.kind.clone();
                current.revealed = [
                    candidate.derivation_index(KeychainKind::External),
                    candidate.derivation_index(KeychainKind::Internal),
                ];
            }
            saved.matches(&current)
        });
        let expected_cursor = preserved_cursor
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(BrowserError::database)?;
        let mut update = bdk_wallet::Update::default();
        update.tx_update.txs = decode(&bytes)?;
        // No checkpoint, anchors, seen/evicted timestamps, derivation coverage,
        // unspent answers or saved cursor is ever replayed here.
        candidate
            .apply_update(update)
            .map_err(BrowserError::electrum)?;
        if deadline.remaining().is_err() {
            return Err(deadline_error());
        }
        let _commit = token.begin()?;
        if let Some(cursor) = &mut preserved_cursor {
            cursor.revision = wallet_store::resulting_revision(&candidate)?;
        }
        let metadata = CommitMetadata::merge(
            expected_cursor,
            preserved_cursor.as_ref(),
            id.try_into().map_err(|_| corrupt())?,
        )?;
        let receipt = wallet_store::persist(state, candidate, metadata)?;
        receipt.promote_current(state, token, deadline, || Ok(()))?;
    }
}
