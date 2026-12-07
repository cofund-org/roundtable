//! Resumable descriptor discovery. Quiet refresh ranges share one final wallet
//! checkpoint. Recovery progress and new wallet evidence commit per range.
use super::*;
use roundtable::elapsed::Deadline as NativeDeadline;
use serde::{Deserialize, Serialize};
mod acquisition;
mod commit;
mod job;
mod metadata;
pub(super) use job::Job;
pub(crate) use metadata::Metadata as CommitMetadata;

mod refresh;

pub(super) use refresh::Refresh;
mod held;

#[derive(Clone, Debug, Deserialize, Serialize)]
struct Cursor {
    schema: u32,
    kind: String,
    revealed: [Option<u32>; 2],
    descriptor: [String; 2],
    network: String,
    stop_gap: u32,
    revision: i64,
    branch: usize,
    next: u32,
    unused: u32,
    active: [Option<u32>; 2],
    tip_height: u32,
    tip_hash: String,
}
impl Cursor {
    fn advance_revealed(&mut self, mut count: u32) {
        while self.branch < self.revealed.len() {
            let available =
                self.revealed[self.branch].map_or(0, |last| (last + 1).saturating_sub(self.next));
            if count < available {
                self.next += count;
                return;
            }
            count -= available;
            self.branch += 1;
            self.next = 0;
        }
        debug_assert_eq!(count, 0);
    }

    fn new(candidate: &WalletMutationCandidate, network: BrowserNetwork, stop_gap: u32) -> Self {
        let tip = candidate.latest_checkpoint().block_id();
        Self {
            schema: 1,
            // Older progress can carry activity from an obsolete tip; it
            // cannot certify the current known-range and active-gap contract.
            kind: "full-reconciled-v3".to_owned(),
            revealed: [
                candidate.derivation_index(KeychainKind::External),
                candidate.derivation_index(KeychainKind::Internal),
            ],
            descriptor: [
                candidate
                    .public_descriptor(KeychainKind::External)
                    .to_string(),
                candidate
                    .public_descriptor(KeychainKind::Internal)
                    .to_string(),
            ],
            network: format!("{network:?}"),
            stop_gap,
            revision: candidate.expected_revision,
            branch: 0,
            next: 0,
            unused: 0,
            active: [None, None],
            tip_height: tip.height,
            tip_hash: tip.hash.to_string(),
        }
    }
    fn matches(&self, wanted: &Self) -> bool {
        self.schema == 1
            && self.kind == wanted.kind
            && self.revealed == wanted.revealed
            && self.descriptor == wanted.descriptor
            && self.network == wanted.network
            && self.stop_gap == wanted.stop_gap
            && self.revision == wanted.revision
            && self.tip_height == wanted.tip_height
            && self.tip_hash == wanted.tip_hash
            && self.branch < 2
            && self.next < (1 << 31)
            && (self.unused < self.stop_gap
                || (self.kind == "full-reconciled-v3"
                    && self.unused == self.stop_gap
                    && self.revealed[self.branch].is_some_and(|last| self.next <= last)))
            && self
                .revealed
                .iter()
                .all(|index| index.is_none_or(|index| index < (1 << 31)))
            && self
                .active
                .iter()
                .all(|index| index.is_none_or(|index| index < (1 << 31)))
    }
}
pub(super) fn ensure_schema(connection: &rusqlite::Connection) -> Result<(), BrowserError> {
    held::ensure_schema(connection)?;
    connection
        .execute_batch(
            "CREATE TABLE IF NOT EXISTS roundtable_scan_progress (
        singleton INTEGER PRIMARY KEY CHECK(singleton = 1), schema_version INTEGER NOT NULL,
        cursor_json TEXT NOT NULL CHECK(length(cursor_json) <= 32768)
    )",
        )
        .map_err(BrowserError::database)
}
fn read_cursor(connection: &rusqlite::Connection) -> Result<Option<Cursor>, BrowserError> {
    let value: Option<(i64, String)> = connection
        .query_row(
            "SELECT schema_version, cursor_json FROM roundtable_scan_progress WHERE singleton=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(BrowserError::database)?;
    match value {
        None => Ok(None),
        Some((1, value)) if value.len() <= 32768 => serde_json::from_str(&value)
            .map(Some)
            .map_err(BrowserError::database),
        Some(_) => Err(BrowserError::database(
            "unsupported or oversized Electrum scan progress",
        )),
    }
}

fn deadline_error() -> BrowserError {
    BrowserError::Execution {
        status: BrowserExecutionStatus::Deadline,
        details: "descriptor scan incomplete; completed ranges are saved for resumption".to_owned(),
    }
}

fn check_network_epoch(expected: u64) -> Result<(), BrowserError> {
    if electrum_transport::network_epoch() != expected {
        return Err(BrowserError::Execution {
            status: BrowserExecutionStatus::Deferred,
            details: "scan route changed; resume in a new operation".into(),
        });
    }
    Ok(())
}

pub(super) fn full_scan(
    wallet: &BrowserWallet,
    endpoint: &str,
    stop_gap: u32,
    batch_size: usize,
    token: &network_runtime::ExecutionToken,
    deadline: NativeDeadline,
) -> Result<BrowserSyncResult, BrowserError> {
    full_scan_observed(wallet, endpoint, stop_gap, batch_size, token, deadline)
        .map(|completion| completion.result)
}

pub(super) struct ScanCompletion {
    pub(super) result: BrowserSyncResult,
    pub(super) revision: i64,
}

pub(super) fn full_scan_observed(
    wallet: &BrowserWallet,
    endpoint: &str,
    stop_gap: u32,
    batch_size: usize,
    token: &network_runtime::ExecutionToken,
    deadline: NativeDeadline,
) -> Result<ScanCompletion, BrowserError> {
    Job::full(wallet, endpoint, stop_gap, batch_size, token, deadline)?.wait()
}

/// Incremental refresh uses the same persisted range ownership and yields Bulk
/// after at most20 revealed scripts. Expected txids stay attached to each range,
/// so absent mempool history produces the same eviction evidence as BDK sync.
pub(super) fn sync(
    wallet: &BrowserWallet,
    endpoint: &str,
    batch_size: usize,
    token: &network_runtime::ExecutionToken,
    deadline: NativeDeadline,
) -> Result<BrowserSyncResult, BrowserError> {
    sync_observed(wallet, endpoint, batch_size, token, deadline).map(|completion| completion.result)
}

pub(super) fn sync_observed(
    wallet: &BrowserWallet,
    endpoint: &str,
    batch_size: usize,
    token: &network_runtime::ExecutionToken,
    deadline: NativeDeadline,
) -> Result<ScanCompletion, BrowserError> {
    Job::incremental(wallet, endpoint, batch_size, token, deadline)?.wait()
}

fn positive_history_indices(
    candidate: &WalletMutationCandidate,
    update: &bdk_core::TxUpdate<bdk_wallet::chain::ConfirmationBlockTime>,
) -> [Option<u32>; 2] {
    let mut active = [None, None];
    let index = candidate.spk_index();
    for tx in &update.txs {
        let owned_outputs = tx
            .output
            .iter()
            .filter_map(|output| index.index_of_spk(output.script_pubkey.clone()).copied());
        let owned_inputs = tx
            .input
            .iter()
            .filter_map(|input| index.txout(input.previous_output).map(|(index, _)| index));
        for (keychain, child) in owned_outputs.chain(owned_inputs) {
            let branch = match keychain {
                KeychainKind::External => 0,
                KeychainKind::Internal => 1,
            };
            active[branch] = active[branch].max(Some(child));
        }
    }
    active
}

// BDK uses max(last_seen/last_evicted) for canonical ordering. Repeated seconds
// and clock rollback must not let older evidence win. These ordering values are
// local graph metadata, never connection deadlines or protocol timestamps.
fn next_observation(
    candidate: &mut WalletMutationCandidate,
    wall_time: u64,
) -> Result<u64, BrowserError> {
    let ordered = candidate
        .pending_clock
        .or(candidate.observation_clock)
        .map_or(Some(wall_time), |previous| {
            previous.checked_add(1).map(|next| next.max(wall_time))
        })
        .filter(|value| *value <= i64::MAX as u64);
    let ordered = ordered.ok_or_else(|| BrowserError::Execution {
        status: BrowserExecutionStatus::Limited,
        details: "wallet observation ordering is exhausted".into(),
    })?;
    candidate.pending_clock = Some(ordered);
    Ok(ordered)
}

fn order_fresh_observations(
    candidate: &mut WalletMutationCandidate,
    update: &mut bdk_core::TxUpdate<bdk_wallet::chain::ConfirmationBlockTime>,
    wall_time: u64,
    memory: &crate::wallet::electrum_memory::MemoryGuard,
) -> Result<(), BrowserError> {
    if update.seen_ats.is_empty() && update.evicted_ats.is_empty() {
        return Ok(());
    }
    let ordered = next_observation(candidate, wall_time)?;
    memory.require(
        update
            .seen_ats
            .len()
            .saturating_mul(192)
            .saturating_add(update.evicted_ats.len().saturating_mul(96)),
    )?;
    // Retain actual wall time as well: BDK takes min for first_seen and max
    // for last_seen, so wallet activity never displays the logical watermark.
    for &(id, time) in &update.seen_ats {
        candidate
            .wall_observations
            .entry(id)
            .and_modify(|v| *v = (*v).min(time))
            .or_insert(time);
    }
    let positives = update
        .seen_ats
        .iter()
        .map(|&(txid, _)| (txid, ordered))
        .collect();
    update.seen_ats = positives;
    update.evicted_ats = update
        .evicted_ats
        .iter()
        .map(|&(txid, _)| (txid, ordered))
        .collect();
    Ok(())
}

pub(super) fn apply_fresh_unconfirmed(
    candidate: &mut WalletMutationCandidate,
    transaction: Transaction,
    wall_time: u64,
) -> Result<(), BrowserError> {
    candidate
        .wall_observations
        .entry(transaction.compute_txid())
        .and_modify(|t| *t = (*t).min(wall_time))
        .or_insert(wall_time);
    let ordered = next_observation(candidate, wall_time)?;
    let tx = Arc::new(transaction);
    candidate.apply_unconfirmed_txs([(tx, ordered)]);
    Ok(())
}

pub(super) fn apply_accepted_observation(
    candidate: &mut WalletMutationCandidate,
    transaction: Transaction,
    observed_at: Result<u64, BrowserError>,
) -> Result<(), BrowserError> {
    let txid = transaction.compute_txid();
    observed_at.and_then(|time| apply_fresh_unconfirmed(candidate, transaction, time))
        .map_err(|error| BrowserError::Execution {
            status: BrowserExecutionStatus::NeedsReconcile,
            details: format!("Electrum accepted transaction {txid}, but local observation ordering failed: {error}"),
        })
}
