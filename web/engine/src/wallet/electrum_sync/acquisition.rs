//! Native compatibility driver for the shared resumable scan consumer.
//! Blocking calls are here, outside `Scan::advance`/`accept`; the same consumer
//! can be driven by a browser callback without an ElectrumApi implementation.
use super::*;
use crate::electrum::scan::{IndexedScript, Output, Progress, Query, Reply, Scan};
use bdk_wallet::bitcoin;
use electrum_client::ElectrumApi;
use roundtable::elapsed::Deadline as NativeDeadline;
use roundtable_core::transport::time::{ClockSource, Deadline, UnixTime};

pub(super) struct Acquired {
    pub(super) output: Output<KeychainKind>,
    pub(super) evidence_epoch: electrum_transport::EvidenceEpoch,
    pub(super) network_epoch: u64,
}

/// One bounded range, one task handle, one lease. Admission time belongs to the
/// original deadline. The caller retains this handle through completion; it
/// never retries a pending request by spawning another worker.
#[allow(clippy::too_many_arguments)]
pub(super) fn start(
    endpoint: String,
    network: BrowserNetwork,
    tip: bdk_core::CheckPoint,
    scripts: Vec<IndexedScript<KeychainKind>>,
    started_at: u64,
    stop_gap: u32,
    unused: u32,
    cached: Vec<Arc<bitcoin::Transaction>>,
    token: network_runtime::ExecutionToken,
    deadline: NativeDeadline,
    network_epoch: u64,
    priority: bool,
    memory: crate::wallet::electrum_memory::MemoryGuard,
) -> Result<crate::wallet::native_task::Task<Result<Acquired, BrowserError>>, BrowserError> {
    token.check()?;
    check_network_epoch(network_epoch)?;
    crate::wallet::native_task::Task::spawn("wallet-range-read", move || {
        check_network_epoch(network_epoch)?;
        let lease = electrum_transport::ElectrumLease::acquire_with_memory(
            &endpoint,
            network,
            electrum_transport::Role::Bulk,
            &token,
            deadline,
            priority,
            memory.clone(),
        )?;
        if lease.network_epoch() != network_epoch {
            return Err(BrowserError::Execution {
                status: BrowserExecutionStatus::Deferred,
                details: "scan acquired a replacement route".into(),
            });
        }
        let output = group(
            &lease,
            tip,
            scripts,
            started_at,
            stop_gap,
            unused,
            cached.into_iter(),
            &token,
            deadline,
            &memory,
        )?;
        lease.check()?;
        Ok(Acquired {
            output,
            evidence_epoch: lease.evidence_epoch(),
            network_epoch: lease.network_epoch(),
        })
    })
}

#[allow(clippy::too_many_arguments)]
fn group(
    lease: &electrum_transport::ElectrumLease,
    tip: bdk_core::CheckPoint,
    scripts: Vec<IndexedScript<KeychainKind>>,
    started_at: u64,
    stop_gap: u32,
    unused: u32,
    cached: impl Iterator<Item = Arc<bitcoin::Transaction>>,
    token: &network_runtime::ExecutionToken,
    deadline: NativeDeadline,
    memory: &crate::wallet::electrum_memory::MemoryGuard,
) -> Result<Output<KeychainKind>, BrowserError> {
    let mut transactions: std::collections::HashMap<_, _> =
        cached.map(|tx| (tx.compute_txid(), tx)).collect();
    let origin = roundtable::elapsed::Instant::now().map_err(|_| deadline_error())?;
    let mut source = [0; 16];
    roundtable::entropy::fill(&mut source).map_err(BrowserError::electrum)?;
    let mut clock = ClockSource::new(source).map_err(|_| deadline_error())?;
    let mut now = || {
        token.check()?;
        lease.check()?;
        let unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(BrowserError::electrum)?;
        clock
            .sample(
                UnixTime::from_seconds(unix.as_secs()),
                origin.elapsed().map_err(|_| deadline_error())?,
            )
            .map(|s| s.monotonic)
            .map_err(|_| deadline_error())
    };
    let first = now()?;
    let remaining = deadline.remaining().ok().ok_or_else(deadline_error)?;
    let until = Deadline::after(first, remaining).map_err(|_| deadline_error())?;
    let mut scan = Scan::from_keychains(
        tip,
        scripts,
        started_at,
        stop_gap,
        unused,
        token.shared_admission(),
        until,
        memory.shared(),
    )
    .map_err(scan_error)?;
    loop {
        match scan.advance(now()?).map_err(scan_error)? {
            Progress::Yield => {}
            Progress::Complete(output) => return Ok(output),
            Progress::Read(request) => {
                // Owned I/O effect. Acceptance samples the clock and execution
                // again after decoding; a late response cannot renew the range.
                let reply = match request.query() {
                    Query::Tip => {
                        let tip = lease
                            .block_headers_subscribe()
                            .map_err(|e| lease.map_error(e))?;
                        Reply::Tip {
                            height: u32::try_from(tip.height).map_err(BrowserError::electrum)?,
                            header: tip.header,
                        }
                    }
                    Query::Headers { start, count } => Reply::Headers(
                        lease
                            .block_headers(*start as usize, *count as usize)
                            .map_err(|e| lease.map_error(e))?
                            .headers,
                    ),
                    Query::Header(height) => Reply::Header(
                        lease
                            .block_header(*height as usize)
                            .map_err(|e| lease.map_error(e))?,
                    ),
                    Query::Histories(scripts) => {
                        let histories = lease
                            .batch_script_get_history(scripts.iter().map(|s| s.as_script()))
                            .map_err(|e| lease.map_error(e))?;
                        memory.require(
                            histories
                                .iter()
                                .map(Vec::len)
                                .sum::<usize>()
                                .saturating_mul(64),
                        )?;
                        Reply::Histories(
                            histories
                                .into_iter()
                                .map(|h| {
                                    h.into_iter()
                                        .map(|e| crate::electrum::scan::HistoryEntry {
                                            txid: e.tx_hash,
                                            height: e.height,
                                        })
                                        .collect()
                                })
                                .collect(),
                        )
                    }
                    Query::Transaction(id) => {
                        let tx = match transactions.entry(*id) {
                            std::collections::hash_map::Entry::Occupied(entry) => {
                                Arc::clone(entry.get())
                            }
                            std::collections::hash_map::Entry::Vacant(entry) => {
                                let tx =
                                    lease.transaction_get(id).map_err(|e| lease.map_error(e))?;
                                if tx.compute_txid() != *id {
                                    return Err(BrowserError::electrum("transaction_id_mismatch"));
                                }
                                Arc::clone(entry.insert(Arc::new(tx)))
                            }
                        };
                        Reply::Transaction(tx)
                    }
                    Query::HeaderBatch(heights) => Reply::Headers(
                        lease
                            .batch_block_header(heights)
                            .map_err(|e| lease.map_error(e))?,
                    ),
                    Query::Proofs(entries) => {
                        let entries = entries
                            .iter()
                            .map(|(txid, height)| (*txid, *height as usize))
                            .collect::<Vec<_>>();
                        let proofs = lease
                            .batch_transaction_get_merkle(entries.iter())
                            .map_err(|e| lease.map_error(e))?;
                        memory.require(proofs.len().saturating_mul(8192))?;
                        use bitcoin::hex::DisplayHex;
                        Reply::Proofs(proofs.into_iter().map(|proof| serde_json::json!({
                            "block_height": proof.block_height, "pos": proof.pos,
                            "merkle": proof.merkle.iter().map(|h| h.as_hex().to_string()).collect::<Vec<_>>() })).collect())
                    }
                };
                scan.accept(request, reply, now()?).map_err(scan_error)?;
            }
        }
    }
}
fn scan_error(error: crate::electrum::Error) -> BrowserError {
    match error {
        crate::electrum::Error::Deadline => deadline_error(),
        crate::electrum::Error::Limit => BrowserError::Execution {
            status: BrowserExecutionStatus::Limited,
            details: "scan acquisition limit exceeded".into(),
        },
        _ => BrowserError::electrum(format!("scan acquisition refused: {error:?}")),
    }
}
