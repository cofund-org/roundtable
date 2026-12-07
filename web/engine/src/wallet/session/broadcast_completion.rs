//! Finish an already-invoked send on its original Member. This worker retains
//! the exact answer while preceding protocol storage drains; it never sends,
//! starts private work, or acquires new foreground/chain authority.
use super::*;
use roundtable::motion::broadcast::Sent;

impl Context {
    pub(in crate::wallet::session) fn complete_broadcast_result(
        &self,
        txid: &Txid,
        ordinal: u64,
        sent: Sent,
    ) -> Result<(), BrowserError> {
        loop {
            let mut state = self.lock()?;

            if !state.preparation_commit.pending() {
                match state.poll_tally_worker(&self.inner) {
                    Ok(_) => {}
                    // An unrelated raw turn can finish refusing its original
                    // admission. Only a fully drained, usable history may then
                    // record this already-owed answer; no old work is replayed.
                    Err(BrowserError::Execution {
                        status: crate::wallet::BrowserExecutionStatus::Deferred,
                        ..
                    }) if !state.protocol_storage_pending() => {}
                    Err(error) => return Err(error),
                }
            }
            if !state.protocol_storage_pending() {
                return state
                    .member
                    .record_broadcast_result(txid, ordinal, sent)
                    .map_err(core_error);
            }
            // This is the existing retained chain worker, not a UI poll. The
            // separate completion pool can progress without this Member lock.
            // Cancellation ends fresh work, never this invoked send's duty.
            drop(state);
            crate::wallet::wait::again(Duration::from_millis(5));
        }
    }
}

/// Why this device's accepted broadcast was or was not listed in its own wallet.
/// Closed labels only: they become developer-log reasons.
enum Listing {
    Listed,
    Skipped(&'static str),
}

impl Context {
    /// This device's backend accepted these transactions in this reading and each
    /// answer is recorded. List them in this device's own wallet now, as the
    /// wallet's own send path does, so the payment shows without waiting for the
    /// next wallet scan. Best effort and never an error: anything else that may be
    /// writing the wallet makes this step aside, and the wallet's scan lists the
    /// payment as before.
    pub(in crate::wallet::session) fn list_own_broadcasts(
        &self,
        wallet: &Arc<BrowserWallet>,
        accepted: Vec<Transaction>,
        token: &crate::wallet::network_runtime::ExecutionToken,
        log: &developer_log::DeveloperLogContext,
    ) {
        let txids = accepted
            .iter()
            .map(|tx| tx.compute_txid().to_string())
            .collect::<Vec<_>>();
        let outcome = (|| {
            let Ok(_permit) = token.begin() else {
                return Ok(Listing::Skipped("revoked"));
            };
            let Ok(mut state) = self.try_state("own broadcast listing yields to a busy session")
            else {
                return Ok(Listing::Skipped("would_block"));
            };
            record_accepted_broadcasts(&mut state, wallet, accepted)
        })();
        let (status, reason) = match &outcome {
            Ok(Listing::Listed) => ("completed", "listed"),
            Ok(Listing::Skipped(reason)) => ("deferred", *reason),
            Err(_) => ("failed", "wallet_write"),
        };
        for txid in &txids {
            bitcoin_event(
                log,
                "wallet.record_broadcast",
                status,
                Some(txid),
                "This device's accepted broadcast in its own wallet",
                || serde_json::json!({ "reason": reason }),
            );
        }
    }
}

/// The check and the write run under the session lock, which wallet scans,
/// scan adoption and payment preparation also hold.
fn record_accepted_broadcasts(
    state: &mut SessionState,
    wallet: &Arc<BrowserWallet>,
    accepted: Vec<Transaction>,
) -> Result<Listing, BrowserError> {
    if !state
        .wallet
        .as_ref()
        .is_some_and(|open| Arc::ptr_eq(open, wallet))
    {
        return Ok(Listing::Skipped("wallet_replaced"));
    }
    if state.preparation_commit.pending() {
        return Ok(Listing::Skipped("preparation_pending"));
    }
    if state.wallet_open.pending() {
        return Ok(Listing::Skipped("wallet_opening"));
    }
    if state
        .wallet_scan_turn
        .upgrade()
        .is_some_and(|turn| turn.is_current())
    {
        return Ok(Listing::Skipped("scan_current"));
    }
    if wallet
        .completion_active
        .load(std::sync::atomic::Ordering::Acquire)
    {
        return Ok(Listing::Skipped("wallet_completion"));
    }
    let facts = {
        // Lock order session -> wallet; never waits.
        let Ok(mut runtime) = wallet.inner.try_lock() else {
            return Ok(Listing::Skipped("would_block"));
        };
        let memory = crate::wallet::electrum_memory::MemoryGuard::new();
        memory.reserve_candidate(&runtime.wallet)?;
        let mut candidate = runtime.mutation_candidate()?;
        let mut added = false;
        for transaction in accepted {
            let txid = transaction.compute_txid();
            if candidate.get_tx(txid).is_some() {
                continue;
            }
            // The crate's clock (`use super::*`), as the wallet's own send path uses:
            // std's `SystemTime::now` panics in the browser.
            let observed_at = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|elapsed| elapsed.as_secs())
                .map_err(|_| BrowserError::internal("system time is before the Unix epoch"));
            crate::wallet::electrum_sync::apply_accepted_observation(
                &mut candidate,
                transaction,
                observed_at,
            )?;
            added |= candidate.get_tx(txid).is_some();
        }
        if !added {
            return Ok(Listing::Skipped("state_unchanged"));
        }
        runtime.commit_candidate(candidate)?;
        // The commit made the candidate the runtime's wallet: describe that one, under
        // the same lock, rather than loading the wallet a second time.
        WalletFacts::published(&runtime, runtime.public_descriptors()?)?
    };
    state.wallet_facts = facts;
    // As a scan's adoption does: a chain reading that captured wallet facts before
    // this write can no longer adopt them, and an older frame cannot replace this one.
    state.acquisition_generation = state.acquisition_generation.saturating_add(1);
    state.revision = state.revision.saturating_add(1);
    Ok(Listing::Listed)
}
