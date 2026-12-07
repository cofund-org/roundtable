//! A range with new wallet evidence commits before yielding. A covered refresh
//! can carry quiet ranges in memory and certify the whole scan in one commit.
use super::job::{Context, GroupCompletion, Mode, Next, Prepared};
use super::*;

impl job::Checkpoint {
    fn quiet(
        &self,
        candidate: &WalletMutationCandidate,
        durable: &bdk_wallet::Wallet,
        positive: [Option<u32>; 2],
    ) -> bool {
        use bdk_core::Merge;
        let old_tip = durable.latest_checkpoint().block_id();
        positive[0] <= self.coverage.last_active_external_index
            && positive[1] <= self.coverage.last_active_internal_index
            && candidate
                .local_chain()
                .get(old_tip.height)
                .is_some_and(|c| c.hash() == old_tip.hash)
            && candidate.staged().is_none_or(|s| {
                s.tx_graph.is_empty()
                    && s.indexer.is_empty()
                    && s.locked_outpoints.is_empty()
                    && s.descriptor.is_none()
                    && s.change_descriptor.is_none()
                    && s.network.is_none()
                    && s.local_chain.blocks.iter().all(|(&h, hash)| {
                        hash.is_some_and(|hash| {
                            durable
                                .local_chain()
                                .get(h)
                                .is_none_or(|old| old.hash() == hash)
                        })
                    })
            })
    }
}

pub(super) fn range(
    range: Prepared,
    context: Context,
    acquired: acquisition::Acquired,
    totals: Option<ElectrumUpdateSummary>,
    mut changed: bool,
    state: &mut WalletRuntime,
) -> Result<GroupCompletion, BrowserError> {
    let Prepared {
        mut position,
        keychain,
        count,
        memory,
        ..
    } = range;
    let candidate = &mut position.candidate;
    let cursor = &mut position.cursor;
    let token = &context.token;
    let deadline = context.deadline;
    let output = acquired.output;
    let mut update = output.update;
    let held = held::HeldRange::capture(
        &update.tx_update,
        cursor,
        token,
        acquired.network_epoch,
        &memory,
    )?;
    let epoch = acquired.evidence_epoch;
    let mut summary =
        ElectrumUpdateSummary::new(&update.tx_update, update.chain_update.is_some(), None, None)?;
    if let Some(total) = totals {
        summary.chain_update_received |= total.chain_update_received;
        summary.received_transactions = summary
            .received_transactions
            .saturating_add(total.received_transactions);
        summary.received_txouts = summary
            .received_txouts
            .saturating_add(total.received_txouts);
        summary.received_anchors = summary
            .received_anchors
            .saturating_add(total.received_anchors);
        summary.received_mempool_entries = summary
            .received_mempool_entries
            .saturating_add(total.received_mempool_entries);
        summary.received_evictions = summary
            .received_evictions
            .saturating_add(total.received_evictions);
    }
    if let Err(error) = order_fresh_observations(
        candidate,
        &mut update.tx_update,
        context.started_at,
        &memory,
    ) {
        held.persist(state, &memory)?;
        return Err(error);
    }
    let tip = update
        .chain_update
        .as_ref()
        .map(|tip| tip.block_id())
        .unwrap_or_else(|| candidate.latest_checkpoint().block_id());
    let tip_changed = tip.height != cursor.tip_height || tip.hash.to_string() != cursor.tip_hash;
    let was_initial = cursor.branch == 0 && cursor.next == 0;

    let positive = match context.mode {
        Mode::Incremental => positive_history_indices(candidate, &update.tx_update),
        Mode::Full { .. } => [
            update
                .last_active_indices
                .get(&KeychainKind::External)
                .copied(),
            update
                .last_active_indices
                .get(&KeychainKind::Internal)
                .copied(),
        ],
    };
    if matches!(context.mode, Mode::Full { .. }) {
        if let Some(active) = update.last_active_indices.get(&keychain) {
            cursor.active[cursor.branch] = Some(*active);
        }
    }
    if let Err(error) = candidate.apply_update(update) {
        held.persist(state, &memory)?;
        return Err(BrowserError::electrum(error));
    }
    match context.mode {
        Mode::Full { stop_gap } => {
            cursor.next = output.next;
            cursor.unused = output.unused.min(stop_gap);
            cursor.revealed = [
                candidate.derivation_index(KeychainKind::External),
                candidate.derivation_index(KeychainKind::Internal),
            ];
            if output.unused >= stop_gap
                && cursor.revealed[cursor.branch].is_none_or(|last| output.next > last)
            {
                cursor.branch += 1;
                cursor.next = 0;
                cursor.unused = 0;
            }
            if tip_changed && !was_initial {
                cursor.branch = 0;
                cursor.next = 0;
                cursor.unused = 0;
                cursor.active = [None, None];
            }
        }
        Mode::Incremental => {
            cursor.advance_revealed(count as u32);
            if tip_changed && !was_initial && count != 0 {
                cursor.branch = 0;
                cursor.next = 0;
            }
        }
    }
    cursor.tip_height = tip.height;
    cursor.tip_hash = tip.hash.to_string();
    let finished = cursor.branch == 2;
    if deadline.remaining().is_err() {
        held.persist(state, &memory)?;
        return Err(deadline_error());
    }
    let current_epoch = epoch.is_current();

    let current_epoch = current_epoch
        && position
            .checkpoint
            .as_ref()
            .and_then(|c| c.epoch.as_ref())
            .is_none_or(|previous| previous.same_connection(&epoch));
    if !current_epoch {
        held.persist(state, &memory)?;
        return Err(BrowserError::Execution {
            status: BrowserExecutionStatus::NeedsReconcile,
            details: "scan connection epoch changed; immutable transaction evidence retained"
                .into(),
        });
    }
    let _commit = match token.begin() {
        Ok(permit) => permit,
        Err(error) => {
            held.persist(state, &memory)?;
            return Err(error.into());
        }
    };

    if let Some(checkpoint) = &mut position.checkpoint {
        if checkpoint.quiet(candidate, &state.wallet, positive) {
            let discover = finished
                && matches!(context.mode, Mode::Incremental)
                && (tip.height != checkpoint.coverage.tip_height
                    || tip.hash != checkpoint.coverage.tip_hash);
            if !finished || discover {
                // Only the scan position and a chain extension are provisional.
                // Dropping the job leaves the previous complete checkpoint intact.
                checkpoint.epoch.get_or_insert(epoch);
                let mut next_mode = context.mode;
                if discover {
                    *cursor = Cursor::new(candidate, position.network, checkpoint.stop_gap);
                    next_mode = Mode::Full {
                        stop_gap: checkpoint.stop_gap,
                    };
                }
                return Ok(GroupCompletion {
                    totals: Some(summary),
                    changed,
                    next: Next::Continue(Box::new(position), next_mode),
                });
            }
        }
    }
    cursor.revision = wallet_store::resulting_revision(candidate)?;
    #[allow(unused_mut)]
    let mut metadata = match context.mode {
        Mode::Full { .. } => CommitMetadata::full(
            position.expected_cursor,
            cursor,
            finished,
            state.committed_wallet_id()?,
        )?,
        Mode::Incremental => {
            CommitMetadata::incremental(position.expected_cursor, cursor, finished, positive)?
        }
    };

    if let Some(checkpoint) = position.checkpoint {
        metadata.expected_coverage = Some(checkpoint.coverage);
    }
    let commit_result = wallet_store::persist(state, position.candidate, metadata).and_then(|receipt| {
        receipt.promote_current(state, token, deadline, || {
            if !epoch.is_current() {
                return Err(BrowserError::Execution {
                    status: BrowserExecutionStatus::NeedsReconcile,
                    details: "scan committed after connection replacement; reload and reacquire evidence".into(),
                });
            }
            Ok(())
        })
    });
    changed |= held.resolve_commit(commit_result, state, &memory)?;
    if finished {
        let kind = match context.mode {
            Mode::Incremental => BrowserSyncKind::Sync,
            Mode::Full { .. } => {
                summary.last_active_external_index = cursor.active[0];
                summary.last_active_internal_index = cursor.active[1];
                BrowserSyncKind::FullScan
            }
        };
        let completed = ScanCompletion {
            result: electrum_sync_result(state, kind, summary, changed)?,
            revision: cursor.revision,
        };
        return Ok(GroupCompletion {
            totals: None,
            changed,
            next: Next::Finished(completed),
        });
    }
    Ok(GroupCompletion {
        totals: Some(summary),
        changed,
        next: Next::Load,
    })
}
