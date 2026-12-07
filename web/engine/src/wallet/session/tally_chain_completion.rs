//! Bounded completion of one existing chain read. This path cannot start I/O,
//! change retry pacing, replace a read, or grant a private signing capability.
use super::*;
use crate::wallet::network_runtime::{ExecutionError, ExecutionToken};
use roundtable::elapsed::Deadline as NativeDeadline;
use std::{sync::TryLockError, task::Poll};

const SLICE: Duration = Duration::from_millis(50);

/// Consume at most the exact retained worker's result. The caller supplies a
/// fresh Member binding and holds the backend only for this nonblocking poll.
pub(super) fn poll_episode(
    backend: &mut BackendConnection,
    episode: &Episode,
    network: Network,
    heights: &[u32],
    token: &ExecutionToken,
) -> Result<Refresh, BrowserError> {
    token.check()?;
    let Some(pending) = backend.tally_pending.as_mut() else {
        return Ok(Refresh::Unavailable);
    };
    if !Arc::ptr_eq(&pending.episode, &episode.identity) || pending.deadline != episode.deadline {
        // Another caller owns the replacement. Do not poll or clear it.
        return Ok(Refresh::Unavailable);
    }
    let matches = backend
        .tally_endpoint
        .as_ref()
        .is_some_and(|(configured, endpoint)| {
            configured.roundtable() == network
                && pending.matches(endpoint, *configured, heights, token)
        });
    let Poll::Ready(result) = pending.task.poll() else {
        return Ok(if matches {
            Refresh::Pending(episode.clone())
        } else {
            Refresh::Unavailable
        });
    };
    backend.tally_pending = None;
    token.check()?;
    if matches {
        if let Ok(Ok(observed)) = result {
            if observed.view().is_ok() {
                return Ok(backend.completed_tally_read(observed));
            }
        }
    }
    // Failed/obsolete completion is drained. The original retry boundary stays;
    // this helper has no path that could issue a new query.
    Ok(Refresh::Unavailable)
}

impl super::super::relay_delivery::Context {
    pub(in crate::wallet::session) fn finish_tally_observation_slice(
        &self,
        episode: Episode,
        end: NativeDeadline,
        operation: &ExecutionToken,
    ) -> Result<Refresh, BrowserError> {
        let slice_end = end
            .intersect(episode.deadline)
            .intersect(NativeDeadline::after(SLICE).map_err(|_| ExecutionError::Deadline)?);
        loop {
            operation.check()?;
            if end.remaining().is_err() {
                return Err(ExecutionError::Deadline.into());
            }
            let result = {
                // Keep the Member and backend bindings coherent for the poll.
                // Neither lock is retained across a wait or a network request.
                let state = match super::super::relay_delivery::try_state(
                    &self.inner,
                    "chain completion owner is busy",
                ) {
                    Err(BrowserError::Execution {
                        status: crate::wallet::BrowserExecutionStatus::Deferred,
                        ..
                    }) => return Ok(Refresh::Pending(episode)),
                    other => other?,
                };
                if state.protocol_storage_pending() || state.wallet_open.pending() {
                    return Ok(Refresh::Pending(episode));
                }
                let network = state.member.identity().network;
                let heights = state
                    .member
                    .tally_chain_heights()
                    .map_err(core_error)?
                    .unwrap_or_default();
                let mut backend = match self.backend.try_lock() {
                    Ok(backend) => backend,
                    Err(TryLockError::WouldBlock) => return Ok(Refresh::Pending(episode)),
                    Err(TryLockError::Poisoned(_)) => {
                        return Err(invalid("backend worker is unavailable"))
                    }
                };
                poll_episode(&mut backend, &episode, network, &heights, operation)?
            };
            operation.check()?;
            if !matches!(result, Refresh::Pending(_)) || slice_end.remaining().is_err() {
                return Ok(result);
            }
            if crate::wallet::wait::pause(
                Duration::from_millis(1).min(slice_end.remaining().unwrap_or_default()),
            )
            .is_err()
            {
                return Ok(result);
            }
        }
    }
}
