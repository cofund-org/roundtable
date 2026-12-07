//! Tally's fresh chain boundary over the existing admitted Electrum lease.
use super::*;
use roundtable::elapsed::Deadline as NativeDeadline;
use roundtable::{
    table::{
        negotiation::Chain,
        tally_chain::{self as core, Error, Reader, Tip, View},
    },
    Network,
};

struct ElectrumReader<'a, C: ElectrumApi> {
    client: &'a C,
    network: Network,
    deadline: NativeDeadline,
    requests: usize,
    validity: Option<Arc<dyn core::Validity>>,
    clock: roundtable::runtime::SharedClock,
}
impl<C: ElectrumApi> ElectrumReader<'_, C> {
    fn take(&mut self) -> Result<(), Error> {
        if self.deadline.remaining().is_err() {
            return Err(Error::Stale);
        }
        if self.requests == 0 {
            return Err(Error::Bounds);
        }
        self.requests -= 1;
        Ok(())
    }
    fn after<T>(&self, result: Result<T, electrum_client::Error>) -> Result<T, Error> {
        if self.deadline.remaining().is_err() {
            return Err(Error::Stale);
        }
        result.map_err(|_| Error::Unavailable)
    }
}
impl<C: ElectrumApi> Reader for ElectrumReader<'_, C> {
    fn clock(&self) -> Option<roundtable::runtime::SharedClock> {
        Some(self.clock.clone())
    }
    fn validity(&self) -> Option<Arc<dyn core::Validity>> {
        self.validity.clone()
    }
    fn network(&self) -> Network {
        self.network
    }
    fn tip(&mut self) -> Result<Tip, Error> {
        self.take()?;
        let tip = self.after(self.client.block_headers_subscribe())?;
        Ok(Tip {
            height: u32::try_from(tip.height).map_err(|_| Error::Bounds)?,
            hash: tip.header.block_hash(),
        })
    }
    fn block_hashes(&mut self, heights: &[u32]) -> Result<Vec<bitcoin::BlockHash>, Error> {
        for _ in heights {
            self.take()?;
        }
        self.after(self.client.batch_block_header(heights))
            .map(|v| v.into_iter().map(|h| h.block_hash()).collect())
    }
    fn block_hash(&mut self, height: u32) -> Result<bitcoin::BlockHash, Error> {
        self.take()?;
        self.after(self.client.block_header(height as usize))
            .map(|h| h.block_hash())
    }
}

struct OwnerEpoch {
    epoch: crate::wallet::electrum_transport::EvidenceEpoch,
    token: crate::wallet::network_runtime::ExecutionToken,
}
impl core::Validity for OwnerEpoch {
    fn is_current(&self) -> bool {
        if !self.epoch.is_current() {
            #[cfg(debug_assertions)]
            if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                eprintln!("Tally chain source refused: connection");
            }
            return false;
        }
        let result = self.token.check();
        #[cfg(debug_assertions)]
        if std::env::var_os("MDK_TALLY_TRACE").is_some() {
            if let Err(error) = result {
                // Closed enum only; never endpoint, key, request or error prose.
                eprintln!("Tally chain source refused: operation={error:?}");
            }
        }
        result.is_ok()
    }
}
impl core::Validity for crate::wallet::electrum_transport::EvidenceEpoch {
    fn is_current(&self) -> bool {
        crate::wallet::electrum_transport::EvidenceEpoch::is_current(self)
    }
}

/// Keeps the native connection epoch with the core's non-serializable sample.
pub(super) struct Observation {
    view: View,
    epoch: crate::wallet::electrum_transport::EvidenceEpoch,
    _adoption: Option<Arc<()>>,
}
impl Observation {
    pub(super) fn view(&self) -> Result<&View, Error> {
        if !self.epoch.is_current() {
            return Err(Error::Stale);
        }
        self.view.tip()?;
        Ok(&self.view)
    }
}

/// The lease has already passed genesis/custom-Signet checkpoint admission.
/// The core additionally checks the expected exact formation identity and a
/// coherent fresh tip/creation-block sample. This is not independent consensus validation.
pub(super) fn acquire(
    lease: &crate::wallet::electrum_transport::ElectrumLease,
    expected: &Chain,
    creations: &[u32],
    deadline: NativeDeadline,
    token: &crate::wallet::network_runtime::ExecutionToken,
) -> Result<Observation, Error> {
    let epoch = lease.evidence_epoch();
    let mut reader = ElectrumReader {
        client: lease,
        clock: lease.observation_clock(),
        network: lease.exact_network().roundtable(),
        deadline,
        requests: core::MAX_CREATIONS + 4,
        validity: Some(Arc::new(OwnerEpoch {
            epoch: epoch.clone(),
            token: token.clone(),
        })),
    };
    let view = View::acquire(&mut reader, expected, creations, deadline)?;
    let observation = Observation {
        view,
        epoch,
        _adoption: None,
    };
    observation.view()?;
    Ok(observation)
}

/// One native read episode. The handle remains with its table until the worker
/// exits; changing backend/generation never starts an overlapping replacement.
pub(super) struct Pending {
    episode: Arc<()>,
    endpoint: String,
    network: BrowserNetwork,
    generation: u64,
    heights: Vec<u32>,
    deadline: NativeDeadline,
    task: crate::wallet::native_task::Task<Result<Observation, BrowserError>>,
}
impl Pending {
    fn episode(&self) -> Episode {
        Episode {
            identity: self.episode.clone(),
            deadline: self.deadline,
        }
    }

    fn start(
        endpoint: String,
        network: BrowserNetwork,
        heights: Vec<u32>,
        deadline: NativeDeadline,
        token: &crate::wallet::network_runtime::ExecutionToken,
    ) -> Result<Self, BrowserError> {
        token.check()?;
        let worker_endpoint = endpoint.clone();
        let worker_heights = heights.clone();
        let owner = token.clone();
        let task = crate::wallet::native_task::Task::spawn("tally-chain-read", move || {
            let lease = crate::wallet::electrum_transport::ElectrumLease::acquire(
                &worker_endpoint,
                network,
                crate::wallet::electrum_transport::Role::Evidence,
                &owner,
                deadline,
                true,
            )?;
            let result = acquire(
                &lease,
                &network.roundtable().negotiation_chain(),
                &worker_heights,
                deadline,
                &owner,
            )
            .map_err(core_error);
            owner.check()?;
            result
        })?;
        Ok(Self {
            episode: Arc::new(()),
            endpoint,
            network,
            generation: token.generation(),
            heights,
            deadline,
            task,
        })
    }
    fn matches(
        &self,
        endpoint: &str,
        network: BrowserNetwork,
        heights: &[u32],
        token: &crate::wallet::network_runtime::ExecutionToken,
    ) -> bool {
        self.endpoint == endpoint
            && self.network == network
            && self.heights == heights
            && self.generation == token.generation()
            && token.check().is_ok()
            && self.deadline.remaining().is_ok()
    }
}

/// In-memory identity of one already-issued read, never signing authority.
#[derive(Clone)]
pub(super) struct Episode {
    identity: Arc<()>,
    deadline: NativeDeadline,
}

#[path = "tally_chain_completion.rs"]
mod completion;

#[path = "tally_chain_review.rs"]
mod review;
pub(super) use review::InputReview;

pub(super) enum Refresh {
    Unchanged,
    Pending(Episode),
    Unavailable,
    Observed(Observation),
}

impl BackendConnection {
    fn hold_tally_read(&mut self) -> Arc<()> {
        let owner = Arc::new(());
        self.tally_read_owner = Arc::downgrade(&owner);
        owner
    }

    fn completed_tally_read(&mut self, mut sample: Observation) -> Refresh {
        // Polling releases the backend before the Member receives this sample.
        // Keep that interval owned even when the original retry boundary has passed.
        sample._adoption = Some(self.hold_tally_read());
        self.tally_retry_at = None;
        Refresh::Observed(sample)
    }
}

impl super::relay_delivery::Context {
    pub(super) fn refresh_tally_observation(
        &self,
        token: &crate::wallet::network_runtime::ExecutionToken,
        until: Option<NativeDeadline>,
    ) -> Result<Refresh, BrowserError> {
        let state = self.chain_state(until, Some(token))?;
        let review = if state.member.tally_chain_read_available() {
            state.tally_projection.take_review_chain_request()
        } else {
            None
        };
        let needed = if review.is_some() {
            state.member.tally_chain_refresh_needed()
        } else {
            state.member.tally_background_chain_needed()
        }
        .map_err(core_error)?;
        let network = state.member.identity().network;
        let heights = state
            .member
            .tally_chain_heights()
            .map_err(core_error)?
            .unwrap_or_default();
        token.check()?;
        let mut backend = self
            .backend
            .lock()
            .map_err(|_| invalid("backend worker is unavailable"))?;
        // Pair the Member's need with admission under the same lock order as
        // the wallet input worker, then release Member before starting any I/O.
        drop(state);
        if backend.tally_read_owner.strong_count() != 0 {
            if let Some(request) = review {
                request.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            return Ok(Refresh::Unchanged);
        }
        if !needed && backend.tally_pending.is_none() {
            return Ok(Refresh::Unchanged);
        }
        let Some((configured, endpoint)) = backend.tally_endpoint.clone() else {
            return Ok(Refresh::Unavailable);
        };
        if configured.roundtable() != network {
            return Ok(Refresh::Unavailable);
        }
        if let Some(pending) = backend.tally_pending.as_mut() {
            let std::task::Poll::Ready(result) = pending.task.poll() else {
                if let Some(request) = &review {
                    if !pending.matches(&endpoint, configured, &heights, token) {
                        request.store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                }
                return Ok(Refresh::Pending(pending.episode()));
            };
            let matches = pending.matches(&endpoint, configured, &heights, token);
            backend.tally_pending = None;
            token.check()?;
            if matches {
                if let Ok(Ok(observed)) = result {
                    if observed.view().is_ok() {
                        // Back off failed reads, not a later explicit need for
                        // another coherent sample (for example before preparing
                        // a vector). The Member still requests no read while
                        // its current observation covers its work.
                        return Ok(backend.completed_tally_read(observed));
                    }
                }
            }
            // The exact episode failed or became obsolete. Retry only through
            // a new admitted read after the original pacing boundary.
        }
        if !needed {
            return Ok(Refresh::Unchanged);
        }
        if backend.tally_retry_at.is_some_and(|at| Instant::now() < at) {
            if let Some(request) = review {
                request.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            return Ok(Refresh::Unavailable);
        }
        let now = Instant::now();
        let cap = NativeDeadline::after(core::MAX_AGE)
            .map_err(|_| crate::wallet::network_runtime::ExecutionError::Deadline)?;
        let deadline = until.map_or(cap, |bound| bound.intersect(cap));
        if deadline.remaining().is_err() {
            return Ok(Refresh::Unavailable);
        }
        backend.tally_retry_at = Some(now + core::MAX_AGE);
        let pending = Pending::start(endpoint, configured, heights, deadline, token)?;
        let episode = pending.episode();
        backend.tally_pending = Some(pending);
        Ok(Refresh::Pending(episode))
    }
}
