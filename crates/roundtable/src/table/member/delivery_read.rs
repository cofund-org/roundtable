//! Bounded public transport for an already-owned delivery or evidence-repair read.
use super::*;
use crate::elapsed::Deadline as NativeDeadline;
use crate::store::signing_delivery::Phase;

struct PollableRead {
    observation: u64,
    until: Option<u64>,
    observed_now: u64,
    original_bound: NativeDeadline,
}

impl Member {
    /// Whether an original public cut should precede advisory reconstruction.
    /// This reads existing state only. Completion, expiry, lost ownership or an
    /// unpollable route releases the display; this cannot renew or create a read.
    /// An actual payment continuation keeps its ordinary scheduling priority.
    pub fn tally_delivery_read_pending(&self, now: u64) -> Result<bool, SpendError> {
        if self.tally_payment_continuation_pending() {
            return Ok(false);
        }
        Ok(self.delivery_read_to_poll(now)?.is_some())
    }

    fn delivery_read_to_poll(&self, now: u64) -> Result<Option<PollableRead>, SpendError> {
        if self.plane != Plane::Table
            || self.tally.is_none()
            || self.storage_pending()
            || self.runtime.tally_authority().is_none()
        {
            return Ok(None);
        }
        self.ensure_usable()?;
        self.validate_tally_policy()?;
        let observed_now = self.runtime.now_unix();
        let delivery = self
            .ledger
            .signing_delivery_open(None)?
            .into_iter()
            .find_map(|(_, episode)| {
                if !episode.reading(now) || !episode.reading(observed_now) {
                    return None;
                }
                match episode.phase {
                    Phase::Reading {
                        observation, until, ..
                    } if self.courier.observation_pollable(observation) => Some(PollableRead {
                        observation,
                        until: Some(until),
                        observed_now,
                        original_bound: self.courier.observation_deadline(observation)?,
                    }),
                    _ => None,
                }
            });
        Ok(delivery.or_else(|| {
            let (observation, original_bound) = self.tally_repair_public_read()?;
            Some(PollableRead {
                observation,
                until: None,
                observed_now,
                original_bound,
            })
        }))
    }

    /// Poll an existing finite handoff or repair read while Bitcoin acquisition
    /// is pending. Repair retains its original native deadline, including setup.
    /// This does not begin a read, connect a relay, renew a deadline, or run any
    /// signing/supply continuation. The host must dispatch and adopt the original
    /// receive batch through the usual durable receive worker before polling again.
    pub fn poll_tally_delivery_read(&mut self, now: u64) -> Result<bool, SpendError> {
        // Include ledger lookup and any pause before admission in this turn.
        self.poll_tally_delivery_read_with(
            now,
            crate::elapsed::Instant::now(),
            NativeDeadline::remaining,
        )
    }

    pub(super) fn poll_tally_delivery_read_with(
        &mut self,
        now: u64,
        started: Result<crate::elapsed::Instant, crate::elapsed::Error>,
        remaining: impl FnOnce(NativeDeadline) -> Result<Duration, crate::elapsed::Error>,
    ) -> Result<bool, SpendError> {
        let turn_started = started.map_err(|_| {
            self.courier.refuse_observation_clock();
            SpendError::Store(LedgerError::Io)
        })?;
        let Some(PollableRead {
            observation,
            until,
            observed_now,
            original_bound,
        }) = self.delivery_read_to_poll(now)?
        else {
            return Ok(false);
        };
        let now = now.max(observed_now);
        // The network slice is deliberately short. Storage keeps its ordinary
        // bounded allowance, capped by this read's original remaining lifetime.
        let seconds = until.map_or(5, |until| (until - now).min(5));
        let deadline = NativeDeadline::from_start(turn_started, Duration::from_secs(seconds))
            .map(|bound| bound.intersect(original_bound));
        let deadline = match deadline.and_then(|bound| remaining(bound).map(|_| bound)) {
            Ok(bound) => bound,
            Err(crate::elapsed::Error::Expired) => return Ok(false),
            Err(_) => {
                self.courier.refuse_observation_clock();
                return Ok(false);
            }
        };
        let progress = self.runtime.pump_connected_until(
            &mut self.courier,
            &self.publisher,
            TURN_BUDGET,
            crate::socket::seams::Deadline::from_bound(
                deadline.intersect(
                    NativeDeadline::from_start(turn_started, Duration::from_millis(4))
                        .map_err(|_| SpendError::Store(LedgerError::Io))?,
                ),
            ),
        );
        self.queue_receive(receive::ReceiveTurn {
            progress,
            now,
            deadline: Some(deadline),
            turn_started,
            mode: receive::ReceiveMode::DeliveryRead { observation },
        });
        Ok(true)
    }
}

/// Read-only probe of the actual durable delivery episode and courier cut.
/// Test support cannot create, refresh or grant authority to either owner.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TallyDeliveryReadProbe {
    /// Original durable delivery generation.
    pub generation: u64,
    /// Exact outgoing set whose acknowledgements started the read.
    pub outbound: [u8; 32],
    /// Original finite observation identity.
    pub observation: u64,
    /// Original read deadline; this probe never extends it.
    pub until: u64,
    /// Current processed receive prefixes for this observation.
    pub progress: crate::socket::courier::ObservationProgress,
    /// Routes querying their final unfinished publisher.
    pub last_query_routes: u8,
    /// Those routes with an actual queued EOSE, without consuming it.
    pub queued_reply_routes: u8,
    /// Those queued replies with no unprocessed events on the exact page.
    pub empty_reply_routes: u8,
}

#[cfg(any(test, feature = "test-support"))]
impl Member {
    /// Read the persisted generation and UTC-second boundaries of this
    /// payment's delivery window without starting or extending an episode.
    pub fn tally_test_delivery_window(
        &self,
        txid: &bitcoin::Txid,
    ) -> Result<Option<(u64, u64, u64)>, SpendError> {
        self.ensure_usable()?;
        Ok(self
            .ledger
            .signing_delivery_episode(txid)?
            .map(|episode| (episode.generation, episode.started, episode.expires)))
    }

    /// Opt-in fixture diagnostics of existing in-memory work. No storage read,
    /// queue consumption, authority, or deadline changes are performed.
    pub fn tally_test_trace_delivery_read(&self, observation: u64, now: u64) {
        if std::env::var_os("MDK_TALLY_TRACE").is_none() {
            return;
        }
        self.courier.trace_observation(observation, now);
        let (approval, proposer, own_use, signing) = self.tally_test_payment_continuations();
        eprintln!("Tally delivery owner at={now} observation={observation} storage={} receive={} public_inbox_check={} retry={:?} payment_continuation={} approval={approval:?} proposer={proposer} own_use_awaiting_inbox={own_use:?} signing={signing}",
            self.storage_pending(), self.receive_job.is_some(),
            self.public_inbox_continuation_ready(), self.receive_retry_at,
            self.tally_payment_continuation_pending());
    }

    /// Inspect an existing read after the native owner adopts any storage result.
    pub fn tally_test_delivery_read(
        &self,
        txid: &bitcoin::Txid,
    ) -> Result<Option<TallyDeliveryReadProbe>, SpendError> {
        self.ensure_usable()?;
        let Some(episode) = self.ledger.signing_delivery_episode(txid)? else {
            return Ok(None);
        };
        let Phase::Reading {
            outbound,
            observation,
            until,
            ..
        } = episode.phase
        else {
            return Ok(None);
        };
        let (last_query_routes, queued_reply_routes, empty_reply_routes) =
            self.courier.test_observation_reply(observation);
        Ok(self
            .courier
            .observation_progress(observation)
            .map(|progress| TallyDeliveryReadProbe {
                generation: episode.generation,
                outbound,
                observation,
                until,
                progress,
                last_query_routes,
                queued_reply_routes,
                empty_reply_routes,
            }))
    }
}
