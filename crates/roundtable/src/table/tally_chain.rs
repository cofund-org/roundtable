//! Native adapter for the shared resumable chain acquisition/eligibility engine.
//! Blocking reads remain on the existing native caller until the async transport
//! adapter is installed. Validation and freshness have one portable owner.
#[cfg(any(test, any(test, feature = "test-support"), debug_assertions))]
use crate::clock::Instant;
use crate::elapsed::Deadline as NativeDeadline;
#[cfg(test)]
use crate::motion::tally_policy::Timing;
use crate::{
    motion::{tally_nonce::Header, tally_policy::Policy},
    runtime::{
        time::{Deadline, Moment},
        SharedClock,
    },
    table::negotiation::Chain,
    Network,
};
use bitcoin::BlockHash;
pub use portable::{network_identity, Error, Tip, MAX_AGE, MAX_CREATIONS};
use roundtable_core::runtime::tally_chain as portable;
#[cfg(test)]
use std::collections::BTreeMap;

/// Live source validity shared by every clone of a chain observation.
pub trait Validity: Send + Sync {
    /// False after the host revokes or replaces the source connection/owner.
    fn is_current(&self) -> bool;
}

/// Host adapter for fresh queries to the wallet's accepted chain backend.
/// Implementations must not label a cached/serialized observation as a new reply.
pub trait Reader {
    /// Exact configured network, preserving custom Signet identity.
    fn network(&self) -> Network;
    /// Optional live source guard. Native/browser adapters should supply their
    /// connection or execution epoch; fixed local test readers may omit it.
    fn validity(&self) -> Option<std::sync::Arc<dyn Validity>> {
        None
    }
    /// A connection-owned sampler. Native transport retirement invalidates it.
    /// Standalone fixtures/adapters may omit it and receive a fresh local clock.
    fn clock(&self) -> Option<crate::runtime::SharedClock> {
        None
    }
    /// Query the current best-chain tip.
    fn tip(&mut self) -> Result<Tip, Error>;
    /// Query the canonical block at this height.
    fn block_hash(&mut self, height: u32) -> Result<BlockHash, Error>;
    /// Query canonical hashes in this exact height order, within the same deadline.
    fn block_hashes(&mut self, heights: &[u32]) -> Result<Vec<BlockHash>, Error> {
        heights.iter().map(|h| self.block_hash(*h)).collect()
    }
}

/// Nonserializable native observation with its connection and clock ownership.
/// Cloning never renews freshness or changes the sampled chain/source epoch.
#[derive(Clone)]
pub struct View {
    inner: portable::View,
    clock: SharedClock,
    validity: Option<std::sync::Arc<dyn Validity>>,
    #[cfg(any(test, any(test, feature = "test-support"), debug_assertions))]
    trace_started: Instant,
    #[cfg(any(test, any(test, feature = "test-support"), debug_assertions))]
    trace_budget: std::time::Duration,
    #[cfg(any(test, any(test, feature = "test-support"), debug_assertions))]
    trace_id: u64,
}
impl core::fmt::Debug for View {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("View")
            .field("observation", &self.inner)
            .field("guarded", &self.validity.is_some())
            .finish()
    }
}
fn current(
    clock: &SharedClock,
    validity: &Option<std::sync::Arc<dyn Validity>>,
) -> Result<Moment, Error> {
    if validity.as_ref().is_some_and(|v| !v.is_current()) {
        return Err(Error::Stale);
    }
    let now = clock
        .sample()
        .map_err(|_| {
            #[cfg(any(test, any(test, feature = "test-support"), debug_assertions))]
            if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                eprintln!("Tally chain source refused: clock");
            }
            Error::Stale
        })?
        .monotonic;
    if validity.as_ref().is_some_and(|v| !v.is_current()) {
        return Err(Error::Stale);
    }
    Ok(now)
}
impl View {
    /// Read-only failure context for wall-clock-sensitive continuation tests.
    #[cfg(test)]
    pub(crate) fn test_timing(&self) -> (u64, u128, u128, Result<Tip, Error>) {
        (
            self.trace_id,
            self.trace_started.elapsed().as_millis(),
            self.trace_budget.as_millis(),
            self.tip(),
        )
    }
    /// Drive the same bounded request sequence as a future asynchronous host.
    /// The native API retains its absolute I/O deadline and source guards.
    pub fn acquire(
        reader: &mut impl Reader,
        expected: &Chain,
        creations: &[u32],
        deadline: NativeDeadline,
    ) -> Result<Self, Error> {
        #[cfg(any(test, any(test, feature = "test-support"), debug_assertions))]
        let trace_started = Instant::now();
        if deadline.remaining().is_err() {
            return Err(Error::Stale);
        }
        let clock = match reader.clock() {
            Some(clock) => clock,
            None => SharedClock::new().map_err(|_| Error::Unavailable)?,
        };
        let validity = reader.validity();
        let started = current(&clock, &validity)?;
        // Sample before translating the native bound. Any elapsed conversion
        // time shortens this bound rather than extending the original deadline.
        let remaining = deadline.remaining().map_err(|_| Error::Stale)?;
        let until = Deadline::after(started, remaining).map_err(|_| Error::Stale)?;
        let mut acquisition =
            portable::Acquisition::new(expected, reader.network(), creations, started, until)?;
        for _ in 0..portable::MAX_REQUESTS {
            if deadline.remaining().is_err() {
                return Err(Error::Stale);
            }
            let now = current(&clock, &validity)?;
            let Some(request) = acquisition.take_request(now, reader.network())? else {
                break;
            };
            let reply = match request.query() {
                portable::Query::Tip => portable::Reply::Tip(reader.tip()?),
                portable::Query::Headers(heights) => {
                    portable::Reply::Headers(reader.block_hashes(heights)?)
                }
            };
            if deadline.remaining().is_err() {
                return Err(Error::Stale);
            }
            acquisition.accept(
                request.id(),
                reply,
                current(&clock, &validity)?,
                reader.network(),
            )?;
        }
        let inner = acquisition.finish(current(&clock, &validity)?, reader.network())?;
        let view = Self {
            inner,
            clock,
            validity,
            #[cfg(any(test, any(test, feature = "test-support"), debug_assertions))]
            trace_started,
            #[cfg(any(test, any(test, feature = "test-support"), debug_assertions))]
            trace_budget: remaining,
            #[cfg(any(test, any(test, feature = "test-support"), debug_assertions))]
            trace_id: {
                static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            },
        };
        view.trace_supply("acquired");
        Ok(view)
    }
    /// Opt-in timing diagnostics only. The process-local number correlates clones;
    /// it is never an authority, persistence key, or input to nonce derivation.
    pub(crate) fn trace_supply(&self, phase: &'static str) {
        #[cfg(any(test, any(test, feature = "test-support"), debug_assertions))]
        if std::env::var_os("MDK_TALLY_TRACE").is_some() {
            eprintln!(
                "Tally supply timing: sample={} phase={phase} age_ms={} budget_ms={}",
                self.trace_id,
                self.trace_started.elapsed().as_millis(),
                self.trace_budget.as_millis()
            );
        }
        #[cfg(not(any(test, any(test, feature = "test-support"), debug_assertions)))]
        let _ = phase;
    }
    /// Correlate one original sample with a member and driver boundary. These
    /// opt-in process-local diagnostics never participate in admission.
    pub(crate) fn trace_member(&self, owner: u8, phase: &'static str) {
        #[cfg(any(test, any(test, feature = "test-support"), debug_assertions))]
        if std::env::var_os("MDK_TALLY_TRACE").is_some() {
            eprintln!("Tally sample boundary: sample={} owner={owner} phase={phase} age_ms={} budget_ms={}",
                self.trace_id, self.trace_started.elapsed().as_millis(),
                self.trace_budget.as_millis());
        }
        #[cfg(not(any(test, any(test, feature = "test-support"), debug_assertions)))]
        let _ = (owner, phase);
    }
    /// Whether this fresh observation covers every requested creation height.
    pub fn covers(&self, heights: &[u32]) -> bool {
        current(&self.clock, &self.validity).is_ok_and(|now| self.inner.covers(heights, now))
    }
    /// Tip only while source and original freshness remain current.
    pub fn tip(&self) -> Result<Tip, Error> {
        self.inner.tip(current(&self.clock, &self.validity)?)
    }
    /// Request fresh evidence before local preparation consumes the last part
    /// of this observation. Current source and final private gates remain live.
    pub(crate) fn private_preparation_time_available(&self) -> bool {
        current(&self.clock, &self.validity).is_ok_and(|now| {
            self.inner
                .has_freshness_budget(now, portable::PRIVATE_PREPARATION_RESERVE)
        })
    }
    /// Exact network identity, including the selected custom Signet.
    pub fn network(&self) -> Network {
        self.inner.network()
    }
    #[track_caller]
    pub(crate) fn creation(&self, policy: &Policy) -> Result<Tip, Error> {
        let (stage, result) = match current(&self.clock, &self.validity) {
            Ok(now) => ("eligibility", self.inner.creation(policy, now)),
            Err(error) => ("source", Err(error)),
        };
        #[cfg(any(test, any(test, feature = "test-support"), debug_assertions))]
        if std::env::var_os("MDK_TALLY_TRACE").is_some() {
            if let Err(error) = result {
                eprintln!("Tally chain creation refused: sample={} stage={stage} error={error:?} age_ms={} budget_ms={} site={}",
                    self.trace_id,
                    self.trace_started.elapsed().as_millis(),
                    self.trace_budget.as_millis(),
                    std::panic::Location::caller());
            }
        }
        #[cfg(not(any(test, any(test, feature = "test-support"), debug_assertions)))]
        let _ = stage;
        result
    }
    #[track_caller]
    pub(crate) fn private_eligible(&self, header: &Header, policy: &Policy) -> Result<(), Error> {
        let (stage, result) = match current(&self.clock, &self.validity) {
            Ok(now) => (
                "eligibility",
                self.inner.private_eligible(header, policy, now),
            ),
            Err(error) => ("source", Err(error)),
        };
        #[cfg(any(test, any(test, feature = "test-support"), debug_assertions))]
        if std::env::var_os("MDK_TALLY_TRACE").is_some() {
            if let Err(error) = result {
                eprintln!("Tally chain private refused: sample={} stage={stage} error={error:?} age_ms={} budget_ms={} site={}",
                    self.trace_id, self.trace_started.elapsed().as_millis(),
                    self.trace_budget.as_millis(),
                    std::panic::Location::caller());
            }
        }
        #[cfg(not(any(test, any(test, feature = "test-support"), debug_assertions)))]
        let _ = stage;
        result
    }
    pub(crate) fn naming_eligible(&self, header: &Header, policy: &Policy) -> Result<(), Error> {
        self.inner
            .naming_eligible(header, policy, current(&self.clock, &self.validity)?)
    }
    pub(crate) fn refill_due(&self, header: &Header, policy: &Policy) -> Result<bool, Error> {
        self.inner
            .refill_due(header, policy, current(&self.clock, &self.validity)?)
    }
}

#[cfg(test)]
#[path = "tally_chain_tests.rs"]
mod tests;
