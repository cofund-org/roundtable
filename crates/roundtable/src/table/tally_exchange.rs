//! Live original-slot recovery and confirmation. Saved heads are data only.
//! The caller holds this writer through reservation and private entry. This
//! barrier does not itself certify selected resources, consent, or chain state.
#[cfg(test)]
use crate::clock::Instant;
use crate::elapsed::Deadline as NativeDeadline;
use crate::{
    addressing::CheckpointSlot,
    crypto::stream::StreamKey,
    envelope::tally::{self, Original},
    motion::{tally_checkpoint::Checkpoint, tally_codec::Id, tally_policy::Policy},
    socket::{
        auth::build_auth_event_for_job,
        event::Window,
        grammar::{self, RelayMessage, SubscriptionId},
        hub::{AuthRequest, Authority, WriteClass, WritePermit},
        seams::{
            evidence, request_digest, request_identity, Deadline, Entropy, LinkError, LinkStep,
            ObservationAuthority, RelayLink, RequestPurpose, StreamSigner,
        },
    },
    store::orderings::{journal_worker, CheckpointWrite, Ledger, LedgerError},
};
use bitcoin::secp256k1::XOnlyPublicKey;
use std::{
    collections::{BTreeSet, VecDeque},
    sync::Arc,
    time::Duration,
};

mod observation;
use observation::{Observation, PreparedObservation};
pub(crate) use observation::{ObservationFlight, PeerJob, Turn};

/// At most this many items one step takes from one asynchronous route. Every
/// message is still charged to the policy's limits (`message`). A read's whole
/// exchange with one relay is under ten items.
const DRAIN_PER_ROUTE: usize = 16;

/// What one relay message did to its route.
enum Took {
    /// Nothing on the route changed, and the message could only have been this
    /// route's: a notice, or an answer about another event.
    Nothing,
    /// A frame for a subscription that is not this route's current request. A
    /// link shared with other readers may carry their frames; such a frame ends
    /// the route's part of the step, so a step takes at most one of them, as a
    /// step always did.
    Foreign,
    /// The route's request, authentication, end of results or acknowledgement changed.
    Changed,
    /// A received original; it is saved before anything else.
    Original(PreparedObservation),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Error {
    Binding,
    Closed,
    Incomplete,
    Authentication,
    Refused,
    Capacity,
    Entropy,
    Transport(LinkError),
    Storage(LedgerError),
}
#[track_caller]
fn trace_failure(error: Error) -> Error {
    #[cfg(any(any(test, feature = "test-support"), debug_assertions))]
    if std::env::var_os("MDK_TALLY_TRACE").is_some() {
        eprintln!(
            "Tally exchange refusal at {}: {error:?}",
            std::panic::Location::caller()
        );
    }
    error
}
impl From<LinkError> for Error {
    fn from(e: LinkError) -> Self {
        Self::Transport(e)
    }
}
impl From<LedgerError> for Error {
    fn from(e: LedgerError) -> Self {
        Self::Storage(e)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Mode {
    /// Empty recovery can create fresh supply, never authorize old resources.
    FreshSupply,
    ExistingResources,
    /// Read peer inventory with the local publisher; cannot publish or sign.
    PeerInventory {
        reader: u8,
    },
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Progress {
    Waiting,
    Recovered,
    Confirmed,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Recovery,
    Recovered,
    Persisting,
    Publishing,
    Readback,
    Confirmed,
    RecordingConfirmation,
    Failed,
}

/// Handles for one app-owned writer share an exclusive lease. The lease stays
/// with the exchange/confirmation until private work ends, without borrowing
/// the controller across network turns.
pub(crate) struct Writer {
    runtime: Id,
    authority: Authority,
    busy: Arc<std::sync::atomic::AtomicBool>,
}
struct Lease {
    runtime: Id,
    authority: Authority,
    busy: Option<Arc<std::sync::atomic::AtomicBool>>,
}
impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(busy) = &self.busy {
            busy.store(false, std::sync::atomic::Ordering::Release);
        }
    }
}
pub(crate) struct Config<'a> {
    pub policy: &'a Policy,
    pub stream: &'a StreamKey,
    pub owner: u8,
    pub window: Window,
    pub mode: Mode,
}
struct OwnedConfig {
    policy: Policy,
    stream: StreamKey,
    owner: u8,
    window: Window,
    mode: Mode,
}
struct Flight(Authority);
impl Drop for Flight {
    fn drop(&mut self) {
        self.0.revoke();
    }
}
struct Authentication {
    challenge: String,
    proof: Option<Id>,
    evidence: Option<evidence::SendEvidence>,
}
struct Route<L> {
    link: L,
    authority: Arc<dyn ObservationAuthority>,
    request: Option<SubscriptionId>,
    connection: evidence::ConnectionToken,
    owner: evidence::OwnerToken,
    class: evidence::EvidenceClass,
    evidence: Option<evidence::SendEvidence>,
    early: VecDeque<LinkStep>,
    result: Option<Checkpoint>,
    done: bool,
    auth: Option<Authentication>,
    awaiting_auth: bool,
    auth_rounds: u8,
    permit: Option<WritePermit>,
    acknowledged: bool,
}
impl<L> Route<L> {
    fn response_evidence(&self, item: &LinkStep) -> Option<&evidence::SendEvidence> {
        let bytes = match item {
            LinkStep::Message(bytes) => bytes.as_slice(),
            LinkStep::CreditedMessage(envelope) => envelope.as_bytes(),
            _ => return None,
        };
        match grammar::parse(bytes).ok()? {
            RelayMessage::Event { subscription, .. } if self.request == Some(subscription) => {
                self.evidence.as_ref()
            }
            RelayMessage::Eose(end) if self.request == Some(end.subscription) => {
                self.evidence.as_ref()
            }
            RelayMessage::Ok { event_id, .. } => self
                .auth
                .as_ref()
                .filter(|auth| auth.proof == Some(event_id))
                .and_then(|auth| auth.evidence.as_ref()),
            _ => None,
        }
    }
}
impl<L> Drop for Route<L> {
    fn drop(&mut self) {
        self.connection.revoke();
        self.owner.revoke();
    }
}
pub(crate) struct Exchange<L> {
    episode: Arc<()>,
    writer: Lease,
    config: OwnedConfig,
    history: Id,
    attempt: Id,
    flight: Flight,
    expires: NativeDeadline,
    routes: Vec<Route<L>>,
    requests: BTreeSet<SubscriptionId>,
    phase: Phase,
    /// The kind of error that failed this exchange, for the attempt's record.
    failure: Option<&'static str>,
    recovered: Option<Checkpoint>,
    intended: Option<Original>,
    received: u64,
    messages: u32,
    observation: Option<Observation>,
    deferred: Option<(usize, LinkStep)>,
    #[cfg(test)]
    next_observation_lane: Option<journal_worker::Reservation>,
}
impl<L> Drop for Exchange<L> {
    fn drop(&mut self) {
        if let Some((_, LinkStep::CreditedMessage(envelope))) = self.deferred.take() {
            envelope.into_credit().retire_incomplete();
        }
    }
}
/// Live evidence only; not serializable or cloneable. Owning the links keeps
/// them registered with the transport, so its stop and the host's network and
/// sleep signals still reach this proof. A signing proof is not judged by the
/// sockets themselves: nothing is read from a relay after the barrier. This is
/// NOT a backend signing permit.
pub(crate) struct Confirmation<L> {
    exchange: Exchange<L>,
}
impl Writer {
    pub(crate) fn for_owner(owner: &super::tally_supply::Owner) -> Result<Self, Error> {
        let mut writer = Self::new(owner.runtime(), owner.authority())?;
        writer.busy = owner.writer_busy.clone();
        Ok(writer)
    }
    fn new(runtime: Id, authority: Authority) -> Result<Self, Error> {
        if runtime == [0; 32] || !authority.is_current() {
            return Err(trace_failure(Error::Closed));
        }
        Ok(Self {
            runtime,
            authority,
            busy: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        })
    }
    pub(crate) fn begin<L: RelayLink>(
        &mut self,
        config: Config<'_>,
        ledger: &Ledger,
        links: Vec<L>,
        entropy: &mut impl Entropy,
    ) -> Result<Exchange<L>, Error> {
        let peer = matches!(config.mode, Mode::PeerInventory { .. });
        if !self.authority.is_current()
            || (!peer
                && self
                    .busy
                    .compare_exchange(
                        false,
                        true,
                        std::sync::atomic::Ordering::AcqRel,
                        std::sync::atomic::Ordering::Acquire,
                    )
                    .is_err())
        {
            return Err(trace_failure(Error::Closed));
        }
        let lease = Lease {
            runtime: self.runtime,
            authority: self.authority.clone(),
            busy: (!peer).then(|| self.busy.clone()),
        };
        config.policy.validate().map_err(|_| Error::Binding)?;
        let owner = config
            .policy
            .roster
            .get(config.owner as usize)
            .ok_or(Error::Binding)?;
        if links.len() != config.policy.relays.len() || ledger.tally_checkpoint_hold(owner.0)? {
            return Err(Error::Binding);
        }
        let reader = match config.mode {
            Mode::PeerInventory { reader } if reader != config.owner => reader,
            Mode::PeerInventory { .. } => return Err(Error::Binding),
            _ => config.owner,
        };
        let publisher = config
            .policy
            .roster
            .get(reader as usize)
            .ok_or(Error::Binding)?
            .1;
        let mut attempt = [0; 32];
        entropy.fill(&mut attempt).ok_or(Error::Entropy)?;
        if attempt == [0; 32] {
            return Err(Error::Entropy);
        }
        let expires =
            NativeDeadline::after(Duration::from_millis(u64::from(config.policy.timeout_ms)))
                .map_err(|_| Error::Closed)?;
        let mut routes = Vec::with_capacity(links.len());
        for (mut link, url) in links.into_iter().zip(&config.policy.relays) {
            let actual = link.authentication_url().ok_or(Error::Binding)?;
            if crate::socket::hub::EndpointKey::parse(actual).map_err(|_| Error::Binding)?
                != crate::socket::hub::EndpointKey::parse(url).map_err(|_| Error::Binding)?
            {
                return Err(Error::Binding);
            }
            link.set_identity(publisher)?;
            let authority = link.observation_authority().ok_or(Error::Closed)?;
            let class = link.evidence_class();
            routes.push(Route {
                link,
                authority,
                request: None,
                connection: evidence::ConnectionToken::new(),
                owner: evidence::OwnerToken::new(),
                class,
                evidence: None,
                early: VecDeque::new(),
                result: None,
                done: false,
                auth: None,
                awaiting_auth: false,
                auth_rounds: 0,
                permit: None,
                acknowledged: false,
            });
        }
        let flight = self.authority.child_until(expires);
        let mut exchange = Exchange {
            episode: Arc::new(()),
            writer: lease,
            config: OwnedConfig {
                policy: config.policy.clone(),
                stream: config.stream.clone(),
                owner: config.owner,
                window: config.window,
                mode: config.mode,
            },
            history: ledger.history_identity(),
            attempt,
            flight: Flight(flight),
            expires,
            routes,
            requests: BTreeSet::new(),
            phase: Phase::Recovery,
            failure: None,
            recovered: None,
            intended: None,
            received: 0,
            messages: 0,
            observation: None,
            deferred: None,
            #[cfg(test)]
            next_observation_lane: None,
        };
        exchange.live(ledger)?;
        for i in 0..exchange.routes.len() {
            exchange.request(i, entropy)?;
        }
        Ok(exchange)
    }
}
impl<L: RelayLink> Exchange<L> {
    pub(crate) fn reservation_episode(&self) -> Arc<()> {
        self.episode.clone()
    }
    /// Memory-only: receipts must not read SQLite while an append is pending.
    pub(crate) fn accepts_reservation(&self, episode: &Arc<()>) -> bool {
        Arc::ptr_eq(&self.episode, episode) && self.current()
    }
    pub(crate) fn recovered_signing(
        &self,
        ledger: &Ledger,
    ) -> Result<(Policy, u8, Checkpoint), Error> {
        self.live(ledger)?;
        if self.phase != Phase::Recovered || self.config.mode != Mode::ExistingResources {
            return Err(Error::Binding);
        }
        Ok((
            self.config.policy.clone(),
            self.config.owner,
            self.recovered.clone().ok_or(Error::Incomplete)?,
        ))
    }
    /// A fresh-supply write cannot repair known missing/regressed history by
    /// carrying old resources into a newly successful barrier. This is a
    /// conservative carry rule, not proof of the relay-retention premise.
    pub(crate) fn can_retain_supply(&self, ledger: &Ledger) -> Result<bool, Error> {
        self.live(ledger)?;
        if self.phase != Phase::Recovered || self.config.mode != Mode::FreshSupply {
            return Err(Error::Binding);
        }
        self.recovery_covers_local_floor(ledger)
    }
    fn recovery_covers_local_floor(&self, ledger: &Ledger) -> Result<bool, Error> {
        if self.routes.iter().any(|r| r.result.is_none()) {
            return Ok(false);
        }
        let slot = ledger.tally_checkpoint_slot(self.scope()?)?;
        let Some(confirmed) = slot.confirmed else {
            return Ok(true);
        };
        let floor = confirmed.checkpoint().map_err(|_| Error::Binding)?.sequence;
        Ok(self
            .routes
            .iter()
            .any(|r| r.result.as_ref().is_some_and(|c| c.sequence >= floor)))
    }
    /// This attempt's own authority is gone for good: its deadline has passed,
    /// it failed, or its writer, flight or a required relay observation was
    /// revoked. None of these comes back, so it can do no more work.
    pub(crate) fn lost_authority(&self) -> bool {
        !self.current()
    }
    pub(crate) fn attempt(&self) -> Id {
        self.attempt
    }
    /// Whether this asynchronous read may take another queued item from route `i`;
    /// the first item of every route is taken as before. Only from an asynchronous link (a
    /// synchronous one may block on a frame); only while the exchange is current
    /// (deadline, writer, flight, every route's socket and owner), which is what
    /// `live` checks at the start of every step; and only while the route still
    /// owes its part of the phase: its end of results or, while publishing, the
    /// acknowledgement of a publication it has already been admitted to send. A
    /// route that has finished its part, or holds no armed permit yet, takes one
    /// item per step as before, so no end-of-step transition or permit arming
    /// falls between two items of a draining route. Taking several items in one
    /// step is a re-timing of what several steps would take: every item meets a
    /// route state, phase and checks it could meet one step at a time.
    fn drains(&self, i: usize) -> bool {
        let route = &self.routes[i];
        let owes = if self.phase == Phase::Publishing {
            route.permit.is_some() && !route.acknowledged
        } else {
            !route.done
        };
        // With a single other seat, there is no competing peer read to service.
        // Consume queued neutral frames and write notices on that same read. An
        // original still returns its storage job immediately, even with EOSE queued.
        // Larger rosters keep their existing interleaving across eligible peers.
        // Fresh-supply publication retains its separate pacing under storage
        // pressure (see tally_optional_refresh_pressure_preserves_original_handoff_both_schemes).
        let readable = self.config.mode == Mode::ExistingResources
            || (self.phase == Phase::Recovery
                && self.config.policy.roster.len() == 2
                && matches!(self.config.mode, Mode::PeerInventory { .. }));
        owes && readable && route.link.asynchronous() && self.current()
    }
    /// Where this exchange has got to, for the attempt's own record
    /// (`TallyAttemptRecord`). A measurement; nothing decides by it.
    pub(crate) fn step_name(&self) -> &'static str {
        match self.phase {
            Phase::Recovery => "asking",
            Phase::Recovered => "answered",
            Phase::Persisting => "saving_record",
            Phase::Publishing => "publishing",
            Phase::Readback => "reading_back",
            Phase::Confirmed => "confirmed",
            Phase::RecordingConfirmation => "recording",
            Phase::Failed => "failed",
        }
    }
    /// The kind of error that failed it, if one did. For the attempt's record.
    pub(crate) fn failure(&self) -> Option<&'static str> {
        self.failure
    }
    /// The first reason `current` is false, in its own order; `None` while it
    /// is true. For the attempt's record only.
    pub(crate) fn why_lost(&self) -> Option<&'static str> {
        if self.current() {
            return None;
        }
        let past_barrier = self.past_barrier();
        Some(if self.phase == Phase::Failed {
            "exchange_failed"
        } else if !self.writer.authority.is_current() {
            "writer_ended"
        } else if !self.flight.0.is_current() {
            "flight_ended"
        } else if self.expires.remaining().is_err() {
            "deadline"
        } else if self.routes.iter().any(|r| !r.authority.host_current()) {
            "host_signal"
        } else if !past_barrier && self.routes.iter().any(|r| !r.authority.is_current()) {
            "relay_connection"
        } else if self.routes.iter().any(|r| !r.connection.is_current()) {
            "connection_ended"
        } else {
            "owner_ended"
        })
    }
    pub(crate) fn runtime(&self) -> Id {
        self.writer.runtime
    }
    fn publisher(&self) -> Result<XOnlyPublicKey, Error> {
        let reader = match self.config.mode {
            Mode::PeerInventory { reader } => reader,
            _ => self.config.owner,
        };
        XOnlyPublicKey::from_slice(&self.config.policy.roster[reader as usize].1)
            .map_err(|_| Error::Binding)
    }
    fn scope(&self) -> Result<(Id, Id), Error> {
        Ok((
            self.config.policy.id().map_err(|_| Error::Binding)?,
            self.config.policy.roster[self.config.owner as usize].0,
        ))
    }
    /// A signing attempt that every relay has returned the reservation to. From
    /// here it reads nothing more from a relay, so a relay's socket can tell it
    /// nothing and is no longer evidence for or against it.
    fn past_barrier(&self) -> bool {
        self.config.mode == Mode::ExistingResources
            && matches!(self.phase, Phase::Confirmed | Phase::RecordingConfirmation)
    }
    fn current(&self) -> bool {
        let past_barrier = self.past_barrier();
        self.phase != Phase::Failed
            && self.writer.authority.is_current()
            && self.flight.0.is_current()
            && self.expires.remaining().is_ok()
            && self.routes.iter().all(|r| {
                // Until the barrier every relay's socket and input must stay
                // whole. After it only what the host and the owner say counts:
                // a network or sleep signal, a transport stop, the owner's end.
                (if past_barrier {
                    r.authority.host_current()
                } else {
                    r.authority.is_current()
                }) && r.connection.is_current()
                    && r.owner.is_current()
            })
    }
    fn live(&self, ledger: &Ledger) -> Result<(), Error> {
        if !self.current()
            || ledger.history_identity() != self.history
            || ledger.tally_checkpoint_hold(self.scope()?.1)?
        {
            return Err(trace_failure(Error::Closed));
        }
        Ok(())
    }
    fn poison<T>(&mut self, result: Result<T, Error>) -> Result<T, Error> {
        if let Err(error) = &result {
            self.failure.get_or_insert(match error {
                Error::Binding => "binding",
                Error::Closed => "closed",
                Error::Incomplete => "incomplete",
                Error::Authentication => "authentication",
                Error::Refused => "refused",
                Error::Capacity => "capacity",
                Error::Entropy => "entropy",
                Error::Transport(_) => "transport",
                Error::Storage(_) => "storage",
            });
        }
        if result.is_err() {
            self.observation = None;
            if let Some((_, LinkStep::CreditedMessage(envelope))) = self.deferred.take() {
                envelope.into_credit().retire_incomplete();
            }
            self.phase = Phase::Failed;
            self.flight.0.revoke();
            for route in &self.routes {
                route.owner.revoke();
            }
        }
        result
    }
    fn request(&mut self, i: usize, entropy: &mut impl Entropy) -> Result<(), Error> {
        if !self.current() {
            return Err(trace_failure(Error::Closed));
        }
        let mut random = [0; 16];
        entropy.fill(&mut random).ok_or(Error::Entropy)?;
        let id = SubscriptionId::from_random(random);
        if self.requests.len() >= 64 || !self.requests.insert(id) {
            return Err(Error::Entropy);
        }
        let filter = CheckpointSlot::new(&self.config.policy, self.config.owner, self.publisher()?)
            .map_err(|_| Error::Binding)?
            .current_filter()
            .to_string();
        let route = &mut self.routes[i];
        let bytes = grammar::build_req(id, &filter);
        let key = evidence::RequestKey::new(
            route.connection.clone(),
            route.owner.clone(),
            request_identity(id),
            request_digest(&bytes),
            evidence::Purpose::Interactive,
        );
        let (observation, ticket) = evidence::SendEvidence::new(key, route.class);
        route.link.request_tracked(
            &bytes,
            // Exact one-result slot reads bootstrap supply and gate active
            // signing/discovery. Use the existing bounded interactive share;
            // background multi-page recovery keeps its fair scheduling share.
            RequestPurpose::Interactive,
            Deadline::from_bound(self.expires),
            ticket,
        )?;
        #[cfg(any(any(test, feature = "test-support"), debug_assertions))]
        if std::env::var_os("MDK_TALLY_TRACE").is_some() {
            eprintln!(
                "Tally request owner={} mode={:?} phase={:?} id={id:?} remaining_ms={}",
                self.config.owner,
                self.config.mode,
                self.phase,
                self.expires.remaining().unwrap_or_default().as_millis()
            );
        }
        route.request = Some(id);
        route.evidence = Some(observation);
        route.result = None;
        route.done = false;
        Ok(())
    }
    fn close_request(&mut self, i: usize) -> Result<(), Error> {
        if let Some(id) = self.routes[i].request.take() {
            if let Some(evidence) = &self.routes[i].evidence {
                evidence.retire();
            }
            self.routes[i].link.send(
                &grammar::build_close(id),
                Deadline::from_bound(self.expires),
            )?;
        }
        Ok(())
    }
    /// Synchronous adapters may wait for a fragmented WebSocket message. Only
    /// nonblocking adapters may use the host's independent public-read poll.
    pub(crate) fn asynchronous(&self) -> bool {
        self.routes.iter().all(|route| route.link.asynchronous())
    }

    /// Only transport/received-checkpoint work, before the caller's next
    /// allocation or private-confirmation step. Never resumes a failed read.
    pub(crate) fn public_read_pending(&self) -> bool {
        self.asynchronous()
            && matches!(
                self.phase,
                Phase::Recovery | Phase::Persisting | Phase::Publishing | Phase::Readback
            )
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn test_read_state(&self) -> (Id, NativeDeadline, &'static str, bool) {
        let phase = match self.phase {
            Phase::Recovery => "recovery",
            Phase::Recovered => "recovered",
            Phase::Persisting => "persisting",
            Phase::Publishing => "publishing",
            Phase::Readback => "readback",
            Phase::Confirmed => "confirmed",
            Phase::RecordingConfirmation => "recording",
            Phase::Failed => "failed",
        };
        (self.attempt, self.expires, phase, self.current())
    }

    #[cfg(test)]
    pub(crate) fn test_expire_read(&mut self) {
        self.expires = NativeDeadline::expired();
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn test_request_flushed(&self) -> bool {
        self.routes
            .iter()
            .all(|route| route.evidence.as_ref().is_some_and(|e| e.locally_flushed()))
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn test_reply_queued(&mut self) -> bool {
        self.routes.iter_mut().all(|route| {
            if route.evidence.as_ref().is_none_or(|e| !e.locally_flushed()) {
                return false;
            }
            let Some(prefix) = route.link.capture_observation_prefix() else {
                return false;
            };
            let queued = !route.link.observation_prefix_drained(prefix);
            route.link.release_observation_prefix(prefix);
            queued
        })
    }

    /// One bounded turn; no waiting loop and no implicit deadline renewal.
    pub(crate) fn step_owned(
        &mut self,
        ledger: &mut Ledger,
        signer: &(impl StreamSigner + ?Sized),
        now: u64,
        entropy: &mut impl Entropy,
    ) -> Result<Turn, Error> {
        let result = self.advance(ledger, signer, now, entropy);
        #[cfg(any(any(test, feature = "test-support"), debug_assertions))]
        if result.is_err() && std::env::var_os("MDK_TALLY_TRACE").is_some() {
            eprintln!(
                "Tally exchange mode={:?} phase={:?} expired={} writer={} flight={} hold={:?} routes={:?}",
                self.config.mode,
                self.phase,
                self.expires.remaining().is_err(),
                self.writer.authority.is_current(),
                self.flight.0.is_current(),
                self.scope().ok().map(|s| ledger.tally_checkpoint_hold(s.1)),
                self.routes
                    .iter()
                    .map(|r| (
                        r.authority.is_current(),
                        r.connection.is_current(),
                        r.owner.is_current(),
                        r.evidence.as_ref().is_some_and(|e| e.locally_flushed()),
                        r.done,
                        r.result.is_some()
                    ))
                    .collect::<Vec<_>>()
            );
        }
        self.poison(result)
    }
    fn advance(
        &mut self,
        ledger: &mut Ledger,
        signer: &(impl StreamSigner + ?Sized),
        now: u64,
        entropy: &mut impl Entropy,
    ) -> Result<Turn, Error> {
        self.live(ledger)?;
        if signer.public() != self.publisher()? {
            return Err(Error::Binding);
        }
        if self.phase == Phase::RecordingConfirmation || self.past_barrier() {
            // The original Member drains the owned write before this turn.
            // Durable receipt checks still precede constructing a live proof.
            // A signing attempt waiting for that write's worker has every
            // relay's answer already. It polls no relay again: a late frame
            // could only end an attempt that the barrier has authorised.
            return Ok(Turn::Progress(Progress::Confirmed));
        }
        if self.phase == Phase::Persisting {
            // The owning Member delivers the exact storage receipt before
            // reentering this turn. No send/ACK permission exists before then.
            self.resume_publication(ledger)?;
            return Ok(Turn::Progress(Progress::Waiting));
        }
        let first = if self.observation.is_some() {
            match self.resume_observation(ledger)? {
                Some(route)
                    if route + 1 == self.routes.len()
                        && matches!(self.config.mode, Mode::PeerInventory { .. })
                        && self.asynchronous() =>
                {
                    // The last saved peer receipt otherwise leaves an empty
                    // pass before the already queued EOSEs. Resume the same
                    // bounded read without waiting or renewing its deadline.
                    0
                }
                Some(route) => route + 1,
                None => return Ok(Turn::Progress(Progress::Waiting)),
            }
        } else {
            self.deferred.as_ref().map(|(route, _)| *route).unwrap_or(0)
        };
        'routes: for i in first..self.routes.len() {
            // Each route gets one step, which takes what has arrived for it: after
            // its first item it keeps taking items only while they change nothing
            // on the route and the route still owes its part (`drains`).
            for taken in 0..DRAIN_PER_ROUTE {
                if taken > 0 && !self.drains(i) {
                    break;
                }
                // Synchronous links get only a short poll; all work retains the
                // original transaction deadline. Shared links never block.
                let until = self.expires.intersect(
                    NativeDeadline::after(Duration::from_millis(1))
                        .unwrap_or_else(|_| NativeDeadline::expired()),
                );
                let message_until = self.expires.intersect(
                    NativeDeadline::after(Duration::from_secs(5))
                        .unwrap_or_else(|_| NativeDeadline::expired()),
                );
                let ready = self.routes[i].early.front().is_some_and(|item| {
                    self.routes[i]
                        .response_evidence(item)
                        .is_none_or(|e| e.response(e.key()).is_ok())
                });
                let item = if let Some((_, deferred)) = self.deferred.take() {
                    deferred
                } else if ready && !self.routes[i].early.is_empty() {
                    self.routes[i].early.pop_front().ok_or(Error::Incomplete)?
                } else {
                    self.routes[i].link.observation_step(
                        Deadline::from_bound(until),
                        Deadline::from_bound(message_until),
                    )?
                };
                // A real response can beat the local write-completion notification.
                // Keep its credit and bounded bytes until that notification arrives;
                // neither response contents nor mere queueing proves a request flush.
                let raw = match &item {
                    LinkStep::Message(raw) => Some(raw.as_slice()),
                    LinkStep::CreditedMessage(e) => Some(e.as_bytes()),
                    _ => None,
                };
                let early = self.routes[i]
                    .response_evidence(&item)
                    .is_some_and(|e| e.response(e.key()) == Err(evidence::Error::AwaitingFlush))
                    && self.routes[i].link.control_pending();
                if early {
                    if self.routes[i].early.len() >= 2
                        || raw
                            .is_some_and(|r| r.len() > crate::socket::event::MAX_EVENT_BYTES + 1024)
                    {
                        return Err(Error::Capacity);
                    }
                    self.routes[i].early.push_back(item);
                    // As before: an early reply ends this route's part of the step.
                    continue 'routes;
                }
                // Admission precedes authentication and durable preparation. When
                // workers are full, retain the raw credited reply without charging
                // it as another observation on the next turn.
                let checkpoint = !matches!(self.config.mode, Mode::PeerInventory { .. })
                    && raw.is_some_and(|bytes| matches!(grammar::parse(bytes),
                        Ok(RelayMessage::Event { subscription, .. }) if self.routes[i].request == Some(subscription)));
                let lane = if checkpoint {
                    #[cfg(test)]
                    let reserved = self.next_observation_lane.take();
                    #[cfg(not(test))]
                    let reserved = None;
                    match reserved.map_or_else(journal_worker::Reservation::new, Ok) {
                        Ok(lane) => Some(lane),
                        Err(LedgerError::Capacity) => {
                            self.deferred = Some((i, item));
                            return Ok(Turn::Progress(Progress::Waiting));
                        }
                        Err(error) => {
                            if let LinkStep::CreditedMessage(envelope) = item {
                                envelope.into_credit().retire_incomplete();
                            }
                            return Err(error.into());
                        }
                    }
                } else {
                    None
                };
                let more = match item {
                    LinkStep::Message(bytes) => {
                        match self.message(i, &bytes, ledger, signer, now, entropy, lane)? {
                            Took::Original(prepared) => {
                                let (observation, turn) = prepared.dispatch(None);
                                self.observation = Some(observation);
                                return Ok(turn);
                            }
                            took => matches!(took, Took::Nothing),
                        }
                    }
                    LinkStep::CreditedMessage(envelope) => {
                        let result = self.message(
                            i,
                            envelope.as_bytes(),
                            ledger,
                            signer,
                            now,
                            entropy,
                            lane,
                        );
                        let credit = envelope.into_credit();
                        match result {
                            Ok(Took::Original(prepared)) => {
                                let (observation, turn) = prepared.dispatch(Some(credit));
                                self.observation = Some(observation);
                                return Ok(turn);
                            }
                            Ok(took) => {
                                credit.committed();
                                matches!(took, Took::Nothing)
                            }
                            Err(error) => {
                                credit.retire_incomplete();
                                return Err(error);
                            }
                        }
                    }
                    LinkStep::Lagged => return Err(trace_failure(Error::Incomplete)),
                    LinkStep::Retired(id) if self.routes[i].request == Some(id) => {
                        // Scheduler preemption is not history completion or loss of
                        // this connection. Re-read the entire slot under a new ID,
                        // retaining the original flight, deadline and request cap.
                        // Observed heads remain durable negative evidence, but no
                        // partial response can satisfy the replacement request.
                        if !self.routes[i].early.is_empty() {
                            return Err(trace_failure(Error::Incomplete));
                        }
                        self.close_request(i)?;
                        self.request(i, entropy)?;
                        false
                    }
                    // A write notice, or the retirement of an earlier request.
                    LinkStep::Written(..) | LinkStep::Retired(_) => true,
                    LinkStep::Quiet => false,
                };
                // Retried after every item, as before. A route that has to
                // authenticate stops for this step: a proof sent now is answered later.
                let authenticating = self.routes[i]
                    .auth
                    .as_ref()
                    .is_some_and(|a| a.proof.is_none());
                if authenticating {
                    self.authenticate(i, signer, now, entropy)?;
                }
                if !more || authenticating {
                    break;
                }
            }
        }
        self.live(ledger)?;
        if self.phase == Phase::Recovery && self.routes.iter().all(|r| r.done) {
            if self.config.mode == Mode::ExistingResources
                && !self.recovery_covers_local_floor(ledger)?
            {
                return Err(trace_failure(Error::Incomplete));
            }
            if matches!(self.config.mode, Mode::PeerInventory { .. }) {
                self.recovered = self
                    .routes
                    .iter()
                    .filter_map(|r| r.result.as_ref())
                    .max_by_key(|c| c.sequence)
                    .cloned();
            } else {
                self.recovered = ledger
                    .tally_checkpoint_slot(self.scope()?)?
                    .latest()
                    .map_err(|_| Error::Binding)?
                    .map(|h| h.checkpoint())
                    .transpose()
                    .map_err(|_| Error::Binding)?;
            }
            self.phase = Phase::Recovered;
        }
        if self.phase == Phase::Publishing {
            // Drain already admitted writes and negative evidence before offering
            // an unsent route another chance at the same physical writer.
            if self.routes.iter().any(|r| r.permit.is_none()) {
                self.resume_publication(ledger)?;
            }
            if self.routes.iter().all(|r| r.acknowledged) {
                self.phase = Phase::Readback;
                for i in 0..self.routes.len() {
                    self.request(i, entropy)?;
                }
            }
        }
        if self.phase == Phase::Readback && self.routes.iter().all(|r| r.done) {
            if self.routes.iter().any(|r| r.result.is_none()) {
                return Err(trace_failure(Error::Incomplete));
            }
            self.phase = Phase::Confirmed;
        }
        Ok(Turn::Progress(match self.phase {
            Phase::Recovered => Progress::Recovered,
            Phase::Confirmed => Progress::Confirmed,
            _ => Progress::Waiting,
        }))
    }
    #[expect(
        clippy::too_many_arguments,
        reason = "Process a message under the original route, ledger, signer, time, entropy and reserved lane."
    )]
    fn message(
        &mut self,
        i: usize,
        raw: &[u8],
        ledger: &mut Ledger,
        signer: &(impl StreamSigner + ?Sized),
        now: u64,
        entropy: &mut impl Entropy,
        lane: Option<journal_worker::Reservation>,
    ) -> Result<Took, Error> {
        self.received = self
            .received
            .checked_add(raw.len() as u64)
            .ok_or(Error::Capacity)?;
        self.messages = self.messages.checked_add(1).ok_or(Error::Capacity)?;
        if self.received > self.config.policy.max_bytes
            || self.messages > self.config.policy.max_events
        {
            return Err(Error::Capacity);
        }
        let message = grammar::parse(raw).map_err(|_| Error::Incomplete)?;
        #[cfg(any(any(test, feature = "test-support"), debug_assertions))]
        if std::env::var_os("MDK_TALLY_TRACE").is_some() {
            if let RelayMessage::Eose(end) = &message {
                eprintln!(
                    "Tally processed EOSE owner={} id={:?} expected={:?} remaining_ms={}",
                    self.config.owner,
                    end.subscription,
                    self.routes[i].request,
                    self.expires.remaining().unwrap_or_default().as_millis()
                );
            }
            // Name the relay and its exact words whenever it turns this
            // attempt away; diagnostics only, never an admission input.
            let refusal = match &message {
                RelayMessage::Ok { accepted, .. } => !accepted,
                RelayMessage::Closed(_) | RelayMessage::ClosedAuthRequired(_) => true,
                _ => false,
            };
            if refusal {
                eprintln!(
                    "Tally exchange relay refusal owner={} mode={:?} phase={:?} route={i} relay={} message={}",
                    self.config.owner,
                    self.config.mode,
                    self.phase,
                    self.config.policy.relays.get(i).map_or("?", String::as_str),
                    String::from_utf8_lossy(&raw[..raw.len().min(400)])
                );
            }
        }
        match message {
            RelayMessage::Auth(challenge) => {
                if !matches!(self.phase, Phase::Recovery | Phase::Readback) {
                    return Err(Error::Authentication);
                }
                self.close_request(i)?;
                let route = &mut self.routes[i];
                route.auth_rounds += 1;
                if route.auth_rounds > 2 {
                    return Err(Error::Authentication);
                }
                route.done = false;
                route.result = None;
                route.awaiting_auth = true;
                route.auth = Some(Authentication {
                    challenge,
                    proof: None,
                    evidence: None,
                });
                self.authenticate(i, signer, now, entropy)?;
            }
            RelayMessage::Event {
                subscription,
                event,
            } if self.routes[i].request == Some(subscription) => {
                let route = &self.routes[i];
                if route
                    .evidence
                    .as_ref()
                    .is_none_or(|e| e.response(e.key()).is_err())
                    || route.done
                    || route.awaiting_auth
                    || route.result.is_some()
                {
                    return Err(trace_failure(Error::Incomplete));
                }
                let original = tally::open_original(
                    &event,
                    &self.config.stream,
                    &self.config.policy,
                    self.config.owner,
                    self.publisher()?,
                    self.config.window,
                )
                .map_err(|_| Error::Binding)?;
                // Persist authenticated contradictions even when readback fails.
                return if let Mode::PeerInventory { reader } = self.config.mode {
                    self.prepare_peer(i, reader, original).map(Took::Original)
                } else {
                    self.prepare_observation(i, original, ledger, lane.ok_or(Error::Capacity)?)
                        .map(Took::Original)
                };
            }
            RelayMessage::Eose(end) if self.routes[i].request == Some(end.subscription) => {
                let route = &self.routes[i];
                if route
                    .evidence
                    .as_ref()
                    .is_none_or(|e| e.response(e.key()).is_err())
                    || route.done
                    || route.awaiting_auth
                    || end.auth
                    || (end.more && route.result.is_none())
                {
                    return Err(trace_failure(Error::Incomplete));
                }
                // limit=1 asks for the current slot, not all historical events.
                // `more` with a returned head merely describes older matches.
                self.close_request(i)?;
                self.routes[i].done = true;
            }
            RelayMessage::ClosedAuthRequired(id) if self.routes[i].request == Some(id) => {
                self.routes[i].link.authentication_required();
                self.close_request(i)?;
                self.routes[i].awaiting_auth = true;
                self.routes[i].done = false;
                self.routes[i].result = None;
            }
            RelayMessage::Closed(id) if self.routes[i].request == Some(id) => {
                return Err(Error::Refused)
            }
            RelayMessage::Ok {
                event_id, accepted, ..
            } => {
                if self.routes[i]
                    .auth
                    .as_ref()
                    .is_some_and(|a| a.proof == Some(event_id))
                {
                    if !accepted
                        || self.routes[i]
                            .auth
                            .as_ref()
                            .and_then(|a| a.evidence.as_ref())
                            .is_none_or(|e| e.response(e.key()).is_err())
                    {
                        return Err(Error::Authentication);
                    }
                    self.routes[i].auth = None;
                    self.routes[i].awaiting_auth = false;
                    self.request(i, entropy)?;
                } else if self.phase == Phase::Publishing
                    && self.intended.as_ref().is_some_and(|c| c.id() == event_id)
                {
                    if !accepted {
                        return Err(Error::Refused);
                    }
                    if self.routes[i]
                        .permit
                        .as_ref()
                        .is_none_or(|p| p.first_started_at().is_none())
                    {
                        return Err(trace_failure(Error::Incomplete));
                    }
                    self.routes[i].acknowledged = true;
                } else {
                    // An answer about another event changes nothing on this route.
                    return Ok(Took::Nothing);
                }
            }
            RelayMessage::Notice => return Ok(Took::Nothing),
            // Unrelated or closed subscriptions never satisfy this gate.
            _ => return Ok(Took::Foreign),
        }
        Ok(Took::Changed)
    }
    fn authenticate(
        &mut self,
        i: usize,
        signer: &(impl StreamSigner + ?Sized),
        now: u64,
        entropy: &mut impl Entropy,
    ) -> Result<(), Error> {
        let Some(auth) = &self.routes[i].auth else {
            return Ok(());
        };
        let challenge = auth.challenge.clone();
        let request = match self.routes[i].link.authentication_request(&challenge)? {
            AuthRequest::NeedsEntropy => {
                let mut job = [0; 16];
                entropy.fill(&mut job).ok_or(Error::Entropy)?;
                AuthRequest::Proof(job)
            }
            request => request,
        };
        match request {
            AuthRequest::Accepted => {
                self.routes[i].auth = None;
                self.routes[i].awaiting_auth = false;
                self.request(i, entropy)?;
            }
            AuthRequest::Pending => {}
            AuthRequest::Refused | AuthRequest::NeedsEntropy => return Err(Error::Authentication),
            AuthRequest::Proof(job) => {
                let proof = build_auth_event_for_job(
                    signer,
                    self.routes[i]
                        .link
                        .authentication_url()
                        .ok_or(Error::Binding)?,
                    &challenge,
                    now,
                    job,
                )
                .map_err(|_| Error::Authentication)?;
                let route = &mut self.routes[i];
                let bytes = grammar::build_auth(&proof.event);
                let key = evidence::RequestKey::new(
                    route.connection.clone(),
                    route.owner.clone(),
                    evidence::RequestId::Authentication(proof.id),
                    request_digest(&bytes),
                    evidence::Purpose::Authentication,
                );
                let (observation, ticket) = evidence::SendEvidence::new(key, route.class);
                route.link.authentication_tracked(
                    &bytes,
                    Deadline::from_bound(self.expires),
                    ticket,
                )?;
                self.routes[i].auth = Some(Authentication {
                    challenge,
                    proof: Some(proof.id),
                    evidence: Some(observation),
                });
            }
        }
        Ok(())
    }
    /// Prepare exact storage bytes. The caller must reserve its worker before
    /// this consumes the journal position, and retain the completion after stop.
    pub(crate) fn start_publish(
        &mut self,
        ledger: &mut Ledger,
        original: Original,
    ) -> Result<CheckpointWrite, Error> {
        let result = (|| {
            self.validate_publication(ledger, &original)?;
            let write = ledger.prepare_checkpoint_write(&original, true)?;
            self.phase = Phase::Persisting;
            self.intended = Some(original);
            Ok(write)
        })();
        self.poison(result)
    }

    /// Existing deterministic fixtures may synchronously drive the same owned
    /// effect. Production Members retain it in their completion-only lane.
    #[cfg(test)]
    pub(crate) fn publish(&mut self, ledger: &mut Ledger, original: Original) -> Result<(), Error> {
        let result = (|| {
            self.start_publish(ledger, original)?
                .write()
                .complete(ledger)?;
            self.resume_publication(ledger)
        })();
        self.poison(result)
    }

    fn validate_publication(&self, ledger: &Ledger, original: &Original) -> Result<(), Error> {
        self.live(ledger)?;
        if matches!(self.config.mode, Mode::PeerInventory { .. }) {
            return Err(Error::Binding);
        }
        tally::open_original(
            original.event(),
            &self.config.stream,
            &self.config.policy,
            self.config.owner,
            self.publisher()?,
            self.config.window,
        )
        .map_err(|_| Error::Binding)?;
        let c = original.checkpoint();
        c.validate_for(&self.config.policy, self.config.owner)
            .map_err(|_| Error::Binding)?;
        if self.phase != Phase::Recovered
            || c.attempt != self.attempt
            || c.runtime != self.writer.runtime
            || (self.config.mode == Mode::FreshSupply && !c.delta.is_empty())
        {
            return Err(Error::Binding);
        }
        if self.config.mode == Mode::FreshSupply
            && !self.can_retain_supply(ledger)?
            && self.recovered.as_ref().is_some_and(|old| {
                old.windows
                    .iter()
                    .any(|w| c.windows.iter().any(|next| next.header == w.header))
            })
        {
            return Err(trace_failure(Error::Incomplete));
        }
        let slot = ledger.tally_checkpoint_slot(self.scope()?)?;
        let latest = slot
            .latest()
            .map_err(|_| Error::Binding)?
            .map(|h| h.checkpoint())
            .transpose()
            .map_err(|_| Error::Binding)?;
        if latest != self.recovered {
            return Err(Error::Binding);
        }
        let (sequence, previous, timestamp) = match &latest {
            Some(head) => (
                head.sequence.checked_add(1).ok_or(Error::Capacity)?,
                head.digest().map_err(|_| Error::Binding)?,
                head.timestamp.checked_add(1).ok_or(Error::Capacity)?,
            ),
            None => (1, [0; 32], 0),
        };
        if c.sequence != sequence || c.previous != previous || c.timestamp < timestamp {
            return Err(Error::Binding);
        }
        Ok(())
    }

    fn resume_publication(&mut self, ledger: &Ledger) -> Result<(), Error> {
        if !matches!(self.phase, Phase::Persisting | Phase::Publishing) {
            return Err(Error::Binding);
        }
        self.live(ledger)?;
        let original = self.intended.as_ref().ok_or(Error::Binding)?;
        let slot = ledger.tally_checkpoint_slot(self.scope()?)?;
        let head = slot.prepared.as_ref().ok_or(Error::Incomplete)?;
        if slot.conflict.is_some()
            || head.event() != original.id()
            || head.checkpoint().map_err(|_| Error::Binding)? != *original.checkpoint()
            || slot
                .latest()
                .map_err(|_| Error::Binding)?
                .is_none_or(|h| h.event() != original.id())
        {
            return Err(Error::Binding);
        }
        self.live(ledger)?;
        // Fresh attempt IDs bind ACKs to this exact newly prepared event. Saved
        // events cannot be rearmed by this API after opening a new exchange.
        self.phase = Phase::Publishing;
        for (index, route) in self.routes.iter_mut().enumerate() {
            // Once a permit was submitted, its result is authoritative. Never
            // replace it, including an unstarted, expired or ambiguous write.
            if route.permit.is_some() {
                continue;
            }
            let Some(permit) = route.link.offer_write_permit(
                original.id(),
                self.attempt,
                self.flight.0.clone(),
                WriteClass::DurableOriginal,
                self.expires,
            ) else {
                // A shared writer may be occupied or its offer lock busy.
                // No write has been admitted on this route. Yield with the
                // original event, flight and deadline; live() still fences
                // every later turn against expiry and revoked authorities.
                #[cfg(any(any(test, feature = "test-support"), debug_assertions))]
                if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                    eprintln!(
                        "Tally publication admission deferred: owner={} route={index}",
                        self.config.owner
                    );
                }
                #[cfg(not(any(any(test, feature = "test-support"), debug_assertions)))]
                let _ = index;
                continue;
            };
            if !permit.arm() {
                return Err(trace_failure(Error::Closed));
            }
            route.permit = Some(permit.clone());
            route.link.publish_authorized(
                original.event(),
                permit,
                Deadline::from_bound(self.expires),
            )?;
        }
        self.live(ledger)
    }
}
impl<L: RelayLink> Exchange<L> {
    pub(crate) fn needs_confirmation_write(&self) -> bool {
        self.phase == Phase::Confirmed
    }

    /// Reserve worker capacity before calling. This retains the original
    /// exchange and deadline but produces only an owned journal effect.
    pub(crate) fn start_confirmation(
        &mut self,
        ledger: &mut Ledger,
    ) -> Result<CheckpointWrite, Error> {
        let result = (|| {
            self.live(ledger)?;
            if self.phase != Phase::Confirmed {
                return Err(trace_failure(Error::Incomplete));
            }
            let event = self.intended.as_ref().ok_or(Error::Binding)?.id();
            let write = ledger.prepare_checkpoint_confirmation(self.scope()?, event)?;
            self.phase = Phase::RecordingConfirmation;
            Ok(write)
        })();
        self.poison(result)
    }

    pub(crate) fn finish_recorded(mut self, ledger: &Ledger) -> Result<Confirmation<L>, Error> {
        self.live(ledger)?;
        if self.phase != Phase::RecordingConfirmation {
            return Err(trace_failure(Error::Incomplete));
        }
        // The exact current-slot/hold/history check cannot promote a pending,
        // failed, foreign or merely prepared receipt into signing authority.
        self.phase = Phase::Confirmed;
        let proof = Confirmation { exchange: self };
        proof.check(ledger)?;
        Ok(proof)
    }

    #[cfg(test)]
    pub(crate) fn finish(mut self, ledger: &mut Ledger) -> Result<Confirmation<L>, Error> {
        if self.needs_confirmation_write() {
            self.start_confirmation(ledger)?.write().complete(ledger)?;
        }
        self.finish_recorded(ledger)
    }
}
impl<L: RelayLink> Confirmation<L> {
    /// For the attempt's record only (`Exchange::why_lost`).
    pub(crate) fn why_lost(&self) -> Option<&'static str> {
        self.exchange.why_lost()
    }
    /// For the attempt's record only (`Exchange::failure`).
    pub(crate) fn failure(&self) -> Option<&'static str> {
        self.exchange.failure()
    }
    /// Scheduling metadata only. The ledger/history/scope and private-entry
    /// checks remain mandatory; a live clock/owner cannot replace those facts.
    pub(crate) fn locally_live(&self) -> bool {
        let live = self.exchange.phase == Phase::Confirmed && self.exchange.current();
        #[cfg(debug_assertions)]
        if !live && std::env::var_os("MDK_TALLY_TRACE").is_some() {
            let e = &self.exchange;
            eprintln!("Tally confirmation priority lost: confirmed={} writer={} flight={} unexpired={} remaining_ms={} overdue_ms={} route_socket={} route_host={} connection={} owner={}",
                e.phase == Phase::Confirmed, e.writer.authority.is_current(),
                e.flight.0.is_current(), e.expires.remaining().is_ok(),
                e.expires.remaining().unwrap_or_default().as_millis(),
                e.expires.expires_at().elapsed().unwrap_or_default().as_millis(),
                e.routes.iter().all(|r| r.authority.is_current()),
                e.routes.iter().all(|r| r.authority.host_current()),
                e.routes.iter().all(|r| r.connection.is_current()),
                e.routes.iter().all(|r| r.owner.is_current()));
        }
        live
    }

    #[cfg(test)]
    pub(crate) fn test_expire(&mut self) {
        self.exchange.test_expire_read();
    }

    pub(crate) fn event(&self, ledger: &Ledger) -> Result<Id, Error> {
        self.check(ledger)?;
        Ok(self.exchange.intended.as_ref().ok_or(Error::Binding)?.id())
    }
    pub(crate) fn with_private_entry<T>(&self, action: impl FnOnce() -> T) -> Option<T> {
        Authority::with_current(
            &[&self.exchange.writer.authority, &self.exchange.flight.0],
            || {
                if self.exchange.phase != Phase::Confirmed || !self.exchange.current() {
                    return None;
                }
                Some(action())
            },
        )
        .flatten()
    }

    pub(crate) fn check(&self, ledger: &Ledger) -> Result<&Checkpoint, Error> {
        let read = ledger.checkpoint_read(self.exchange.scope()?)?;
        self.check_read(read.current(ledger)?)
    }

    /// The caller validates this owned read against its current store revision
    /// in the same owner turn. Durable confirmation never replaces these live
    /// exchange, history and scope checks.
    pub(crate) fn check_read(
        &self,
        facts: &roundtable_core::store::signing_read::CheckpointRead,
    ) -> Result<&Checkpoint, Error> {
        if !self.exchange.current()
            || facts.history != self.exchange.history
            || facts.scope != self.exchange.scope()?
            || facts.held
        {
            #[cfg(any(any(test, feature = "test-support"), debug_assertions))]
            if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                eprintln!("Tally confirmation refused: phase={:?} expired={} writer={} flight={} routes={:?} history_match={} scope_match={} held={}",
                    self.exchange.phase, self.exchange.expires.remaining().is_err(),
                    self.exchange.writer.authority.is_current(), self.exchange.flight.0.is_current(),
                    self.exchange.routes.iter().map(|r| (r.authority.is_current(),
                        r.authority.host_current(), r.connection.is_current(),
                        r.owner.is_current())).collect::<Vec<_>>(),
                    facts.history == self.exchange.history,
                    self.exchange.scope().ok() == Some(facts.scope), facts.held);
            }
            return Err(trace_failure(Error::Closed));
        }
        let intended = self.exchange.intended.as_ref().ok_or(Error::Binding)?;
        let slot = &facts.slot;
        if slot
            .latest()
            .map_err(|_| Error::Binding)?
            .is_none_or(|h| h.event() != intended.id())
            || slot
                .confirmed
                .as_ref()
                .is_none_or(|h| h.event() != intended.id())
        {
            return Err(trace_failure(Error::Closed));
        }
        Ok(intended.checkpoint())
    }
}

#[cfg(test)]
#[path = "tally_exchange_tests.rs"]
mod tests;

/// Retains current read generations for advisory selection only. Its type has
/// no publication, checkpoint-confirmation or backend-entry method.
pub(crate) struct PeerView<L> {
    exchange: Exchange<L>,
    cache: Option<Id>,
}
impl<L: RelayLink> Exchange<L> {
    pub(crate) fn finish_peer(self, ledger: &Ledger) -> Result<PeerView<L>, Error> {
        self.live(ledger)?;
        if self.phase != Phase::Recovered || !matches!(self.config.mode, Mode::PeerInventory { .. })
        {
            return Err(Error::Binding);
        }
        let Mode::PeerInventory { reader } = self.config.mode else {
            return Err(Error::Binding);
        };
        let cache = ledger.tally_peer_head(
            &self.config.policy,
            &self.config.stream,
            self.config.owner,
            reader,
        )?;
        Ok(PeerView {
            exchange: self,
            cache,
        })
    }
}
impl<L: RelayLink> PeerView<L> {
    #[cfg(test)]
    pub(crate) fn test_shorten_lifetime(&mut self, remaining: Duration) {
        self.exchange.expires = self.exchange.expires.intersect(
            NativeDeadline::after(remaining).unwrap_or_else(|_| NativeDeadline::expired()),
        );
    }
    #[cfg(test)]
    pub(crate) fn test_deadline(&self) -> NativeDeadline {
        self.exchange.expires
    }
    pub(crate) fn current(&self, ledger: &Ledger) -> bool {
        self.exchange.live(ledger).is_ok()
    }
    /// Schedule a new advisory read while the old one still has time to serve
    /// callers. This never changes the old exchange or its original deadline.
    pub(crate) fn refresh_due(&self, ledger: &Ledger) -> bool {
        self.cache_current(ledger) != Ok(true)
            || self.exchange.expires.remaining().unwrap_or_default()
                <= Duration::from_millis(u64::from(self.exchange.config.policy.timeout_ms) / 2)
    }
    #[cfg(any(any(test, feature = "test-support"), debug_assertions))]
    pub(crate) fn trace_state(&self, ledger: &Ledger) -> (bool, bool, u128) {
        (
            self.current(ledger),
            self.cache_current(ledger) == Ok(true),
            self.exchange
                .expires
                .remaining()
                .unwrap_or_default()
                .as_millis(),
        )
    }
    pub(crate) fn owner(&self) -> u8 {
        self.exchange.config.owner
    }
    pub(crate) fn cache_current(&self, ledger: &Ledger) -> Result<bool, Error> {
        if !self.current(ledger) {
            return Ok(false);
        }
        let Mode::PeerInventory { reader } = self.exchange.config.mode else {
            return Err(Error::Binding);
        };
        Ok(self.cache
            == ledger.tally_peer_head(
                &self.exchange.config.policy,
                &self.exchange.config.stream,
                self.owner(),
                reader,
            )?)
    }
    fn read_checkpoint(&self, ledger: &Ledger) -> Option<&Checkpoint> {
        if !self.current(ledger) || self.exchange.routes.iter().any(|r| r.result.is_none()) {
            return None;
        }
        self.exchange.recovered.as_ref()
    }

    /// Advisory intersection, never private authority. `local` must come from
    /// the current tally_peer_candidates result, including observed burns,
    /// retirement/conflict holds and this proposer's protected assignments.
    /// A successor may add unrelated windows while this bounded read is live;
    /// that cannot invalidate the unchanged window the read actually covered.
    /// Windows absent from the read still need another authenticated read.
    pub(crate) fn available_mask(
        &self,
        ledger: &Ledger,
        header: &crate::motion::tally_nonce::Header,
        local: u32,
    ) -> Result<u32, Error> {
        let Mode::PeerInventory { reader } = self.exchange.config.mode else {
            return Err(Error::Binding);
        };
        header
            .validate_for(&self.exchange.config.policy)
            .map_err(|_| Error::Binding)?;
        if header.owner != self.owner() || header.proposer != reader {
            return Err(Error::Binding);
        }
        let Some(head) = self.read_checkpoint(ledger) else {
            return Ok(0);
        };
        let id = header.id().map_err(|_| Error::Binding)?;
        let Some(window) = head.windows.iter().find(|window| window.header == id) else {
            return Ok(0);
        };
        if window.count != header.count {
            return Err(Error::Binding);
        }
        let all =
            crate::motion::tally_checkpoint::full_mask(header.count).map_err(|_| Error::Binding)?;
        Ok(local & all & !window.unavailable)
    }
}
