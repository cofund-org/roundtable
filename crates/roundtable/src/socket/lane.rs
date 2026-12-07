//! One relay connection with optional NIP-42 authentication.
//! An isolated initial request discovers challenge-on-request relays. A plain
//! response enables anonymous traffic; it is never historical coverage. Any
//! challenge retires all outstanding requests before the personal publisher
//! answers, preventing pre-authentication empty pages from advancing history.

use std::collections::BTreeSet;

use super::auth::{build_auth_event_for_job, AuthError, PendingChallenge};
use super::grammar::{self, GrammarError, PageEnd, RelayMessage, SubscriptionId};
use super::outbox::Rejection;
use super::seams::{Clock, Deadline, Entropy, LinkError, LinkStep, RelayLink, StreamSigner};

/// How far this connection has got with the relay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthPhase {
    /// No authentication accepted. Only the isolated bootstrap request is allowed.
    Unauthenticated,
    /// An authentication event is awaiting its acknowledgement.
    AuthSent([u8; 32]),
    /// The relay acknowledged authentication. Requests may be written.
    Open,
    /// The bootstrap completed without requesting authentication.
    Anonymous,
    /// The relay refused. This connection will never serve anything.
    Refused,
}

/// Why a lane could not do what was asked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LaneError {
    /// The connection failed.
    Link(LinkError),
    /// An authentication event could not be built.
    Auth(AuthError),
    /// A request was attempted before bootstrap or requested AUTH completed.
    NotOpen,
    /// The relay refused this courier's authentication.
    Refused,
}

/// One event the relay served, still in its own bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Served {
    /// Which request it answers.
    pub subscription: SubscriptionId,
    /// The event object, exactly as the relay sent it.
    pub event: Vec<u8>,
    /// The relay had already ended this request's stored page, in this turn
    /// or in one whose page end is still held. The event is live traffic, not
    /// part of that page, and must not count against the page's limit.
    pub after_page_end: bool,
}

/// What one turn of the lane produced.
#[derive(Debug, Default)]
pub struct Turn {
    /// Non-quiet link results consumed from this turn's caller-owned allowance.
    /// A quiet poll leaves unused capacity available to other relay lanes.
    pub(crate) read_steps: usize,
    /// A failure after this ordered prefix was read. Consume the prefix before
    /// retiring the connection; an EOF cannot erase a valid EVENT or EOSE.
    pub failure: Option<LaneError>,
    /// Retained-memory credit transferred to the caller's committed batch.
    pub(crate) credits: Vec<super::hub::MemoryCredit>,
    /// Request timers start only after the asynchronous writer flushes them.
    pub(crate) written: Vec<(super::seams::ControlWrite, crate::elapsed::Instant)>,
    /// Explicit refusal of an isolated anonymous probe, never a timeout.
    pub bootstrap_refused: bool,
    /// Events for requests this lane is still interested in.
    pub served: Vec<Served>,
    /// Requests whose stored page the relay finished.
    pub completed: Vec<PageEnd>,
    /// A challenge retired the normal requests, including buffered replies.
    pub requests_invalidated: bool,
    /// Locally retired IDs after their admitted prefix, without ingress loss.
    pub retired: Vec<SubscriptionId>,
    /// A current request was explicitly refused until authentication.
    pub authentication_required: bool,
    /// Requests the relay closed on its own.
    pub closed: Vec<SubscriptionId>,
    /// Verdicts on events this courier published, by event identifier.
    pub acknowledged: Vec<([u8; 32], bool, Option<Rejection>)>,
    /// Diagnostic-only bounded reply metadata aligned with `acknowledged`.
    /// Entries are absent when no observer is attached; never used by protocol decisions.
    pub acknowledged_observations: Vec<Option<super::observation::MessageObservation>>,
    /// More input may remain because the read count or deadline was reached.
    pub budget_exhausted: bool,
    /// Messages dropped, and why. Counted rather than surfaced, because every
    /// one of them is something a relay chose to send.
    pub dropped: Dropped,
}

/// Why messages were discarded during one turn.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Dropped {
    /// Messages that did not parse.
    pub malformed: usize,
    /// Messages naming a request this lane never made or has retired.
    pub unknown_subscription: usize,
    /// Acknowledgements for events this lane did not publish.
    pub foreign_acknowledgement: usize,
}

/// One relay's connection.
#[derive(Debug)]
pub struct Lane<L> {
    link: L,
    ingress_sealed: bool,
    ingress_drained: bool,
    url: String,
    phase: AuthPhase,
    challenge: PendingChallenge,
    live: BTreeSet<SubscriptionId>,
    auth_rejection: Option<Rejection>,
    bootstrap: Option<SubscriptionId>,
    anonymous_candidate: bool,
    bootstrap_auth_required: bool,
    pending_close: BTreeSet<SubscriptionId>,
    /// Safety hints from authorized requests survive a discarded read batch.
    incomplete_history: bool,
    pending_completed: Vec<PageEnd>,
    pending_completion_credits: Vec<super::hub::MemoryCredit>,
    completion_prefix: Option<u64>,
}

impl<L: RelayLink> Lane<L> {
    pub(crate) fn seal_ingress(&mut self) {
        self.ingress_sealed = true;
        self.link.seal_ingress();
    }
    pub(crate) fn ingress_drained(&self) -> bool {
        self.ingress_sealed && self.ingress_drained
    }
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn test_queued_eose(&self, id: SubscriptionId) -> Option<bool> {
        // Already delivered events live in the reducer's active page. The
        // caller separately requires that page to contain no received events.
        if self
            .pending_completed
            .iter()
            .any(|end| end.subscription == id)
        {
            return Some(true);
        }
        self.link.test_queued_eose(id)
    }
    pub(crate) fn capture_observation_prefix(&mut self) -> Option<u64> {
        self.link.capture_observation_prefix()
    }
    pub(crate) fn observation_prefix_drained(&self, token: u64) -> bool {
        self.pending_completed.is_empty()
            && self.pending_completion_credits.is_empty()
            && self.link.observation_prefix_drained(token)
    }
    pub(crate) fn release_observation_prefix(&mut self, token: u64) {
        self.link.release_observation_prefix(token);
    }

    pub(crate) fn require_authentication(&mut self) {
        if let Some(token) = self.completion_prefix.take() {
            self.link.release_observation_prefix(token);
        }
        self.link.authentication_required();
        self.pending_completed.clear();
        for credit in self.pending_completion_credits.drain(..) {
            credit.retire_incomplete();
        }
        self.pending_close.extend(self.live.iter().copied());
        self.live.clear();
        self.phase = AuthPhase::Unauthenticated;
        self.bootstrap = None;
        self.anonymous_candidate = false;
        self.bootstrap_auth_required = false;
    }
    pub(crate) fn asynchronous(&self) -> bool {
        self.link.asynchronous()
    }
    pub(crate) fn control_pending(&self) -> bool {
        self.link.control_pending()
    }
    /// A pending challenge has not obtained local proof admission yet. It is
    /// not a peer acknowledgement wait, even if shared signer/rate capacity
    /// stays occupied longer than the network authentication timeout.
    pub(crate) fn authentication_pending(&self) -> bool {
        self.phase == AuthPhase::Unauthenticated && self.challenge.is_pending()
    }

    pub(crate) fn connection_id(&self) -> Option<u64> {
        self.link.connection_id()
    }

    /// Last local transport failure, without remote text or identifiers.
    pub(crate) fn diagnostic(&self) -> Option<super::seams::LinkDiagnostic> {
        self.link.diagnostic()
    }

    /// Take over a fresh connection to `url`.
    ///
    /// `url` must be the string that was dialled, because it goes into the
    /// authentication event's relay tag verbatim.
    pub fn new(link: L, url: impl Into<String>) -> Self {
        Self {
            link,
            ingress_sealed: false,
            ingress_drained: false,
            url: url.into(),
            phase: AuthPhase::Unauthenticated,
            challenge: PendingChallenge::default(),
            live: BTreeSet::new(),
            auth_rejection: None,
            bootstrap: None,
            anonymous_candidate: false,
            bootstrap_auth_required: false,
            pending_close: BTreeSet::new(),
            incomplete_history: false,
            pending_completed: Vec::new(),
            pending_completion_credits: Vec::new(),
            completion_prefix: None,
        }
    }

    /// How far this connection has got.
    #[must_use]
    pub fn phase(&self) -> AuthPhase {
        self.phase
    }

    /// Whether normal requests may be written yet. Any retired subscriptions
    /// must be closed before starting requests under the new authentication.
    #[must_use]
    pub fn is_open(&self) -> bool {
        matches!(self.phase, AuthPhase::Open | AuthPhase::Anonymous)
            && self.pending_close.is_empty()
    }

    /// The bounded reason for an authentication refusal, if any.
    pub fn auth_rejection(&self) -> Option<Rejection> {
        self.auth_rejection
    }

    /// This pump saw an authorized missing-history hint, even if a later
    /// challenge or link failure discarded the batch carrying its page end.
    pub(crate) fn incomplete_history(&self) -> bool {
        self.incomplete_history
    }

    /// The initial quiet connection needs a request to elicit its challenge.
    pub(crate) fn needs_bootstrap(&self) -> bool {
        self.phase == AuthPhase::Unauthenticated
            && !self.challenge.is_pending()
            && self.bootstrap.is_none()
    }

    /// Send one isolated probe. Its identifier never enters `live`.
    pub(crate) fn bootstrap(
        &mut self,
        subscription: SubscriptionId,
        filter: &str,
        deadline: Deadline,
    ) -> Result<(), LaneError> {
        if self.ingress_sealed {
            return Err(LaneError::Link(LinkError::Canceled));
        }
        if !self.needs_bootstrap() {
            return Ok(());
        }
        self.link
            .request(
                &grammar::build_req(subscription, filter),
                super::seams::RequestPurpose::Interactive,
                deadline,
            )
            .map_err(LaneError::Link)?;
        self.bootstrap = Some(subscription);
        Ok(())
    }

    fn ensure_open(&self) -> Result<(), LaneError> {
        if self.ingress_sealed {
            return Err(LaneError::Link(LinkError::Canceled));
        }
        match self.phase {
            AuthPhase::Open | AuthPhase::Anonymous if self.pending_close.is_empty() => Ok(()),
            AuthPhase::Refused => Err(LaneError::Refused),
            _ => Err(LaneError::NotOpen),
        }
    }

    /// Open one request.
    ///
    /// # Errors
    ///
    /// [`LaneError::NotOpen`] before anonymous bootstrap or requested
    /// authentication completes, or a link failure.
    pub fn request(
        &mut self,
        subscription: SubscriptionId,
        filter: &str,
        deadline: Deadline,
    ) -> Result<(), LaneError> {
        self.request_with_purpose(
            subscription,
            filter,
            super::seams::RequestPurpose::Finite,
            deadline,
        )
    }

    pub(crate) fn request_with_purpose(
        &mut self,
        subscription: SubscriptionId,
        filter: &str,
        purpose: super::seams::RequestPurpose,
        deadline: Deadline,
    ) -> Result<(), LaneError> {
        self.ensure_open()?;
        self.link
            .request(&grammar::build_req(subscription, filter), purpose, deadline)
            .map_err(LaneError::Link)?;
        self.live.insert(subscription);
        Ok(())
    }

    /// Close one request, and ignore whatever it is still carrying.
    ///
    /// # Errors
    ///
    /// If the close cannot be written.
    pub fn retire(
        &mut self,
        subscription: SubscriptionId,
        deadline: Deadline,
    ) -> Result<(), LaneError> {
        self.live.remove(&subscription);
        if self.ingress_sealed {
            return Ok(());
        }
        // Retiring local interest is immediate; a CLOSE with no remaining
        // admission is still owed. Keep it ahead of new requests instead of
        // turning a short reducer slice into loss of the connection/history.
        self.pending_close.insert(subscription);
        self.close_retired(deadline)
    }

    pub(crate) fn retire_disconnected(&mut self, subscription: SubscriptionId) {
        self.live.remove(&subscription);
        self.pending_close.remove(&subscription);
    }

    /// Publish one already-built event.
    ///
    /// The bytes are spliced, never re-encoded: a republish after a restart
    /// must produce the same event identifier or the relay stores a second copy
    /// of something this courier already believes is there.
    ///
    /// # Errors
    ///
    /// If authentication is incomplete/refused, or the event cannot be written.
    pub fn publish(&mut self, event: &[u8], deadline: Deadline) -> Result<(), LaneError> {
        self.ensure_open()?;
        self.link
            .send(&grammar::build_event(event), deadline)
            .map_err(LaneError::Link)
    }

    pub(crate) fn offer_write_permit(
        &self,
        event_id: [u8; 32],
        grant_id: [u8; 32],
        carrier: super::hub::Authority,
        class: super::hub::WriteClass,
        expires: crate::elapsed::Deadline,
    ) -> Option<super::hub::WritePermit> {
        self.ensure_open().ok()?;
        self.link
            .offer_write_permit(event_id, grant_id, carrier, class, expires)
    }

    pub(crate) fn publish_authorized(
        &mut self,
        event: &[u8],
        permit: super::hub::WritePermit,
        deadline: Deadline,
    ) -> Result<(), LaneError> {
        self.ensure_open()?;
        self.link
            .publish_authorized(event, permit, deadline)
            .map_err(LaneError::Link)
    }

    /// Make progress: read what the relay has said and act on it.
    ///
    /// Answers a challenge if one is outstanding, which is how the lane reaches
    /// [`AuthPhase::Open`] without the caller sequencing it.
    ///
    /// # Errors
    ///
    /// If the connection fails, or an authentication event cannot be built.
    pub fn pump(
        &mut self,
        signer: &(impl StreamSigner + ?Sized),
        clock: &impl Clock,
        budget: usize,
        deadline: Deadline,
    ) -> Result<Turn, LaneError> {
        self.pump_with_entropy(
            signer,
            clock,
            &mut crate::table::member::OsEntropy,
            budget,
            deadline,
        )
    }

    /// Make progress with the caller's explicit entropy port.
    ///
    /// Shared protocol driving uses this entry point. [`Self::pump`] is the
    /// native compatibility wrapper; a generic relay link never opens an OS
    /// entropy source by itself.
    ///
    /// # Errors
    ///
    /// If transport, entropy, or authentication cannot complete safely.
    pub fn pump_with_entropy(
        &mut self,
        signer: &(impl StreamSigner + ?Sized),
        clock: &impl Clock,
        entropy: &mut impl Entropy,
        budget: usize,
        deadline: Deadline,
    ) -> Result<Turn, LaneError> {
        if !self.ingress_sealed {
            self.link
                .set_identity(signer.public().serialize())
                .map_err(LaneError::Link)?;
        }
        self.incomplete_history = false;
        let mut turn = Turn {
            completed: std::mem::take(&mut self.pending_completed),
            budget_exhausted: budget == 0,
            ..Turn::default()
        };
        let mut completion_credits = std::mem::take(&mut self.pending_completion_credits);
        let mut prefix_sealed = false;
        // A quiet socket may spend the entire read deadline. Deferred AUTH or
        // CLOSE writes must run before reading, or every subsequent quiet turn
        // can starve them and leave the authentication gate closed forever.
        turn.failure = self.flush_control(signer, clock, entropy, deadline).err();
        for read in 0..budget {
            if self
                .completion_prefix
                .is_some_and(|token| self.link.observation_prefix_drained(token))
            {
                prefix_sealed = true;
                break;
            }
            if turn.failure.is_some() {
                prefix_sealed = true;
                break;
            }
            if deadline.is_expired() {
                turn.budget_exhausted = true;
                break;
            }
            let step = self.link.step(deadline);
            if !matches!(&step, Ok(LinkStep::Quiet)) {
                turn.read_steps += 1;
            }
            match step {
                Ok(LinkStep::Quiet) => {
                    if self.ingress_sealed {
                        self.ingress_drained = self.link.ingress_drained();
                    }
                    prefix_sealed = true;
                    // Drain the bounded available batch before interpreting a
                    // bootstrap page: EOSE may precede CLOSED auth-required or
                    // a challenge in the same receive queue.
                    if self.anonymous_candidate
                        && !self.bootstrap_auth_required
                        && self.phase == AuthPhase::Unauthenticated
                    {
                        self.phase = AuthPhase::Anonymous;
                        if let Some(subscription) = self.bootstrap {
                            self.pending_close.insert(subscription);
                        }
                        self.anonymous_candidate = false;
                    }
                    break;
                }
                Ok(LinkStep::Lagged) => {
                    self.incomplete_history = true;
                    self.pending_close.extend(self.live.iter().copied());
                    self.live.clear();
                    turn.served.clear();
                    turn.completed.clear();
                    turn.requests_invalidated = true;
                    break;
                }
                Ok(LinkStep::Retired(id)) => {
                    self.live.remove(&id);
                    if self.bootstrap == Some(id) {
                        self.bootstrap = None;
                        self.anonymous_candidate = false;
                    }
                    turn.retired.push(id);
                }
                Ok(LinkStep::Written(written, at)) => {
                    turn.written.push((written, at));
                }
                Ok(LinkStep::CreditedMessage(raw)) => {
                    turn.budget_exhausted = read + 1 == budget;
                    let ends = turn.completed.len();
                    let then = self.dispatch(raw.as_bytes(), &mut turn);
                    if turn.completed.len() > ends {
                        completion_credits.push(raw.into_credit());
                        if self.completion_prefix.is_none() {
                            self.completion_prefix = self.link.capture_observation_prefix();
                        }
                    } else {
                        turn.credits.push(raw.into_credit());
                    }
                    if then == Then::Reply {
                        break;
                    }
                }
                Ok(LinkStep::Message(raw)) => {
                    turn.budget_exhausted = read + 1 == budget;
                    if self.dispatch(&raw, &mut turn) == Then::Reply {
                        // Stop reading. The turn's deadline is one budget for
                        // reading *and* writing, and a drain that runs to its
                        // end leaves nothing to answer with — the reply write
                        // then fails on an expired deadline and takes the
                        // connection with it. Whatever else the relay has said
                        // keeps until the next turn.
                        break;
                    }
                }
                Err(error) => {
                    if self.ingress_sealed {
                        self.ingress_drained = self.link.ingress_drained();
                    }
                    turn.failure = Some(LaneError::Link(error));
                    prefix_sealed = true;
                    break;
                }
            }
        }
        turn.budget_exhausted |= budget > 0 && turn.read_steps == budget;
        if turn.failure.is_none() {
            turn.failure = self.flush_control(signer, clock, entropy, deadline).err();
        }
        if !turn.completed.is_empty() && self.completion_prefix.is_none() {
            self.completion_prefix = self.link.capture_observation_prefix();
        }
        if !turn.completed.is_empty() && self.link.supports_observation_prefix() {
            // A try-lock deferral is reported as Quiet by the shared link.
            // Only its actual marker can certify a supported ordered prefix,
            // including when capture itself was temporarily contended.
            prefix_sealed = self
                .completion_prefix
                .is_some_and(|token| self.link.observation_prefix_drained(token));
        }
        // EOSE is not a seal of the already captured receive prefix: a queued
        // operation-level veto may follow it in the next bounded read turn.
        if turn.requests_invalidated || turn.authentication_required {
            turn.completed.clear();
            for credit in completion_credits.drain(..) {
                credit.retire_incomplete();
            }
            if let Some(token) = self.completion_prefix.take() {
                self.link.release_observation_prefix(token);
            }
        } else if !prefix_sealed {
            if turn.failure.is_some() {
                turn.completed.clear();
                for credit in completion_credits {
                    credit.retire_incomplete();
                }
                if let Some(token) = self.completion_prefix.take() {
                    self.link.release_observation_prefix(token);
                }
            } else {
                self.pending_completed = std::mem::take(&mut turn.completed);
                self.pending_completion_credits = completion_credits;
            }
        } else {
            turn.credits.extend(completion_credits);
            if let Some(token) = self.completion_prefix.take() {
                self.link.release_observation_prefix(token);
            }
        }
        Ok(turn)
    }

    fn flush_control(
        &mut self,
        signer: &(impl StreamSigner + ?Sized),
        clock: &impl Clock,
        entropy: &mut impl Entropy,
        deadline: Deadline,
    ) -> Result<(), LaneError> {
        if self.ingress_sealed {
            return Ok(());
        }
        self.close_retired(deadline)?;
        if self.challenge.is_pending()
            && !matches!(self.phase, AuthPhase::Refused | AuthPhase::Open)
        {
            self.answer_challenge(signer, clock, entropy, deadline)?;
        }
        Ok(())
    }

    fn close_retired(&mut self, deadline: Deadline) -> Result<(), LaneError> {
        if self.ingress_sealed {
            self.pending_close.clear();
            return Ok(());
        }
        while let Some(subscription) = self.pending_close.first().copied() {
            if deadline.is_expired() {
                break;
            }
            match self
                .link
                .send(&grammar::build_close(subscription), deadline)
            {
                Ok(()) => {
                    self.pending_close.remove(&subscription);
                }
                // The asynchronous adapter did not admit this control. Keep
                // the exact CLOSE for the next bounded turn. Revocation and
                // real/ambiguous wire failures must still retire the lane.
                Err(LinkError::Deferred) if self.link.asynchronous() => break,
                Err(error) => return Err(LaneError::Link(error)),
            }
        }
        Ok(())
    }

    fn answer_challenge(
        &mut self,
        signer: &(impl StreamSigner + ?Sized),
        clock: &impl Clock,
        entropy: &mut impl Entropy,
        deadline: Deadline,
    ) -> Result<(), LaneError> {
        // Out of time to write. Leave the challenge pending rather than
        // attempting a write that fails on an expired deadline: that failure
        // closes the connection, so a busy turn would cost the relay entirely.
        if deadline.is_expired() {
            return Ok(());
        }
        let Some(challenge) = self.challenge.take() else {
            return Ok(());
        };
        let request = match self
            .link
            .authentication_request(&challenge)
            .map_err(LaneError::Link)?
        {
            super::hub::AuthRequest::Accepted => {
                self.phase = AuthPhase::Open;
                if let Some(subscription) = self.bootstrap {
                    self.pending_close.insert(subscription);
                }
                return Ok(());
            }
            super::hub::AuthRequest::Pending => {
                self.challenge.offered(challenge);
                return Ok(());
            }
            super::hub::AuthRequest::Refused => {
                self.phase = AuthPhase::Refused;
                return Ok(());
            }
            super::hub::AuthRequest::Proof(request) => request,
            super::hub::AuthRequest::NeedsEntropy => {
                let mut request = [0; 16];
                entropy
                    .fill(&mut request)
                    .ok_or(LaneError::Link(LinkError::Broken))?;
                request
            }
        };
        let built = build_auth_event_for_job(
            signer,
            self.link.authentication_url().unwrap_or(&self.url),
            &challenge,
            clock.now_unix(),
            request,
        )
        .map_err(LaneError::Auth)?;
        self.link
            .send(&grammar::build_auth(&built.event), deadline)
            .map_err(LaneError::Link)?;
        self.phase = AuthPhase::AuthSent(built.id);
        Ok(())
    }

    fn dispatch(&mut self, raw: &[u8], turn: &mut Turn) -> Then {
        let message = match grammar::parse(raw) {
            Ok(message) => {
                super::observation::emit_validation(
                    &self.url,
                    self.link.connection_id(),
                    raw,
                    Ok(()),
                );
                message
            }
            Err(
                error @ (GrammarError::Oversized
                | GrammarError::Malformed
                | GrammarError::Unrecognized),
            ) => {
                super::observation::emit_validation(
                    &self.url,
                    self.link.connection_id(),
                    raw,
                    Err(error),
                );
                // Counted, not raised. A relay is free to send nonsense, and one
                // bad message is not a reason to abandon a connection that is
                // otherwise serving a table.
                turn.dropped.malformed += 1;
                return Then::KeepReading;
            }
        };
        match message {
            RelayMessage::Event {
                subscription,
                event,
            } => {
                if self.is_open() && self.live.contains(&subscription) {
                    // Held page ends from earlier turns start in `completed`.
                    let after_page_end = turn
                        .completed
                        .iter()
                        .any(|end| end.subscription == subscription);
                    turn.served.push(Served {
                        subscription,
                        event,
                        after_page_end,
                    });
                } else {
                    turn.dropped.unknown_subscription += 1;
                }
            }
            RelayMessage::Eose(page_end) => {
                if self.bootstrap == Some(page_end.subscription)
                    && self.phase == AuthPhase::Unauthenticated
                    && !self.challenge.is_pending()
                {
                    self.bootstrap_auth_required |= page_end.auth;
                    self.anonymous_candidate = !self.bootstrap_auth_required;
                    // An explicit auth hint without a challenge cannot open a
                    // lane, nor can its empty page become history coverage.
                    return Then::KeepReading;
                }
                if self.is_open() && self.live.contains(&page_end.subscription) {
                    self.incomplete_history |= page_end.more || page_end.auth;
                    turn.completed.push(page_end);
                } else {
                    turn.dropped.unknown_subscription += 1;
                }
            }
            RelayMessage::ClosedAuthRequired(subscription) => {
                if self.bootstrap == Some(subscription) {
                    self.bootstrap_auth_required = true;
                    self.anonymous_candidate = false;
                    return Then::KeepReading;
                }
                if self.live.remove(&subscription) {
                    self.incomplete_history = true;
                    turn.authentication_required = true;
                    turn.completed.clear();
                    turn.closed.push(subscription);
                } else {
                    turn.dropped.unknown_subscription += 1;
                }
            }
            RelayMessage::Closed(subscription) => {
                if self.bootstrap == Some(subscription) && self.phase == AuthPhase::Unauthenticated
                {
                    self.bootstrap = None;
                    self.anonymous_candidate = false;
                    turn.bootstrap_refused = true;
                    return Then::KeepReading;
                }
                if self.live.remove(&subscription) {
                    turn.closed.push(subscription);
                } else {
                    turn.dropped.unknown_subscription += 1;
                }
            }
            RelayMessage::Notice => {}
            RelayMessage::Auth(challenge) => {
                if self.phase == AuthPhase::Refused {
                    return Then::KeepReading;
                }
                if self.link.asynchronous() && self.phase == AuthPhase::Open {
                    // A new connection challenge is not a revocation of an
                    // identity the relay already accepted. Retain it solely
                    // for a later attributable operation-level auth-required.
                    self.challenge.offered(challenge);
                    return Then::KeepReading;
                }
                // Retire the previous request generation immediately. Results
                // already buffered in this turn must not be applied after the
                // courier resets its ladder, and late EVENT/EOSE frames must
                // stay retired even if the new AUTH ACK shares their batch.
                self.pending_close.extend(self.live.iter().copied());
                self.live.clear();
                turn.served.clear();
                turn.completed.clear();
                turn.closed.clear();
                turn.requests_invalidated = true;
                // The newest challenge is the one the relay is holding; a reply
                // to a superseded one authenticates nothing while looking
                // exactly like success.
                self.anonymous_candidate = false;
                self.bootstrap_auth_required = true;
                self.challenge.offered(challenge);
                // A fresh challenge closes the old gate immediately, including
                // when this turn has no time left to send its AUTH proof.
                self.phase = AuthPhase::Unauthenticated;
                self.auth_rejection = None;
                return Then::Reply;
            }
            RelayMessage::Ok {
                event_id,
                accepted,
                rejection,
            } => {
                let metadata = super::observation::acknowledgement_metadata(raw);
                if self.phase == AuthPhase::AuthSent(event_id) {
                    self.auth_rejection = rejection;
                    // A challenged connection opens only on its matching ACK.
                    self.phase = if accepted {
                        if let Some(subscription) = self.bootstrap {
                            self.pending_close.insert(subscription);
                        }
                        AuthPhase::Open
                    } else {
                        AuthPhase::Refused
                    };
                    super::observation::emit_protocol(
                        &self.url,
                        self.link.connection_id(),
                        super::observation::RelayAction::AuthenticationAckApplied,
                        metadata.as_ref(),
                        || super::observation::ProtocolObservation {
                            event_id: Some(super::event::lower_hex(&event_id)),
                            accepted: Some(accepted),
                            parser_valid: Some(true),
                            matched: Some(true),
                            applied: Some(true),
                            rejection_code: rejection.map(|reason| reason.code().to_owned()),
                            ..Default::default()
                        },
                    );
                    if !self.pending_close.is_empty() {
                        // Close the bootstrap before another quiet read can
                        // consume this turn's remaining write opportunity.
                        return Then::Reply;
                    }
                } else {
                    // Either a publish verdict for the caller above, or an
                    // acknowledgement for something this lane never sent. The
                    // caller matches it; a stranger's is its problem to ignore.
                    turn.acknowledged.push((event_id, accepted, rejection));
                    turn.acknowledged_observations.push(metadata);
                }
            }
        }
        Then::KeepReading
    }
}

/// Whether a dispatched message needs the turn to stop and write something.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Then {
    KeepReading,
    Reply,
}
