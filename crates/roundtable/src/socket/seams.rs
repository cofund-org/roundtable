//! What the courier needs from the world, stated as four small traits.
//!
//! The courier is written against these and never against a socket, a system
//! clock, or a key. That is what lets the whole authenticate-subscribe-backfill-
//! publish machine be driven in-process by a script, while the same code runs
//! over a real connection to a real relay in the relay-backed tests.

use bitcoin::secp256k1::XOnlyPublicKey;

pub use crate::websocket::WireDeadline as Deadline;
pub use roundtable_core::runtime::nostr as evidence;

/// What arrived on a link, if anything.
///
/// There is deliberately no "read me a message" call anywhere in this seam.
/// A table is idle almost all of the time, and an API whose only read blocks
/// for a message cannot wait: it treats its own deadline as a fault and
/// destroys the connection on the first quiet second. Making [`Quiet`] an
/// ordinary answer rather than an error is what lets a subscription stand.
///
/// [`Quiet`]: LinkStep::Quiet
#[derive(Debug)]
pub enum LinkStep {
    /// One complete relay message.
    Message(Vec<u8>),
    /// A bounded production payload whose credit follows application ingestion.
    CreditedMessage(super::hub::Envelope),
    /// This logical owner lost data or local admission; coverage is incomplete.
    /// Other owners and their shared physical connection remain valid.
    Lagged,
    /// The scheduler retired this one subscription without dropping admitted
    /// payloads. Its finite scope remains owed; unrelated requests stay valid.
    Retired(super::grammar::SubscriptionId),
    /// A queued control reached an actual successful transport flush.
    Written(ControlWrite, crate::elapsed::Instant),
    /// Nothing to process. The link is fine; ask again.
    Quiet,
}

/// Control completion metadata contains no remote strings or secrets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlWrite {
    /// A request is now eligible to start its network progress timer.
    Request(super::grammar::SubscriptionId),
    /// One AUTH proof has been flushed, separately from its acknowledgement.
    Authentication([u8; 32]),
    /// This route's close was flushed.
    Close(super::grammar::SubscriptionId),
}

/// Why a logical request needs a relay subscription slot. Limits alone do not
/// identify purpose: a one-event recovery head is still a finite page.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestPurpose {
    /// Standing delivery after its initial stored prefix.
    Live,
    /// Bootstrap or interactive discovery that must get a bounded turn.
    Interactive,
    /// A bounded recovery page whose completion awaits application ingestion.
    Finite,
    /// A finite foreground cut. Asynchronous links retain its supplied
    /// deadline for queueing and replies instead of granting a fresh timeout.
    Observation,
}

impl RequestPurpose {
    pub(crate) fn finite(self) -> bool {
        matches!(self, Self::Finite | Self::Observation)
    }
}

impl From<RequestPurpose> for evidence::Purpose {
    fn from(value: RequestPurpose) -> Self {
        match value {
            RequestPurpose::Live => Self::Live,
            RequestPurpose::Interactive => Self::Interactive,
            // Foreground scheduling grants exactly the same evidence class.
            RequestPurpose::Finite | RequestPurpose::Observation => Self::Finite,
        }
    }
}

pub(crate) fn request_identity(id: super::grammar::SubscriptionId) -> evidence::RequestId {
    evidence::RequestId::Subscription(id.as_str().as_bytes().try_into().expect("fixed-width ID"))
}

pub(crate) fn request_digest(bytes: &[u8]) -> [u8; 32] {
    use bitcoin::hashes::{sha256, Hash};
    sha256::Hash::hash(bytes).to_byte_array()
}

/// Check the exact command before its tracked handle enters a driver queue.
pub(crate) fn validate_tracked_send(
    bytes: &[u8],
    purpose: Option<RequestPurpose>,
    ticket: &evidence::SendTicket,
) -> Result<(), LinkError> {
    if bytes.len() > super::grammar::MAX_CONTROL_MESSAGE_BYTES {
        return Err(LinkError::Refused);
    }
    let v: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| LinkError::Refused)?;
    let (id, purpose) = match (v.get(0).and_then(|v| v.as_str()), purpose) {
        (Some("REQ"), Some(purpose)) => {
            let id = v
                .get(1)
                .and_then(|v| v.as_str())
                .and_then(|v| super::grammar::SubscriptionId::from_wire(v.as_bytes()))
                .ok_or(LinkError::Refused)?;
            (request_identity(id), purpose.into())
        }
        (Some("AUTH"), None) => {
            let id = v
                .get(1)
                .and_then(|v| v.get("id"))
                .and_then(|v| v.as_str())
                .and_then(|v| super::hex::decode_32(v.as_bytes()))
                .ok_or(LinkError::Refused)?;
            (
                evidence::RequestId::Authentication(id),
                evidence::Purpose::Authentication,
            )
        }
        _ => return Err(LinkError::Refused),
    };
    if !ticket.matches(id, request_digest(bytes), purpose) {
        return Err(LinkError::Refused);
    }
    Ok(())
}

/// Why a link failed.
///
/// Every variant is a bare discriminant. A relay is not trusted, and an error
/// carrying a scrap of what it said is a way for that scrap to reach a log.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkError {
    /// The peer closed the connection.
    Closed,
    /// The connection broke, or the deadline passed mid-message.
    Broken,
    /// The peer violated the protocol or exhausted a limit.
    Refused,
    /// Local queue or execution budget has no admission yet; no peer failed.
    Deferred,
    /// The logical owner's authority was revoked before this operation.
    Canceled,
}

impl LinkError {
    pub(crate) fn is_local(self) -> bool {
        matches!(self, Self::Deferred | Self::Canceled)
    }
}

/// Local stage where a failure was observed; never relay-supplied text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkPhase {
    /// Endpoint or initial deadline validation.
    Configuration,
    /// Bounded hostname resolution.
    Dns,
    /// TCP establishment.
    Tcp,
    /// TLS handshake or validation.
    Tls,
    /// WebSocket upgrade.
    WebSocket,
    /// Established connection read.
    Read,
    /// Established connection write.
    Write,
    /// Bootstrap or requested authentication.
    Authentication,
    /// Required historical page progress.
    History,
    /// Publication acknowledgement.
    Publication,
    /// A compatibility connector supplied only the original coarse error.
    Unspecified,
}

/// Bounded, redacted reason for a local failure observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkFailureKind {
    /// A required local capability was unavailable.
    Unavailable,
    /// The operation failed without further safe classification.
    Failed,
    /// Its absolute deadline or progress timeout elapsed.
    Timeout,
    /// The peer closed the connection.
    Closed,
    /// Protocol validation failed.
    Protocol,
    /// A resource bound was exceeded.
    Limit,
    /// Local cryptographic entropy was unavailable.
    Entropy,
    /// The peer explicitly refused authentication.
    Refused,
    /// The compatibility boundary did not provide finer classification.
    Unknown,
}

/// Diagnostic context only. It is never used to select retry policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinkDiagnostic {
    /// Locally observed stage.
    pub phase: LinkPhase,
    /// Closed classification without remote text or identifiers.
    pub kind: LinkFailureKind,
}

/// Original link outcome accompanied by optional diagnostic precision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinkFailure {
    /// Existing behavior classification.
    pub error: LinkError,
    /// Bounded diagnostic context.
    pub diagnostic: LinkDiagnostic,
}

impl From<LinkError> for LinkFailure {
    fn from(error: LinkError) -> Self {
        Self {
            error,
            diagnostic: LinkDiagnostic {
                phase: LinkPhase::Unspecified,
                kind: match error {
                    LinkError::Closed => LinkFailureKind::Closed,
                    LinkError::Broken | LinkError::Refused => LinkFailureKind::Unknown,
                    LinkError::Deferred | LinkError::Canceled => LinkFailureKind::Unavailable,
                },
            },
        }
    }
}

/// A captured live transport generation, independent of diagnostic identifiers.
/// Implementations revoke this observation when the connection or logical owner
/// ends, or when its admitted input becomes incomplete.
/// Reporting an input gap cannot restore a revoked observation; a later read
/// must capture new authority under its own request and original deadline.
pub trait ObservationAuthority: Send + Sync {
    /// Whether the captured generation still has complete, live authority.
    fn is_current(&self) -> bool;
    /// Whether the host and the logical owner still stand behind this
    /// observation, whatever has since happened to the socket. False after a
    /// host network or sleep signal, a transport shutdown, or the owner's own
    /// end. A lost socket or incomplete input alone leaves it true. It never
    /// comes back once false, and it is never evidence of anything a relay
    /// holds: only work that reads nothing more from the connection may use it.
    ///
    /// An implementation that cannot tell the two apart keeps the stricter
    /// answer, which is the default.
    fn host_current(&self) -> bool {
        self.is_current()
    }
}
impl ObservationAuthority for super::hub::Authority {
    fn is_current(&self) -> bool {
        self.is_current()
    }
}

/// One connection to one relay.
pub trait RelayLink {
    /// Immutable capability of this driver. Shipping native links require flush.
    fn evidence_class(&self) -> evidence::EvidenceClass {
        evidence::EvidenceClass::LocalFlushed
    }

    /// Queue an exact tracked REQ. Async adapters must implement actual codec
    /// admission; successful enqueue alone must never call `ticket.start()`.
    fn request_tracked(
        &mut self,
        message: &[u8],
        purpose: RequestPurpose,
        deadline: Deadline,
        ticket: evidence::SendTicket,
    ) -> Result<(), LinkError> {
        validate_tracked_send(message, Some(purpose), &ticket)?;
        if self.asynchronous() || deadline.is_expired() {
            return Err(LinkError::Refused);
        }
        ticket.start().map_err(|_| LinkError::Canceled)?;
        self.request(message, purpose, deadline)?;
        ticket.local_flushed().map_err(|_| LinkError::Refused)
    }

    /// AUTH has its own exact proof and admitted-send evidence, never a REQ receipt.
    fn authentication_tracked(
        &mut self,
        message: &[u8],
        deadline: Deadline,
        ticket: evidence::SendTicket,
    ) -> Result<(), LinkError> {
        validate_tracked_send(message, None, &ticket)?;
        if self.asynchronous() || deadline.is_expired() {
            return Err(LinkError::Refused);
        }
        ticket.start().map_err(|_| LinkError::Canceled)?;
        self.send(message, deadline)?;
        ticket.local_flushed().map_err(|_| LinkError::Refused)
    }
    /// Capture live observation authority. Legacy links cannot certify Tally.
    fn observation_authority(&self) -> Option<std::sync::Arc<dyn ObservationAuthority>> {
        None
    }

    /// Poll without imposing an idle poll's short budget on a started frame.
    /// Async links remain nonblocking; sync links may use `message` to finish
    /// the frame after the first byte arrives. Neither deadline is renewed.
    fn observation_step(
        &mut self,
        poll: Deadline,
        _message: Deadline,
    ) -> Result<LinkStep, LinkError> {
        self.step(poll)
    }
    /// Freeze this owner's admitted receive prefix. Existing bytes remain readable.
    /// Synchronous fixture links already expose a fixed scripted prefix.
    fn seal_ingress(&mut self) {}
    /// Whether a sealed prefix has been fully delivered to the reducer.
    fn ingress_drained(&self) -> bool {
        true
    }

    /// Test-only, non-consuming inspection of this exact queued page end.
    /// Some(true) means no matching event precedes it in the retained inbox.
    #[cfg(any(test, feature = "test-support"))]
    fn test_queued_eose(&self, _id: super::grammar::SubscriptionId) -> Option<bool> {
        None
    }

    /// Capture an ordered, non-destructive receive boundary. A transport that
    /// cannot establish such a boundary must not certify an observation.
    fn capture_observation_prefix(&mut self) -> Option<u64> {
        None
    }
    /// A supported marker may be temporarily unavailable through local lock
    /// contention. That is not the legacy quiet-socket completion contract.
    fn supports_observation_prefix(&self) -> bool {
        false
    }
    /// Whether the captured boundary was delivered without losing its input.
    /// Delivery is not application acknowledgment; the caller owns that step.
    fn observation_prefix_drained(&self, _token: u64) -> bool {
        false
    }
    /// Release a completed or superseded observation boundary.
    fn release_observation_prefix(&mut self, _token: u64) {}

    /// Queue a REQ with explicit local scheduling and page-credit purpose.
    fn request(
        &mut self,
        message: &[u8],
        _purpose: RequestPurpose,
        deadline: Deadline,
    ) -> Result<(), LinkError> {
        self.send(message, deadline)
    }
    /// Bind the public signer identity to this logical scope. No key is shared.
    fn set_identity(&mut self, _identity: [u8; 32]) -> Result<(), LinkError> {
        Ok(())
    }
    /// Select one bounded connection/challenge/identity proof job.
    fn authentication_request(
        &mut self,
        _challenge: &str,
    ) -> Result<super::hub::AuthRequest, LinkError> {
        Ok(super::hub::AuthRequest::NeedsEntropy)
    }
    /// An attributable operation-level auth-required revokes this identity gate.
    fn authentication_required(&mut self) {}
    /// Production links queue writes and report their actual completion via step.
    fn asynchronous(&self) -> bool {
        false
    }
    /// Queued controls are awaiting actor admission/flush, not peer progress.
    fn control_pending(&self) -> bool {
        false
    }
    /// The actual connection URL for NIP-42; signed route lists are unchanged.
    fn authentication_url(&self) -> Option<&str> {
        None
    }

    /// A bounded offer for one already retained publication. The default is
    /// for synchronous fixture/qualification links; shared links bind physical
    /// generation and actor admission instead.
    /// `None` admits no write and may mean temporary writer backpressure. A
    /// caller may wait only while its original operation remains authorized;
    /// it must not replace a previously submitted permit or renew its deadline.
    fn offer_write_permit(
        &self,
        event_id: [u8; 32],
        grant_id: [u8; 32],
        carrier: super::hub::Authority,
        class: super::hub::WriteClass,
        expires: crate::elapsed::Deadline,
    ) -> Option<super::hub::WritePermit> {
        Some(super::hub::WritePermit::offer(
            super::hub::Authority::adopted(),
            carrier,
            grant_id,
            event_id,
            class,
            expires,
        ))
    }

    /// Publish under a caller's committed, one-use durable grant. Completion
    /// may be asynchronous; the permit reports the exact handoff/flush stage.
    fn publish_authorized(
        &mut self,
        event: &[u8],
        permit: super::hub::WritePermit,
        deadline: Deadline,
    ) -> Result<(), LinkError> {
        if !permit.submit() || !permit.start() {
            return Err(LinkError::Canceled);
        }
        let result = self.send(&super::grammar::build_event(event), deadline);
        permit.finish(if result.is_ok() {
            super::hub::WriteState::Flushed
        } else {
            super::hub::WriteState::Unknown
        });
        result
    }
    /// Optional process-local connection identity for non-authoritative diagnostics.
    fn connection_id(&self) -> Option<u64> {
        None
    }

    /// Last locally observed transport failure. Implementations may omit it.
    /// No remote text, endpoint, key, event or subscription identifier is retained.
    fn diagnostic(&self) -> Option<LinkDiagnostic> {
        None
    }

    /// Submit one complete relay control message. Synchronous qualification
    /// links return after flush; asynchronous links report `Written` separately.
    ///
    /// # Errors
    ///
    /// If the connection is closed, breaks, or refuses the message.
    fn send(&mut self, message: &[u8], deadline: Deadline) -> Result<(), LinkError>;

    /// Make one step of progress, which may be no progress at all.
    ///
    /// # Errors
    ///
    /// If the connection is closed, breaks, or the peer misbehaves. A deadline
    /// that passes with nothing in flight is [`LinkStep::Quiet`], not an error.
    fn step(&mut self, deadline: Deadline) -> Result<LinkStep, LinkError>;
}

/// Unix event time, sampled without waiting.
///
/// A seam rather than a direct call because relay timestamps are checked
/// against it: a test that cannot move the clock cannot reach the bounds that
/// decide whether a wrap is admitted. Retry waits belong to the host
/// scheduler and the courier's wakeup result, not this clock.
pub trait Clock {
    /// Seconds since the Unix epoch.
    fn now_unix(&self) -> u64;
}

/// A source of unpredictable bytes.
pub trait Entropy {
    /// Fill `bytes`, or report that no entropy is available.
    ///
    /// Returning `None` rather than panicking or falling back is the point.
    /// Subscription identifiers and canary keys come from here, and a
    /// predictable one is worse than a failed connection.
    fn fill(&mut self, bytes: &mut [u8]) -> Option<()>;
}

/// A publishing identity held outside the socket layer.
///
/// After formation this is the local participant's table-scoped publisher;
/// the shared formation rendezvous key is used only during formation.
pub trait StreamSigner {
    /// The public identity used for outer publication and requested AUTH.
    fn public(&self) -> XOnlyPublicKey;

    /// Sign one 32-byte digest, or report that the key is unavailable.
    fn sign(&self, digest: &[u8; 32]) -> Option<[u8; 64]>;
}
