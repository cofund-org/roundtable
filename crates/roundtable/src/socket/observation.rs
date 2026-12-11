//! Optional, non-authoritative developer observations of Nostr transport work.
//!
//! A caller installs a thread-scoped sink around a synchronous transport turn.
//! No payload, authentication challenge, filter, or decoded Roundtable message
//! is exported. Receiving an event here does not establish its authenticity.

use std::cell::RefCell;
use std::marker::PhantomData;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use serde_json::Value;

use super::seams::LinkDiagnostic;

const MAX_RELAY_TEXT_BYTES: usize = 1_024;
const MAX_OBSERVED_FRAME_BYTES: usize = super::grammar::MAX_EVENT_BYTES
    + super::grammar::SUBSCRIPTION_ID_BYTES
    + super::grammar::MAX_CONTROL_MESSAGE_BYTES;

/// The transport operation actually observed, independent of protocol admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelayAction {
    /// Starting a connection attempt.
    Connecting,
    /// A WebSocket connection was established.
    Connected,
    /// A connection attempt failed.
    ConnectFailed,
    /// A complete text frame was written; this is not relay acceptance.
    Sent,
    /// Writing a text frame failed.
    SendFailed,
    /// A text frame arrived; this is not verified protocol evidence.
    Received,
    /// Reading from the connection failed.
    ReadFailed,
    /// The protocol grammar accepted a message, before subscription/ACK matching.
    MessageValidated,
    /// The protocol grammar rejected a received message.
    MessageRejected,
    /// The outbox authorized and charged an actual publication attempt.
    PublicationAttempted,
    /// A matching publication acknowledgement changed the actual outbox state.
    PublicationAckApplied,
    /// A reply did not change publication state (unmatched, deferred, or duplicate).
    PublicationAckIgnored,
    /// The lane applied an acknowledgement to its pending authentication event.
    AuthenticationAckApplied,
    /// The table opened a valid signed envelope, before semantic admission.
    EnvelopeAuthenticated,
    /// A local producer prepared an exact envelope with a known public subject.
    EnvelopePrepared,
    /// The ledger transaction containing these delivery inputs committed.
    DeliveryBatchCommitted,
}

/// Input counts for a successfully committed table transaction. These are not
/// affected-row counts: a missing or already processed row can be a no-op.
#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Serialize)]
pub struct CommitObservation {
    /// Acknowledgement-mask inputs submitted to the committed batch.
    pub acknowledgement_inputs: usize,
    /// Per-relay publication-state inputs submitted to the committed batch.
    pub publication_state_inputs: usize,
    /// Fully acknowledged publication IDs submitted for pruning.
    pub published_inputs: usize,
    /// Original artifact inputs submitted to the committed batch.
    pub retained_artifact_inputs: usize,
    /// Pending authenticated signing inputs submitted to the committed batch.
    pub pending_inbox_inputs: usize,
    /// Outer event identifiers submitted to the seen set.
    pub seen_inputs: usize,
    /// Receive cursor submitted to and committed by this transaction.
    pub cursor_unix: Option<u64>,
}

/// Exact current states of one envelope across its configured relay targets.
#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Serialize)]
pub struct DeliveryObservation {
    /// Relays with a retained positive receipt.
    pub accepted: u8,
    /// Relays with a terminal refusal for these exact bytes.
    pub refused: u8,
    /// Unsent, in-flight, or retryable attempts (including transient refusals).
    pub pending: u8,
    /// Actual configured relay target count for this envelope.
    pub total: u8,
    /// The existing outbox considers every relay acknowledged.
    pub all_accepted: bool,
}

/// Facts emitted by the protocol owner, never inferred from raw wire contents.
#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Serialize)]
pub struct ProtocolObservation {
    /// Exact outer event identifier known to the protocol owner.
    pub event_id: Option<String>,
    /// Transaction subject carried by an authenticated envelope, when present.
    /// Authentication alone does not validate this claimed transaction.
    pub txid: Option<String>,
    /// Fixed signing session (manifest identity) carried by the authenticated action, if any.
    pub signing_session_id: Option<String>,
    /// Parsed relay acknowledgement value; distinct from whether it was applied.
    pub accepted: Option<bool>,
    /// Existing protocol refusal category, separate from relay prose.
    pub rejection_code: Option<String>,
    /// Whether the actual protocol grammar accepted the frame.
    pub parser_valid: Option<bool>,
    /// Whether the acknowledged event matched the resident publication/auth owner.
    pub matched: Option<bool>,
    /// Whether this acknowledgement actually changed that owner's state.
    pub applied: Option<bool>,
    /// Stable locally established diagnostic explanation.
    pub reason: Option<String>,
    /// Actual per-relay counts after the transition, if the row is resident.
    pub delivery: Option<DeliveryObservation>,
    /// Known durable maintenance subject, without assigning an inferred txid/operation.
    pub subject_id: Option<String>,
    /// Actual maintenance generation, when applicable.
    pub generation: Option<u64>,
    /// Existing retry deadline for this relay attempt, when pending.
    pub retry_at_unix: Option<u64>,
    /// Existing count of failed attempts for this relay, if present.
    pub failures: Option<u32>,
    /// Successfully committed batch inputs, distinct from courier state changes.
    pub commit: Option<CommitObservation>,
    /// What kind of table message an opened or prepared envelope carries: one of a closed
    /// list of names, never any of its contents.
    pub payload: Option<&'static str>,
    /// The seat that wrote the message, counted from 1, where the payload itself names one.
    pub author_seat: Option<u8>,
    /// Size of a proposal's PSBT in bytes.
    pub psbt_bytes: Option<usize>,
    /// Size of a proposal's memo in bytes. Never its text.
    pub memo_bytes: Option<usize>,
    /// The proposal this one says it replaces.
    pub replaces_txid: Option<String>,
    /// How many declines a proposal update carries.
    pub declines: Option<usize>,
    /// How many signature groups an approval carries.
    pub signature_groups: Option<usize>,
    /// How many nonces an offer carries.
    pub nonces: Option<usize>,
    /// A manifest fragment's place in its object, counted from 1.
    pub fragment_index: Option<u8>,
    /// The whole size in bytes of the object a manifest fragment belongs to.
    pub object_bytes: Option<u32>,
}

/// Bounded envelope facts only. Inbound fields are unverified relay claims.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MessageObservation {
    /// A recognized Nostr message name, or `UNKNOWN`.
    pub name: String,
    /// A correctly shaped hexadecimal outer event identifier, when present.
    pub event_id: Option<String>,
    /// Outer event kind, when present.
    pub event_kind: Option<u64>,
    /// A bounded connection-local subscription identifier, when present.
    pub subscription: Option<String>,
    /// The relay's OK result, not a statement about Bitcoin settlement.
    pub accepted: Option<bool>,
    /// Actual OK/CLOSED/NOTICE prose, bounded and stripped of control characters.
    pub relay_text: Option<String>,
    /// Original decoded reply-text byte count before escaping or truncation.
    pub relay_text_original_bytes: Option<usize>,
    /// Whether the reply text was shortened to the diagnostic bound.
    pub relay_text_truncated: bool,
    /// Whether control or bidi characters were replaced by visible escapes.
    pub relay_text_escaped: bool,
}

/// One bounded observation, never consulted as signing or delivery authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelayObservation {
    /// Opaque reference to the exact configured endpoint, with no credentials or route.
    /// Empty for local protocol observations that have no relay.
    pub relay: String,
    /// The relay's host alone, for a person reading the log to tell relays apart. None for a
    /// local observation, or an address that is not a plain host.
    pub server: Option<String>,
    /// Observed transport action.
    pub action: RelayAction,
    /// Complete frame byte count, or zero for connection operations.
    pub bytes: usize,
    /// Optional public envelope facts; absent for unparseable frames.
    pub message: Option<MessageObservation>,
    /// Existing closed transport failure classification, without error prose.
    pub failure: Option<LinkDiagnostic>,
    /// Process-local connection attempt identity; the journal namespaces it by run.
    pub connection_id: Option<u64>,
    /// Actual protocol-owner facts, absent for raw transport observations.
    pub protocol: Option<ProtocolObservation>,
}

/// A best-effort developer sink. Panics are isolated from the protocol caller.
pub trait RelayObserver: Send + Sync {
    /// Stable table scope for coalescing physical connection episodes across logical ports.
    fn table_scope(&self) -> Option<&str> {
        None
    }

    /// Cheap capture check before any wire parsing/formatting. Defaults to enabled.
    fn enabled(&self, _action: RelayAction) -> bool {
        true
    }
    /// Consume an observation without changing transport or protocol behavior.
    fn observe(&self, event: RelayObservation);
}

thread_local! {
    static OBSERVER: RefCell<Option<Arc<dyn RelayObserver>>> = const { RefCell::new(None) };
}

/// Restores the previous sink when the synchronous observation scope ends.
/// The guard cannot cross threads, including through an async suspension.
pub struct ObservationGuard {
    previous: Option<Arc<dyn RelayObserver>>,
    _thread_bound: PhantomData<Rc<()>>,
}

/// Observe transport work performed on the current thread until this guard drops.
#[must_use]
pub fn observe_with(observer: Arc<dyn RelayObserver>) -> ObservationGuard {
    LOGGING.store(true, Ordering::Relaxed);
    ObservationGuard {
        previous: OBSERVER.with(|current| current.replace(Some(observer))),
        _thread_bound: PhantomData,
    }
}

impl Drop for ObservationGuard {
    fn drop(&mut self) {
        OBSERVER.with(|current| {
            current.replace(self.previous.take());
        });
    }
}

pub(super) fn current_observer() -> Option<Arc<dyn RelayObserver>> {
    OBSERVER.with(|current| current.borrow().clone())
}

/// Deliver only bounded connection facts on the hub worker. Never move a thread-local guard.
pub(super) fn emit_connection(
    observer: &Arc<dyn RelayObserver>,
    relay: &str,
    id: Option<u64>,
    failure: Option<LinkDiagnostic>,
) {
    let action = if failure.is_some() {
        RelayAction::ConnectFailed
    } else {
        RelayAction::Connected
    };
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if observer.enabled(action) {
            observer.observe(RelayObservation {
                relay: crate::app::diagnostic::privacy::endpoint(relay),
                server: crate::app::diagnostic::privacy::server_name(relay),
                action,
                bytes: 0,
                message: None,
                failure,
                connection_id: id,
                protocol: None,
            });
        }
    }));
}

#[cfg(test)]
pub(super) fn emit(
    relay: &str,
    connection_id: Option<u64>,
    action: RelayAction,
    raw: Option<&[u8]>,
    failure: Option<LinkDiagnostic>,
) {
    // Do no parsing or allocation when no developer log is attached. Release
    // the RefCell borrow before calling application code (including reentry).
    let observer = OBSERVER.with(|current| current.borrow().clone());
    if let Some(observer) = observer {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            if !observer.enabled(action) {
                return;
            }
            observer.observe(RelayObservation {
                relay: crate::app::diagnostic::privacy::endpoint(relay),
                server: crate::app::diagnostic::privacy::server_name(relay),
                action,
                bytes: raw.map_or(0, <[u8]>::len),
                message: raw.and_then(message_observation),
                failure,
                connection_id,
                protocol: None,
            });
        }));
    }
}

pub(super) fn next_connection_id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

pub(super) fn emit_validation(
    relay: &str,
    connection_id: Option<u64>,
    raw: &[u8],
    validation: Result<(), super::grammar::GrammarError>,
) {
    let observer = OBSERVER.with(|current| current.borrow().clone());
    if let Some(observer) = observer {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let action = if validation.is_ok() {
                RelayAction::MessageValidated
            } else {
                RelayAction::MessageRejected
            };
            if validation.is_ok() {
                note_arrival(raw);
            }

            if !observer.enabled(action) {
                return;
            }
            let message = message_observation(raw);
            let event_id = message
                .as_ref()
                .and_then(|metadata| metadata.event_id.clone());
            observer.observe(RelayObservation {
                relay: crate::app::diagnostic::privacy::endpoint(relay),
                server: crate::app::diagnostic::privacy::server_name(relay),
                connection_id,
                action,
                bytes: raw.len(),
                message,
                failure: None,
                protocol: Some(ProtocolObservation {
                    parser_valid: Some(validation.is_ok()),
                    event_id,
                    reason: validation.err().map(|error| {
                        match error {
                            super::grammar::GrammarError::Oversized => "oversized",
                            super::grammar::GrammarError::Malformed => "malformed",
                            super::grammar::GrammarError::Unrecognized => "unrecognized",
                        }
                        .to_owned()
                    }),
                    ..Default::default()
                }),
            });
        }));
    }
}

pub(crate) fn emit_protocol(
    relay: &str,
    connection_id: Option<u64>,
    action: RelayAction,
    message: Option<&MessageObservation>,
    build: impl FnOnce() -> ProtocolObservation,
) {
    tell_waiting();
    emit_protocol_now(relay, connection_id, action, message, build);
}

/// A message received while no log was in reach has no line yet. Write those lines now that
/// one is, before the line that brought us here, so the log still reads in order.
fn tell_waiting() {
    if current_observer().is_none() {
        return;
    }
    let waiting: Vec<(String, String, ProtocolObservation)> = {
        let Ok(mut recent) = RECENT.lock() else { return };
        let mut waiting = Vec::new();
        for index in 0..recent.len() {
            if recent[index].origin != Origin::Received || recent[index].told {
                continue;
            }
            let due = received_line_due(&recent, index);
            let held = &mut recent[index];
            held.told = true;
            if due {
                waiting.push((held.id.clone(), held.logical.clone(), held.facts.clone()));
            }
        }
        waiting
    };
    for (id, logical, facts) in waiting {
        emit_protocol_now("", None, RelayAction::EnvelopeAuthenticated, None, || {
            ProtocolObservation {
                event_id: Some(id),
                subject_id: Some(logical),
                ..facts
            }
        });
    }
}

fn emit_protocol_now(
    relay: &str,
    connection_id: Option<u64>,
    action: RelayAction,
    message: Option<&MessageObservation>,
    build: impl FnOnce() -> ProtocolObservation,
) {
    let observer = OBSERVER.with(|current| current.borrow().clone());
    if let Some(observer) = observer {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            if !observer.enabled(action) {
                return;
            }
            observer.observe(RelayObservation {
                // Local envelope/F3 observations have no relay. Preserve
                // that absence instead of inventing an opaque endpoint.
                relay: if relay.is_empty() {
                    String::new()
                } else {
                    crate::app::diagnostic::privacy::endpoint(relay)
                },
                server: crate::app::diagnostic::privacy::server_name(relay),
                action,
                bytes: 0,
                message: message.cloned(),
                failure: None,
                connection_id,
                protocol: Some(named(build())),
            });
        }));
    }
}

/// A line about an event that does not say what message the event carries, such as a relay's
/// answer to one this device sent, is given the kind noted when the message was built or opened.
fn named(mut protocol: ProtocolObservation) -> ProtocolObservation {
    if protocol.payload.is_none() {
        if let (Some(id), Ok(recent)) = (protocol.event_id.as_ref(), RECENT.lock()) {
            protocol.payload = recent.iter().find(|held| held.id == *id).and_then(|held| held.facts.payload);
        }
    }
    protocol
}

/// Emit only bounded public identities. Decoding is diagnostic-only, lazy, and
/// isolated by emit_protocol; neither an error nor a panic changes admission.
pub(crate) fn emit_authenticated(
    event_id: &[u8; 32],
    logical_id: &[u8; 32],
    payload: &crate::envelope::payload::Payload,
) {
    remember(event_id, logical_id, payload, Origin::Received);
    // One line a message: the first place to open it tells the log, and the others find it told.
    match claim_opened(event_id) {
        Opening::Received => {
            emit_protocol("", None, RelayAction::EnvelopeAuthenticated, None, || {
                ProtocolObservation {
                    event_id: Some(super::event::lower_hex(event_id)),
                    subject_id: Some(super::event::lower_hex(logical_id)),
                    ..payload_facts(payload)
                }
            });
        }
        // This device's own envelope, read back from a relay or from its own store before
        // anything had told the log it was sent. It was sent, so that is the line it gets.
        Opening::Sent { passed_on, again, facts } => {
            emit_protocol("", None, RelayAction::EnvelopePrepared, None, || {
                ProtocolObservation {
                    event_id: Some(super::event::lower_hex(event_id)),
                    subject_id: passed_on.then(|| super::event::lower_hex(logical_id)),
                    reason: Some(sent_reason(again).into()),
                    ..facts
                }
            });
        }
        Opening::Told => {}
    }
}

/// A message this device wrote and put in an envelope. `seal` is the signed message inside,
/// whose identifier is how the message is known in whatever envelope it later travels.
pub(crate) fn emit_built(
    event_id: &[u8; 32],
    seal: &[u8],
    payload: &crate::envelope::payload::Payload,
) {
    let logical = seal_identity(seal);
    prepared(event_id, logical.as_ref().unwrap_or(event_id), Origin::Built, None, payload);
}

/// A message sent in a new envelope: with `logical_id`, one that already exists (a member's
/// own or another's) being sent on again.
pub(crate) fn emit_prepared(
    event_id: &[u8; 32],
    logical_id: Option<&[u8; 32]>,
    payload: &crate::envelope::payload::Payload,
) {
    match logical_id {
        Some(logical) => prepared(event_id, logical, Origin::PassedOn, Some(logical), payload),
        None => prepared(event_id, event_id, Origin::Built, None, payload),
    }
}

fn prepared(
    event_id: &[u8; 32],
    logical_id: &[u8; 32],
    origin: Origin,
    subject: Option<&[u8; 32]>,
    payload: &crate::envelope::payload::Payload,
) {
    remember(event_id, logical_id, payload, origin);
    if !claim_line(event_id) {
        return;
    }
    let again = noted_facts(event_id).is_some_and(|noted| noted.again);
    emit_protocol("", None, RelayAction::EnvelopePrepared, None, || {
        ProtocolObservation {
            event_id: Some(super::event::lower_hex(event_id)),
            subject_id: subject.map(|id| super::event::lower_hex(id)),
            reason: Some(sent_reason(again).into()),
            ..payload_facts(payload)
        }
    });
}

/// Why a sent line was written: a message going out for the first time, or one that has
/// already gone out or come in under another envelope.
fn sent_reason(again: bool) -> &'static str {
    if again {
        "envelope_sent_again"
    } else {
        "local_envelope_prepared"
    }
}

/// The courier has queued an event to send. A message built while a person's command ran had
/// no log to tell at that moment, so its line is written here, with the kind and facts noted
/// when it was built. A message whose line is already written is not told twice.
///
/// An event with nothing noted was not made in this run: it is a row of the saved outbox, still
/// owed to a relay, from before the page was reloaded. Only its encrypted bytes were saved, so
/// its line cannot say what kind of message it is, and keeps the caller's reason
/// (`durable_outbox_replay`) to say where it came from. The courier lets go of a row it could
/// not send and takes it up again, so the same row is queued many times: it is told once.
pub(crate) fn emit_queued(event_id: &[u8; 32], build: impl FnOnce() -> ProtocolObservation) {
    if !claim_line(event_id) {
        return;
    }
    let noted = noted_facts(event_id);
    emit_protocol("", None, RelayAction::EnvelopePrepared, None, || {
        let queued = build();
        match noted {
            // Made in this run and going out for the first time, whatever queued it.
            Some(noted) => ProtocolObservation {
                event_id: queued.event_id,
                subject_id: queued.subject_id.or(noted.sent_on),
                txid: queued.txid.or_else(|| noted.facts.txid.clone()),
                reason: Some(sent_reason(noted.again).into()),
                ..noted.facts
            },
            None => queued,
        }
    });
}

/// What a message is and the public facts about it: its kind, who wrote it where the payload
/// says, and sizes and counts. Nothing of what it carries (no PSBT, memo text, signature or
/// nonce) leaves this function.
fn payload_facts(payload: &crate::envelope::payload::Payload) -> ProtocolObservation {
    use crate::envelope::payload::Payload;
    use crate::motion::sign_protocol::{decode_offer, Approval, Fragment};
    use bitcoin::hashes::Hash as _;
    let mut facts = ProtocolObservation::default();
    let txid = match payload {
        Payload::FixedSigning {
            unsigned_txid,
            body,
            ..
        } => {
            // A signing body opens with its format version and then its kind.
            facts.payload = Some(match body.get(1) {
                Some(1) => "approval",
                Some(2) => "manifest_fragment",
                Some(3) => "nonce_offer",
                Some(7) => "checkpoint",
                _ => "signing",
            });
            if let Ok(approval) = Approval::decode(body) {
                facts.signing_session_id = Some(super::event::lower_hex(&approval.manifest));
                facts.author_seat = Some(approval.author + 1);
                facts.signature_groups = Some(approval.contributions.len());
            } else if let Ok(fragment) = Fragment::decode(body) {
                facts.signing_session_id = Some(super::event::lower_hex(&fragment.object));
                facts.author_seat = Some(fragment.author + 1);
                facts.fragment_index = Some(fragment.index + 1);
                facts.object_bytes = Some(fragment.length);
            } else if let Ok(offer) = decode_offer(body) {
                facts.nonces = Some(offer.nonces.len());
            }
            (*unsigned_txid != bitcoin::Txid::all_zeros()).then_some(unsigned_txid)
        }
        Payload::PsbtWithTerms {
            unsigned_txid,
            proposer_slot,
            memo,
            replaces,
            psbt,
            ..
        } => {
            facts.payload = Some("proposal");
            facts.author_seat = Some(proposer_slot + 1);
            facts.psbt_bytes = Some(psbt.len());
            facts.memo_bytes = Some(memo.len());
            facts.replaces_txid = replaces.as_ref().map(ToString::to_string);
            Some(unsigned_txid)
        }
        Payload::ProposalLifecycle {
            unsigned_txid,
            declines,
            ..
        } => {
            facts.payload = Some("proposal_update");
            facts.declines = Some(declines.len());
            Some(unsigned_txid)
        }
        Payload::P2mrSignatures {
            unsigned_txid,
            fragment,
            ..
        } => {
            facts.payload = Some("p2mr_signatures");
            if let Ok(fragment) = crate::table::p2mr_wire::Fragment::decode(fragment) {
                facts.author_seat = Some(fragment.seat + 1);
                facts.fragment_index = Some(fragment.index + 1);
            }
            Some(unsigned_txid)
        }
        Payload::P2mrDeviceRecord { record, .. } => {
            facts.payload = Some("p2mr_device_record");
            // The record's seat, after its version and setup id.
            facts.author_seat = record.get(33).map(|seat| seat + 1);
            None
        }
        Payload::P2mrCheckpoint { .. } => {
            facts.payload = Some("p2mr_checkpoint");
            None
        }
    };
    facts.txid = txid.map(ToString::to_string);
    facts
}

// The last messages built and opened, written out for a person reading the developer log to
// look at one. Held in memory only, while a developer log is attached: never written to the
// journal, never exported, and gone when the page reloads.
const RECENT_MESSAGES: usize = 256;
const RECENT_MESSAGE_BYTES: usize = 6 * 1024 * 1024;
/// Where a held message came from.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Origin {
    /// Written on this device.
    Built,
    /// An existing message this device put in a new envelope of its own and sent on.
    PassedOn,
    /// Opened from an envelope that was not made on this device.
    Received,
}
struct Held {
    /// Lower-case hexadecimal identifier of the relay event that carried the message.
    id: String,
    /// The message written out for reading.
    text: String,
    /// The identity of the signed message inside the event.
    logical: String,
    /// Its kind and public facts, for a line written after the message was built or opened.
    facts: ProtocolObservation,
    origin: Origin,
    /// For an envelope made here: whether the message inside had already gone out or come in
    /// under another envelope.
    again: bool,
    /// Whether the log has its line.
    told: bool,
}
/// The identifiers of the messages this device has written lately.
static AUTHORED: std::sync::Mutex<std::collections::VecDeque<String>> =
    std::sync::Mutex::new(std::collections::VecDeque::new());

/// Note a message this device has just written and signed.
pub(crate) fn note_authored(logical_id: &[u8; 32]) {
    if !LOGGING.load(Ordering::Relaxed) {
        return;
    }
    let Ok(mut authored) = AUTHORED.lock() else { return };
    authored.push_back(super::event::lower_hex(logical_id));
    while authored.len() > RECENT_ARRIVALS {
        authored.pop_front();
    }
}
static RECENT: std::sync::Mutex<std::collections::VecDeque<Held>> =
    std::sync::Mutex::new(std::collections::VecDeque::new());
/// Whether a developer log has been attached in this process. Nothing is held before one is.
static LOGGING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Hold one message's contents and facts under the identifier of its relay event.
fn remember(
    event_id: &[u8; 32],
    logical_id: &[u8; 32],
    payload: &crate::envelope::payload::Payload,
    origin: Origin,
) {
    if !LOGGING.load(Ordering::Relaxed) {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let id = super::event::lower_hex(event_id);
        let Ok(mut recent) = RECENT.lock() else { return };
        if recent.iter().any(|held| held.id == id) {
            return;
        }
        let logical = super::event::lower_hex(logical_id);
        let again = origin != Origin::Received && recent.iter().any(|held| held.logical == logical);
        recent.push_back(Held {
            id,
            text: contents(logical_id, payload).to_string(),
            logical,
            facts: payload_facts(payload),
            origin,
            again,
            told: false,
        });
        let mut held: usize = recent.iter().map(|held| held.text.len()).sum();
        while recent.len() > RECENT_MESSAGES || held > RECENT_MESSAGE_BYTES {
            held -= recent.pop_front().map_or(0, |held| held.text.len());
        }
    }));
}

/// Whether a received message still wants a line. Members send each other's messages on again
/// in new envelopes, so one message arrives in several relay events and is told once, the
/// first time. A message written on this device is not news when another member sends it back.
fn received_line_due(recent: &std::collections::VecDeque<Held>, index: usize) -> bool {
    let held = &recent[index];
    if AUTHORED.lock().is_ok_and(|authored| authored.contains(&held.logical)) {
        return false;
    }
    !recent.iter().enumerate().any(|(other_index, other)| {
        other_index != index
            && other.logical == held.logical
            && (other.origin == Origin::Built || (other.origin == Origin::Received && other.told))
    })
}

/// What the log is still owed for an envelope that has just been opened.
enum Opening {
    /// A line saying the message was received.
    Received,
    /// A line saying the message was sent: the envelope is this device's own.
    Sent { passed_on: bool, again: bool, facts: ProtocolObservation },
    /// Nothing: its line is written, or it repeats a message already told, or no log is in
    /// reach and the line waits for one.
    Told,
}

fn claim_opened(event_id: &[u8; 32]) -> Opening {
    if current_observer().is_none() {
        return Opening::Told;
    }
    let id = super::event::lower_hex(event_id);
    let Ok(mut recent) = RECENT.lock() else { return Opening::Received };
    // Not held: nothing to compare with.
    let Some(index) = recent.iter().position(|held| held.id == id) else { return Opening::Received };
    if recent[index].told {
        return Opening::Told;
    }
    let due = recent[index].origin != Origin::Received || received_line_due(&recent, index);
    let held = &mut recent[index];
    held.told = true;
    match held.origin {
        Origin::Received if due => Opening::Received,
        Origin::Received => Opening::Told,
        Origin::Built => Opening::Sent { passed_on: false, again: held.again, facts: held.facts.clone() },
        Origin::PassedOn => Opening::Sent { passed_on: true, again: held.again, facts: held.facts.clone() },
    }
}

/// Whether the line for an envelope made on this device is still to be written, marking it
/// written. False with no log to write to, so that a later place can still write it.
fn claim_line(event_id: &[u8; 32]) -> bool {
    if current_observer().is_none() {
        return false;
    }
    let id = super::event::lower_hex(event_id);
    let Ok(mut recent) = RECENT.lock() else { return true };
    match recent.iter_mut().find(|held| held.id == id) {
        Some(held) if held.told => false,
        Some(held) => {
            held.told = true;
            true
        }
        // Not a message built or opened in this run: a saved one, queued again.
        None => first_replay(id),
    }
}

/// The events told to the log as replays of the saved outbox in this run: an event made before
/// the page was reloaded has nothing held under it to mark as told.
static REPLAYED: std::sync::Mutex<std::collections::VecDeque<String>> =
    std::sync::Mutex::new(std::collections::VecDeque::new());

/// Whether this is the first time in this run that a saved event is told, noting it.
fn first_replay(id: String) -> bool {
    let Ok(mut replayed) = REPLAYED.lock() else { return true };
    if replayed.contains(&id) {
        return false;
    }
    replayed.push_back(id);
    while replayed.len() > RECENT_ARRIVALS {
        replayed.pop_front();
    }
    true
}

/// What was noted when an envelope was made here.
struct Noted {
    facts: ProtocolObservation,
    /// The message inside, for an existing message put in a new envelope.
    sent_on: Option<String>,
    again: bool,
}

fn noted_facts(event_id: &[u8; 32]) -> Option<Noted> {
    let id = super::event::lower_hex(event_id);
    let recent = RECENT.lock().ok()?;
    recent.iter().find(|held| held.id == id).map(|held| Noted {
        facts: held.facts.clone(),
        sent_on: (held.origin == Origin::PassedOn).then(|| held.logical.clone()),
        again: held.again,
    })
}

/// The decrypted contents of the message a relay event carried, as JSON, if still held.
pub fn recent_message(event_id: &str) -> Option<String> {
    let wanted = event_id.to_ascii_lowercase();
    let recent = RECENT.lock().ok()?;
    recent.iter().find(|held| held.id == wanted).map(|held| held.text.clone())
}

// Which relay event carried which encrypted content, for the events that arrived lately. A wrap
// is opened from its content alone, so this is how the log names the event a message came in.
const RECENT_ARRIVALS: usize = 512;
type Arrivals = std::collections::VecDeque<([u8; 32], [u8; 32])>;
static ARRIVALS: std::sync::Mutex<Arrivals> = std::sync::Mutex::new(Arrivals::new());

fn content_digest(content: &str) -> [u8; 32] {
    use bitcoin::hashes::{sha256, Hash as _};
    sha256::Hash::hash(content.as_bytes()).to_byte_array()
}

/// Note the identifier and content of an event in a received `["EVENT", subscription, {...}]`.
fn note_arrival(raw: &[u8]) {
    if raw.len() > MAX_OBSERVED_FRAME_BYTES {
        return;
    }
    let Ok(Value::Array(values)) = serde_json::from_slice::<Value>(raw) else { return };
    if values.first().and_then(Value::as_str) != Some("EVENT") {
        return;
    }
    let Some(event) = values.get(2) else { return };
    let (Some(id), Some(content)) = (
        event.get("id").and_then(Value::as_str).and_then(identifier),
        event.get("content").and_then(Value::as_str),
    ) else {
        return;
    };
    note_event(&id, content);
}

/// Note which event carries this content, for a place that has the event in hand and is about
/// to open it. The first event seen with a content keeps it.
pub(crate) fn note_event(id: &[u8; 32], content: &str) {
    if !LOGGING.load(Ordering::Relaxed) {
        return;
    }
    let Ok(mut arrivals) = ARRIVALS.lock() else { return };
    let digest = content_digest(content);
    if arrivals.iter().any(|(held, _)| *held == digest) {
        return;
    }
    arrivals.push_back((digest, *id));
    while arrivals.len() > RECENT_ARRIVALS {
        arrivals.pop_front();
    }
}

/// A 32-byte identifier from its 64 hexadecimal characters.
fn identifier(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.is_ascii() {
        return None;
    }
    let mut bytes = [0u8; 32];
    for (index, pair) in text.as_bytes().chunks(2).enumerate() {
        bytes[index] = u8::from_str_radix(core::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(bytes)
}

/// The identifier of a signed message, read from the message itself. Only while a log exists.
fn seal_identity(seal: &[u8]) -> Option<[u8; 32]> {
    if !LOGGING.load(Ordering::Relaxed) {
        return None;
    }
    let value = serde_json::from_slice::<Value>(seal).ok()?;
    identifier(value.get("id")?.as_str()?)
}

/// Tell the developer log of a message opened from a relay event's content. The first opening
/// is the one told. A message this device sent, coming back from a relay, was told when it was
/// built and is not told again.
pub(crate) fn emit_opened(content: &str, opened: &crate::envelope::open::Opened) {
    if !LOGGING.load(Ordering::Relaxed) {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let digest = content_digest(content);
        let arrived = ARRIVALS
            .lock()
            .ok()
            .and_then(|arrivals| arrivals.iter().find(|(held, _)| *held == digest).map(|(_, id)| *id));
        // An event read back from this device's own store did not arrive in this session:
        // it is known by the identity of the signed message inside it.
        let event_id = arrived.unwrap_or(opened.logical_id);
        emit_authenticated(&event_id, &opened.logical_id, &opened.payload);
    }));
}

/// A message written out in full for reading: every field it carries, binary ones in
/// hexadecimal and a PSBT in base64 as wallets exchange it.
fn contents(logical_id: &[u8; 32], payload: &crate::envelope::payload::Payload) -> Value {
    use crate::envelope::payload::Payload;
    use crate::motion::sign_protocol::{decode_offer, Approval, Fragment};
    use bitcoin::base64::engine::general_purpose::STANDARD;
    use bitcoin::base64::Engine as _;
    let hex = super::event::lower_hex;
    let mut message = match payload {
        Payload::PsbtWithTerms {
            wallet_id,
            unsigned_txid,
            proposer_slot,
            memo,
            replaces,
            psbt,
            origin_stamp,
        } => serde_json::json!({
            "message": "proposal",
            "wallet_id": hex(wallet_id),
            "txid": unsigned_txid.to_string(),
            "proposer_seat": proposer_slot + 1,
            "memo": memo,
            "replaces": replaces.as_ref().map(ToString::to_string),
            "psbt": STANDARD.encode(psbt),
            "origin_stamp": hex(origin_stamp),
        }),
        Payload::ProposalLifecycle {
            wallet_id,
            unsigned_txid,
            origin_stamp,
            declines,
        } => serde_json::json!({
            "message": "proposal_update",
            "wallet_id": hex(wallet_id),
            "txid": unsigned_txid.to_string(),
            "origin_stamp": origin_stamp.as_deref().map(hex),
            "declines": declines.iter().map(|decline| hex(decline)).collect::<Vec<_>>(),
        }),
        Payload::P2mrSignatures {
            wallet_id,
            unsigned_txid,
            fragment,
        } => serde_json::json!({
            "message": "p2mr_signatures",
            "wallet_id": hex(wallet_id),
            "txid": unsigned_txid.to_string(),
            "fragment": hex(fragment),
        }),
        Payload::P2mrDeviceRecord { wallet_id, record } => serde_json::json!({
            "message": "p2mr_device_record",
            "wallet_id": hex(wallet_id),
            "record": hex(record),
        }),
        Payload::P2mrCheckpoint { wallet_id, sealed } => serde_json::json!({
            "message": "p2mr_checkpoint",
            "wallet_id": hex(wallet_id),
            "sealed": hex(sealed),
        }),
        Payload::FixedSigning {
            wallet_id,
            unsigned_txid,
            body,
        } => {
            let mut signing = if let Ok(approval) = Approval::decode(body) {
                serde_json::json!({
                    "message": "approval",
                    "manifest": hex(&approval.manifest),
                    "author_seat": approval.author + 1,
                    "contributions": approval.contributions.iter().map(|contribution| serde_json::json!({
                        "group": contribution.group,
                        "partial_signatures": contribution.partials.iter().map(|partial| hex(partial)).collect::<Vec<_>>(),
                    })).collect::<Vec<_>>(),
                })
            } else if let Ok(fragment) = Fragment::decode(body) {
                serde_json::json!({
                    "message": "manifest_fragment",
                    "author_seat": fragment.author + 1,
                    "object": hex(&fragment.object),
                    "object_bytes": fragment.length,
                    "part": fragment.index + 1,
                    "bytes": hex(&fragment.bytes),
                })
            } else if let Ok(offer) = decode_offer(body) {
                serde_json::json!({
                    "message": "nonce_offer",
                    "descriptor": serde_json::to_value(&offer.descriptor).unwrap_or(Value::Null),
                    "nonces": offer.nonces.iter().map(|nonce| hex(nonce)).collect::<Vec<_>>(),
                    "signature": hex(&offer.signature),
                })
            } else {
                // A kind this view has no layout for: its bytes as they are.
                serde_json::json!({
                    "message": if body.get(1) == Some(&7) { "checkpoint" } else { "signing" },
                    "body": hex(body),
                })
            };
            signing["wallet_id"] = Value::String(hex(wallet_id));
            signing["txid"] = if *unsigned_txid == <bitcoin::Txid as bitcoin::hashes::Hash>::all_zeros() {
                Value::Null
            } else {
                Value::String(unsigned_txid.to_string())
            };
            signing
        }
    };
    // The identity of the signed message inside the envelope, the same however often it is re-sent.
    message["message_id"] = Value::String(hex(logical_id));
    message
}

/// Capture bounded ACK explanation for a later owner event even with wire TRACE off.
pub(super) fn acknowledgement_metadata(raw: &[u8]) -> Option<MessageObservation> {
    OBSERVER
        .with(|current| current.borrow().is_some())
        .then(|| message_observation(raw))
        .flatten()
}

fn message_observation(raw: &[u8]) -> Option<MessageObservation> {
    if raw.len() > MAX_OBSERVED_FRAME_BYTES {
        return None;
    }
    let parsed: Value = serde_json::from_slice(raw).ok()?;
    let values = parsed.as_array()?;
    let name = values.first()?.as_str()?;
    let mut result = MessageObservation {
        name: match name {
            "EVENT" | "REQ" | "CLOSE" | "EOSE" | "OK" | "CLOSED" | "NOTICE" | "AUTH" => name,
            _ => "UNKNOWN",
        }
        .to_owned(),
        event_id: None,
        event_kind: None,
        subscription: None,
        accepted: None,
        relay_text: None,
        relay_text_original_bytes: None,
        relay_text_truncated: false,
        relay_text_escaped: false,
    };
    match name {
        "EVENT" | "AUTH" => {
            // AUTH's string form is a challenge. Never retain that string, nor
            // the tags in an outgoing AUTH event which repeat it.
            let event = if name == "EVENT" && values.get(1)?.is_string() {
                result.subscription = subscription(values.get(1));
                values.get(2)
            } else {
                values.get(1)
            };
            if let Some(event) = event.and_then(Value::as_object) {
                result.event_id = event.get("id").and_then(event_id);
                result.event_kind = event.get("kind").and_then(Value::as_u64);
            }
        }
        "REQ" | "CLOSE" | "EOSE" => {
            result.subscription = subscription(values.get(1));
        }
        "OK" if raw.len() <= super::grammar::MAX_CONTROL_MESSAGE_BYTES => {
            result.event_id = values.get(1).and_then(event_id);
            result.accepted = values.get(2).and_then(Value::as_bool);
            set_relay_text(&mut result, values.get(3));
        }
        "CLOSED" if raw.len() <= super::grammar::MAX_CONTROL_MESSAGE_BYTES => {
            result.subscription = subscription(values.get(1));
            set_relay_text(&mut result, values.get(2));
        }
        "NOTICE" if raw.len() <= super::grammar::MAX_CONTROL_MESSAGE_BYTES => {
            set_relay_text(&mut result, values.get(1));
        }
        _ => {}
    }
    Some(result)
}

fn event_id(value: &Value) -> Option<String> {
    let text = value.as_str()?;
    (text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| text.to_ascii_lowercase())
}

fn subscription(value: Option<&Value>) -> Option<String> {
    let text = value?.as_str()?;
    (text.len() <= 128).then(|| bounded_text(text, 128))
}

fn set_relay_text(result: &mut MessageObservation, value: Option<&Value>) {
    let Some(text) = value.and_then(Value::as_str) else {
        return;
    };
    let mut displayed = String::new();
    let mut consumed = 0;
    for character in text.chars() {
        let escaped = character.is_control()
            || matches!(character, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
        let piece = if escaped {
            character.escape_default().to_string()
        } else {
            character.to_string()
        };
        if displayed.len() + piece.len() > MAX_RELAY_TEXT_BYTES {
            break;
        }
        displayed.push_str(&piece);
        consumed += character.len_utf8();
        result.relay_text_escaped |= escaped;
    }
    result.relay_text_original_bytes = Some(text.len());
    result.relay_text_truncated = consumed < text.len();
    result.relay_text = Some(displayed);
}

fn bounded_text(text: &str, limit: usize) -> String {
    let mut result = String::new();
    for character in text.chars() {
        let character = if character.is_control()
            || matches!(character, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        {
            ' '
        } else {
            character
        };
        if result.len() + character.len_utf8() > limit {
            break;
        }
        result.push(character);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// The held messages are one store for the process, and a line left waiting goes to
    /// whichever log comes into reach next. Tests take turns so each sees only its own.
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
    fn alone() -> std::sync::MutexGuard<'static, ()> {
        ONE_AT_A_TIME.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    #[derive(Default)]
    struct Records(Mutex<Vec<RelayObservation>>);
    impl RelayObserver for Records {
        fn observe(&self, event: RelayObservation) {
            self.0.lock().unwrap().push(event);
        }
    }

    #[test]
    fn authenticated_subjects_correlate_fixed_sessions_without_exporting_contents() {
        let _alone = alone();
        use crate::envelope::payload::Payload;
        use crate::motion::sign_protocol::{Approval, Contribution};
        use bitcoin::hashes::Hash as _;
        let txid = bitcoin::Txid::from_byte_array([0x13; 32]);
        let payload = Payload::FixedSigning {
            wallet_id: [0x33; 32],
            unsigned_txid: txid,
            body: Approval {
                manifest: [0x36; 32],
                author: 0,
                contributions: vec![Contribution {
                    group: 3,
                    partials: vec![[0x38; 32]],
                }],
            }
            .encode()
            .unwrap(),
        };
        let records = Arc::new(Records::default());
        let _scope = observe_with(records.clone());
        emit_authenticated(&[0x41; 32], &[0x42; 32], &payload);
        let event = records.0.lock().unwrap()[0].clone();
        assert_eq!(event.action, RelayAction::EnvelopeAuthenticated);
        let protocol = event.protocol.unwrap();
        assert_eq!(protocol.txid, Some(txid.to_string()));
        assert_eq!(protocol.signing_session_id, Some("36".repeat(32)));
        assert_eq!(protocol.subject_id, Some("42".repeat(32)));
        assert_eq!(
            protocol.applied, None,
            "authentication is not semantic acceptance"
        );
        assert!(!format!("{protocol:?}").contains(&"38".repeat(32)));
        let global = Payload::FixedSigning {
            wallet_id: [0x33; 32],
            unsigned_txid: bitcoin::Txid::all_zeros(),
            body: vec![1, 3],
        };
        let facts = payload_facts(&global);
        assert_eq!((facts.txid, facts.signing_session_id), (None, None));
        assert_eq!(facts.payload, Some("nonce_offer"));
    }

    #[test]
    fn a_message_is_named_and_sized_without_its_contents() {
        let _alone = alone();
        use crate::envelope::payload::Payload;
        use crate::motion::sign_protocol::{Approval, Contribution};
        use bitcoin::hashes::Hash as _;
        let txid = bitcoin::Txid::from_byte_array([0x13; 32]);
        let proposal = payload_facts(&Payload::PsbtWithTerms {
            wallet_id: [1; 32],
            unsigned_txid: txid,
            proposer_slot: 1,
            memo: "rent for March".into(),
            replaces: None,
            psbt: vec![0x70; 412],
            origin_stamp: vec![9; 40],
        });
        assert_eq!(proposal.payload, Some("proposal"));
        assert_eq!(proposal.author_seat, Some(2));
        assert_eq!(proposal.psbt_bytes, Some(412));
        assert_eq!(proposal.memo_bytes, Some(14));
        assert_eq!(proposal.txid, Some(txid.to_string()));
        assert!(!format!("{proposal:?}").contains("rent"));

        let approval = payload_facts(&Payload::FixedSigning {
            wallet_id: [1; 32],
            unsigned_txid: txid,
            body: Approval {
                manifest: [0x36; 32],
                author: 0,
                contributions: vec![Contribution {
                    group: 3,
                    partials: vec![[0x38; 32]],
                }],
            }
            .encode()
            .unwrap(),
        });
        assert_eq!(approval.payload, Some("approval"));
        assert_eq!(approval.author_seat, Some(1));
        assert_eq!(approval.signature_groups, Some(1));
        assert!(!format!("{approval:?}").contains(&"38".repeat(32)));

        let update = payload_facts(&Payload::ProposalLifecycle {
            wallet_id: [1; 32],
            unsigned_txid: txid,
            origin_stamp: None,
            declines: vec![vec![1, 2, 3], vec![4]],
        });
        assert_eq!(update.payload, Some("proposal_update"));
        assert_eq!(update.declines, Some(2));
    }

    #[test]
    fn a_messages_contents_are_held_in_memory_and_stay_out_of_its_record() {
        let _alone = alone();
        use crate::envelope::payload::Payload;
        use bitcoin::hashes::Hash as _;
        let proposal = Payload::PsbtWithTerms {
            wallet_id: [1; 32],
            unsigned_txid: bitcoin::Txid::from_byte_array([0x13; 32]),
            proposer_slot: 1,
            memo: "rent for March".into(),
            replaces: None,
            psbt: vec![0x70; 6],
            origin_stamp: vec![9; 2],
        };
        let records = Arc::new(Records::default());
        let _scope = observe_with(records.clone());
        let seen = [0xd1; 32];
        emit_authenticated(&seen, &[0xd2; 32], &proposal);
        let held: Value = serde_json::from_str(&recent_message(&"D1".repeat(32)).unwrap()).unwrap();
        assert_eq!(held["message"], "proposal");
        assert_eq!(held["proposer_seat"], 2);
        assert_eq!(held["memo"], "rent for March");
        assert_eq!(held["psbt"], "cHBwcHBw");
        assert_eq!(held["message_id"], "d2".repeat(32));
        // The journal's record of the same message carries none of that, and there is one of it
        // however many places open the message and however many envelopes it arrives in.
        emit_authenticated(&seen, &[0xd2; 32], &proposal);
        emit_authenticated(&[0xd3; 32], &[0xd2; 32], &proposal);
        assert!(recent_message(&"d3".repeat(32)).is_some());
        // Counted by this message's own identity: the store is one for the process, so a line
        // another test left waiting can arrive here too.
        let ours: Vec<_> = records
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|line| line.protocol.as_ref().and_then(|p| p.subject_id.clone()) == Some("d2".repeat(32)))
            .cloned()
            .collect();
        let record = format!("{ours:?}");
        assert_eq!(ours.len(), 1);
        assert!(!record.contains("rent") && !record.contains("cHBwcHBw"));

        for n in 0..RECENT_MESSAGES as u32 {
            let mut id = [0xe0; 32];
            id[..4].copy_from_slice(&n.to_be_bytes());
            emit_prepared(&id, None, &proposal);
        }
        assert_eq!(recent_message(&"d1".repeat(32)), None, "the oldest message has been let go");
    }

    #[test]
    fn a_message_received_with_no_log_in_reach_gets_its_line_when_one_is() {
        let _alone = alone();
        use crate::envelope::payload::Payload;
        use bitcoin::hashes::Hash as _;
        let update = Payload::ProposalLifecycle {
            wallet_id: [1; 32],
            unsigned_txid: bitcoin::Txid::from_byte_array([0x15; 32]),
            origin_stamp: None,
            declines: vec![],
        };
        drop(observe_with(Arc::new(Records::default())));
        let id = [0xa7; 32];
        emit_authenticated(&id, &[0xa8; 32], &update);
        // The same message again, sent on by another member in an envelope of its own.
        emit_authenticated(&[0xa9; 32], &[0xa8; 32], &update);

        let records = Arc::new(Records::default());
        let _scope = observe_with(records.clone());
        // Any later line brings the waiting one with it, first.
        emit_protocol("", None, RelayAction::DeliveryBatchCommitted, None, ProtocolObservation::default);
        emit_protocol("", None, RelayAction::DeliveryBatchCommitted, None, ProtocolObservation::default);
        let told = records.0.lock().unwrap().clone();
        let ours: Vec<_> = told.iter().filter(|line| {
            line.protocol.as_ref().and_then(|p| p.event_id.clone()) == Some("a7".repeat(32))
        }).collect();
        assert_eq!(ours.len(), 1);
        assert!(!told.iter().any(|line| line.protocol.as_ref().and_then(|p| p.event_id.clone()) == Some("a9".repeat(32))));
        assert_eq!(ours[0].action, RelayAction::EnvelopeAuthenticated);
        assert_eq!(ours[0].protocol.as_ref().unwrap().payload, Some("proposal_update"));
        assert_eq!(ours[0].protocol.as_ref().unwrap().subject_id, Some("a8".repeat(32)));
        let first_other = told.iter().position(|line| line.action == RelayAction::DeliveryBatchCommitted).unwrap();
        let waiting = told.iter().position(|line| line.action == RelayAction::EnvelopeAuthenticated
            && line.protocol.as_ref().and_then(|p| p.event_id.clone()) == Some("a7".repeat(32))).unwrap();
        assert!(waiting < first_other);
    }

    #[test]
    fn a_message_that_arrives_in_two_envelopes_with_the_log_in_reach_is_told_once() {
        let _alone = alone();
        use crate::envelope::payload::Payload;
        use bitcoin::hashes::Hash as _;
        let update = Payload::ProposalLifecycle {
            wallet_id: [1; 32],
            unsigned_txid: bitcoin::Txid::from_byte_array([0x16; 32]),
            origin_stamp: None,
            declines: vec![],
        };
        let records = Arc::new(Records::default());
        let _scope = observe_with(records.clone());
        // First known only by its own identity, then by the envelope another member sent it in.
        emit_authenticated(&[0xb8; 32], &[0xb8; 32], &update);
        emit_authenticated(&[0xb9; 32], &[0xb8; 32], &update);
        let told = records.0.lock().unwrap().clone();
        let ours: Vec<_> = told
            .iter()
            .filter(|line| line.protocol.as_ref().and_then(|p| p.subject_id.clone()) == Some("b8".repeat(32)))
            .collect();
        assert_eq!(ours.len(), 1);
    }

    #[test]
    fn this_devices_own_envelope_coming_back_is_a_sent_line_and_never_a_received_one() {
        let _alone = alone();
        use crate::envelope::payload::Payload;
        use bitcoin::hashes::Hash as _;
        let update = Payload::ProposalLifecycle {
            wallet_id: [1; 32],
            unsigned_txid: bitcoin::Txid::from_byte_array([0x17; 32]),
            origin_stamp: None,
            declines: vec![],
        };
        // Another member's message, read from this device's store and then sent on in an
        // envelope of its own, all while a command ran with no log in reach.
        drop(observe_with(Arc::new(Records::default())));
        emit_authenticated(&[0xc1; 32], &[0xc1; 32], &update);
        emit_prepared(&[0xc2; 32], Some(&[0xc1; 32]), &update);

        let records = Arc::new(Records::default());
        let _scope = observe_with(records.clone());
        // The relay hands the envelope back.
        emit_authenticated(&[0xc2; 32], &[0xc1; 32], &update);
        emit_authenticated(&[0xc2; 32], &[0xc1; 32], &update);
        let told = records.0.lock().unwrap().clone();
        let lines: Vec<_> = told
            .iter()
            .filter_map(|line| {
                let protocol = line.protocol.as_ref()?;
                let id = protocol.event_id.clone()?;
                (id == "c1".repeat(32) || id == "c2".repeat(32)).then(|| (line.action, id))
            })
            .collect();
        assert_eq!(
            lines,
            vec![
                (RelayAction::EnvelopeAuthenticated, "c1".repeat(32)),
                (RelayAction::EnvelopePrepared, "c2".repeat(32)),
            ],
            "received once, then sent on once"
        );
        let sent_on = told.iter().find(|line| line.action == RelayAction::EnvelopePrepared
            && line.protocol.as_ref().and_then(|p| p.event_id.clone()) == Some("c2".repeat(32))).unwrap();
        assert_eq!(sent_on.protocol.as_ref().unwrap().reason.as_deref(), Some("envelope_sent_again"));

        // A message going out for the first time, in an envelope made from its retained
        // signed form, is not one sent again.
        emit_prepared(&[0xca; 32], Some(&[0xcb; 32]), &update);
        let told = records.0.lock().unwrap().clone();
        let first = told.iter().find(|line| line.protocol.as_ref().and_then(|p| p.event_id.clone()) == Some("ca".repeat(32))).unwrap();
        assert_eq!(first.protocol.as_ref().unwrap().reason.as_deref(), Some("local_envelope_prepared"));
    }

    #[test]
    fn a_message_written_here_is_not_news_when_another_member_sends_it_back() {
        let _alone = alone();
        use crate::envelope::payload::Payload;
        use bitcoin::hashes::Hash as _;
        let update = Payload::ProposalLifecycle {
            wallet_id: [1; 32],
            unsigned_txid: bitcoin::Txid::from_byte_array([0x18; 32]),
            origin_stamp: None,
            declines: vec![],
        };
        let records = Arc::new(Records::default());
        let _scope = observe_with(records.clone());
        let seal = format!(r#"{{"id":"{}","kind":13}}"#, "c5".repeat(32));
        emit_built(&[0xc4; 32], seal.as_bytes(), &update);
        // One written and signed here whose envelope the log never saw is known as well.
        note_authored(&[0xcc; 32]);
        emit_authenticated(&[0xcd; 32], &[0xcc; 32], &update);
        // The same message in another member's envelope, and then read from this device's store.
        emit_authenticated(&[0xc6; 32], &[0xc5; 32], &update);
        emit_authenticated(&[0xc5; 32], &[0xc5; 32], &update);
        // Any later line brings no waiting one with it either.
        emit_protocol("", None, RelayAction::DeliveryBatchCommitted, None, ProtocolObservation::default);
        let told = records.0.lock().unwrap().clone();
        let lines: Vec<_> = told
            .iter()
            .filter_map(|line| {
                let id = line.protocol.as_ref()?.event_id.clone()?;
                ["c4", "c5", "c6", "cc", "cd"].iter().any(|byte| id == byte.repeat(32)).then(|| (line.action, id))
            })
            .collect();
        assert_eq!(lines, vec![(RelayAction::EnvelopePrepared, "c4".repeat(32))]);
        let held: Value = serde_json::from_str(&recent_message(&"c4".repeat(32)).unwrap()).unwrap();
        assert_eq!(held["message_id"], "c5".repeat(32), "known by the identity of the message inside");
    }

    #[test]
    fn a_relays_answer_about_a_message_built_here_says_what_the_message_is() {
        let _alone = alone();
        use crate::envelope::payload::Payload;
        use bitcoin::hashes::Hash as _;
        let update = Payload::ProposalLifecycle {
            wallet_id: [1; 32],
            unsigned_txid: bitcoin::Txid::from_byte_array([0x19; 32]),
            origin_stamp: None,
            declines: vec![],
        };
        // Built while a command ran, with no log in reach, and never told at the queue.
        drop(observe_with(Arc::new(Records::default())));
        emit_prepared(&[0xc8; 32], None, &update);
        let records = Arc::new(Records::default());
        let _scope = observe_with(records.clone());
        emit_protocol("", None, RelayAction::PublicationAckApplied, None, || ProtocolObservation {
            event_id: Some("c8".repeat(32)),
            ..Default::default()
        });
        let told = records.0.lock().unwrap().clone();
        let answer = told.iter().find(|line| line.action == RelayAction::PublicationAckApplied
            && line.protocol.as_ref().and_then(|p| p.event_id.clone()) == Some("c8".repeat(32))).unwrap();
        assert_eq!(answer.protocol.as_ref().unwrap().payload, Some("proposal_update"));
    }

    #[test]
    fn a_message_built_with_no_log_in_reach_is_named_when_it_is_queued() {
        let _alone = alone();
        use crate::envelope::payload::Payload;
        use bitcoin::hashes::Hash as _;
        let update = Payload::ProposalLifecycle {
            wallet_id: [1; 32],
            unsigned_txid: bitcoin::Txid::from_byte_array([0x14; 32]),
            origin_stamp: None,
            declines: vec![vec![1]],
        };
        // A log exists in this process, but none is in reach while the command builds the message.
        drop(observe_with(Arc::new(Records::default())));
        let id = [0xf7; 32];
        emit_prepared(&id, None, &update);
        assert!(recent_message(&"f7".repeat(32)).is_some());

        let records = Arc::new(Records::default());
        let _scope = observe_with(records.clone());
        let queued = || ProtocolObservation {
            event_id: Some("f7".repeat(32)),
            reason: Some("durable_outbox_replay".into()),
            ..Default::default()
        };
        emit_queued(&id, queued);
        emit_queued(&id, queued);
        let told = records.0.lock().unwrap().clone();
        assert_eq!(told.len(), 1, "one line for the message");
        let protocol = told[0].protocol.clone().unwrap();
        assert_eq!(told[0].action, RelayAction::EnvelopePrepared);
        assert_eq!(protocol.payload, Some("proposal_update"));
        assert_eq!(protocol.declines, Some(1));
        assert_eq!(protocol.txid, Some(bitcoin::Txid::from_byte_array([0x14; 32]).to_string()));
        // It was made in this run and this is its first sending, not a replay of a saved one.
        assert_eq!(protocol.reason.as_deref(), Some("local_envelope_prepared"));
    }

    #[test]
    fn a_saved_message_queued_again_after_a_reload_is_told_once_as_a_replay() {
        let _alone = alone();
        let records = Arc::new(Records::default());
        let _scope = observe_with(records.clone());
        // Nothing is held under this event: it was made before the page was reloaded, and only
        // its encrypted bytes were saved.
        let id = [0xf9; 32];
        assert_eq!(recent_message(&"f9".repeat(32)), None);
        let queued = || ProtocolObservation {
            event_id: Some("f9".repeat(32)),
            subject_id: Some("fa".repeat(32)),
            reason: Some("durable_outbox_replay".into()),
            ..Default::default()
        };
        // The courier lets go of a row it could not send, and every refill queues it again.
        for _ in 0..3 {
            emit_queued(&id, queued);
        }
        let other = [0xfb; 32];
        emit_queued(&other, || ProtocolObservation {
            event_id: Some("fb".repeat(32)),
            reason: Some("durable_outbox_replay".into()),
            ..Default::default()
        });
        let told = records.0.lock().unwrap().clone();
        let ours: Vec<_> = told.iter().filter(|line| {
            line.protocol.as_ref().and_then(|p| p.event_id.clone()) == Some("f9".repeat(32))
        }).collect();
        assert_eq!(ours.len(), 1, "one line for the saved message");
        let protocol = ours[0].protocol.clone().unwrap();
        assert_eq!(ours[0].action, RelayAction::EnvelopePrepared);
        // Its kind cannot be read from the saved bytes; the reason says what the line is.
        assert_eq!(protocol.payload, None);
        assert_eq!(protocol.reason.as_deref(), Some("durable_outbox_replay"));
        assert_eq!(protocol.subject_id, Some("fa".repeat(32)));
        // Another saved message still gets its own line.
        assert!(told.iter().any(|line| {
            line.protocol.as_ref().and_then(|p| p.event_id.clone()) == Some("fb".repeat(32))
        }));
    }

    #[test]
    fn actual_refusal_prose_survives_without_changing_protocol_classification() {
        let _alone = alone();
        let id = "ab".repeat(32);
        let raw = format!(r#"["OK","{id}",false,"some operator reason: retry later"]"#);
        let observation = message_observation(raw.as_bytes()).unwrap();
        assert_eq!(observation.event_id, Some(id));
        assert_eq!(observation.accepted, Some(false));
        assert_eq!(
            observation.relay_text.as_deref(),
            Some("some operator reason: retry later")
        );
        assert!(matches!(
            super::super::grammar::parse(raw.as_bytes()),
            Ok(super::super::grammar::RelayMessage::Ok {
                rejection: Some(super::super::outbox::Rejection::Other),
                ..
            })
        ));
    }

    #[test]
    fn payloads_filters_and_auth_challenges_are_never_retained() {
        let _alone = alone();
        let id = "12".repeat(32);
        for raw in [
            format!(
                r#"["EVENT",{{"id":"{id}","kind":1059,"content":"SECRET_PAYLOAD","tags":[["p","SECRET_TAG"]]}}]"#
            ),
            format!(
                r#"["AUTH",{{"id":"{id}","kind":22242,"tags":[["challenge","SECRET_CHALLENGE"]]}}]"#
            ),
            r#"["AUTH","SECRET_CHALLENGE"]"#.to_owned(),
            r#"["REQ","rtf-123",{"authors":["SECRET_FILTER"]}]"#.to_owned(),
        ] {
            let observation = message_observation(raw.as_bytes()).unwrap();
            assert!(!format!("{observation:?}").contains("SECRET"));
        }
    }

    #[test]
    fn relay_text_is_bounded_unicode_and_controls_cannot_escape_the_row() {
        let _alone = alone();
        let raw = serde_json::to_vec(&serde_json::json!([
            "NOTICE",
            format!("a\nb\u{1b}[31m\u{202e}{}", "雪".repeat(1_100))
        ]))
        .unwrap();
        let metadata = message_observation(&raw).unwrap();
        assert!(metadata.relay_text_truncated);
        assert!(metadata.relay_text_escaped);
        assert_eq!(
            metadata.relay_text_original_bytes,
            Some("a\nb\u{1b}[31m\u{202e}".len() + 3_300)
        );
        let observed = metadata.relay_text.unwrap();
        assert!(observed.len() <= MAX_RELAY_TEXT_BYTES);
        assert!(observed.starts_with(r"a\nb\u{1b}[31m\u{202e}"));
        assert!(!observed.chars().any(char::is_control));
        assert!(message_observation(&vec![b' '; MAX_OBSERVED_FRAME_BYTES + 1]).is_none());
        assert!(message_observation(b"not json").is_none());
    }

    #[test]
    fn capture_filter_skips_wire_projection_and_visible_escapes_are_distinct() {
        let _alone = alone();
        struct Disabled;
        impl RelayObserver for Disabled {
            fn enabled(&self, _: RelayAction) -> bool {
                false
            }
            fn observe(&self, _: RelayObservation) {
                panic!("disabled capture emitted a record");
            }
        }
        let _scope = observe_with(Arc::new(Disabled));
        emit(
            "wss://relay",
            Some(1),
            RelayAction::Received,
            Some(b"not JSON"),
            None,
        );
        emit_protocol(
            "wss://relay",
            Some(1),
            RelayAction::PublicationAckApplied,
            None,
            || panic!("disabled capture evaluated expensive fields"),
        );
        let newline = message_observation(br#"["NOTICE","a\nb"]"#).unwrap();
        let space = message_observation(br#"["NOTICE","a b"]"#).unwrap();
        assert_ne!(newline.relay_text, space.relay_text);
        assert!(newline.relay_text_escaped);
        assert!(!space.relay_text_escaped);
    }

    #[test]
    fn nested_scopes_restore_and_do_not_capture_other_threads() {
        let _alone = alone();
        let outer = Arc::new(Records::default());
        let inner = Arc::new(Records::default());
        {
            let _outer = observe_with(outer.clone());
            emit("wss://relay", None, RelayAction::Connecting, None, None);
            {
                let _inner = observe_with(inner.clone());
                emit("wss://relay", None, RelayAction::Connected, None, None);
            }
            std::thread::spawn(|| emit("wss://other", None, RelayAction::Connecting, None, None))
                .join()
                .unwrap();
            emit("wss://relay", None, RelayAction::ReadFailed, None, None);
        }
        emit("wss://relay", None, RelayAction::Connecting, None, None);
        assert_eq!(outer.0.lock().unwrap().len(), 2);
        assert_eq!(inner.0.lock().unwrap().len(), 1);
    }

    #[test]
    fn a_panicking_or_reentrant_sink_cannot_change_the_transport_result() {
        let _alone = alone();
        struct Panicking;
        impl RelayObserver for Panicking {
            fn observe(&self, _: RelayObservation) {
                let _nested = observe_with(Arc::new(Records::default()));
                panic!("broken developer sink");
            }
        }
        let outer = Arc::new(Records::default());
        let _outer = observe_with(outer.clone());
        {
            let _bad = observe_with(Arc::new(Panicking));
            emit("wss://relay", None, RelayAction::Connecting, None, None);
        }
        emit("wss://relay", None, RelayAction::Connected, None, None);
        assert_eq!(outer.0.lock().unwrap().len(), 1);
    }
    #[test]
    fn relay_references_hide_credentials_without_truncating_distinct_routes() {
        let _alone = alone();
        #[derive(Default)]
        struct Sink(std::sync::Mutex<Vec<String>>);
        impl RelayObserver for Sink {
            fn observe(&self, event: RelayObservation) {
                self.0.lock().unwrap().push(event.relay);
            }
        }
        let sink = Arc::new(Sink::default());
        let _guard = observe_with(sink.clone());
        let prefix = format!("wss://private-credential@relay.example/{}", "x".repeat(800));
        emit(
            &format!("{prefix}/one"),
            Some(1),
            RelayAction::ConnectFailed,
            None,
            None,
        );
        emit(
            &format!("{prefix}/two"),
            Some(1),
            RelayAction::Connected,
            None,
            None,
        );
        let rows = sink.0.lock().unwrap();
        assert_eq!(rows.len(), 2);
        assert_ne!(rows[0], rows[1]);
        assert!(rows.iter().all(|s| s.starts_with("opaque:endpoint:")
            && !s.contains("private-credential")
            && s.len() < 128));
    }
}
