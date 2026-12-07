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
            if !observer.enabled(action) {
                return;
            }
            let message = message_observation(raw);
            let event_id = message
                .as_ref()
                .and_then(|metadata| metadata.event_id.clone());
            observer.observe(RelayObservation {
                relay: crate::app::diagnostic::privacy::endpoint(relay),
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
                action,
                bytes: 0,
                message: message.cloned(),
                failure: None,
                connection_id,
                protocol: Some(build()),
            });
        }));
    }
}

/// Emit only bounded public identities. Decoding is diagnostic-only, lazy, and
/// isolated by emit_protocol; neither an error nor a panic changes admission.
pub(crate) fn emit_authenticated(
    event_id: &[u8; 32],
    logical_id: &[u8; 32],
    payload: &crate::envelope::payload::Payload,
) {
    emit_protocol("", None, RelayAction::EnvelopeAuthenticated, None, || {
        let (txid, signing_session_id) = authenticated_subject(payload);
        ProtocolObservation {
            event_id: Some(super::event::lower_hex(event_id)),
            subject_id: Some(super::event::lower_hex(logical_id)),
            txid,
            signing_session_id,
            ..Default::default()
        }
    });
}

pub(crate) fn emit_prepared(
    event_id: &[u8; 32],
    logical_id: Option<&[u8; 32]>,
    payload: &crate::envelope::payload::Payload,
) {
    emit_protocol("", None, RelayAction::EnvelopePrepared, None, || {
        let (txid, signing_session_id) = authenticated_subject(payload);
        ProtocolObservation {
            event_id: Some(super::event::lower_hex(event_id)),
            subject_id: logical_id.map(|id| super::event::lower_hex(id)),
            txid,
            signing_session_id,
            reason: Some("local_envelope_prepared".into()),
            ..Default::default()
        }
    });
}

fn authenticated_subject(
    payload: &crate::envelope::payload::Payload,
) -> (Option<String>, Option<String>) {
    use crate::envelope::payload::Payload;
    use crate::motion::sign_protocol::{Approval, Fragment};
    use bitcoin::hashes::Hash as _;
    let (txid, session) = match payload {
        Payload::FixedSigning {
            unsigned_txid,
            body,
            ..
        } => {
            let session = Approval::decode(body)
                .ok()
                .map(|a| a.manifest)
                .or_else(|| Fragment::decode(body).ok().map(|f| f.object));
            (
                (*unsigned_txid != bitcoin::Txid::all_zeros()).then_some(unsigned_txid),
                session.map(|id| super::event::lower_hex(&id)),
            )
        }
        Payload::PsbtWithTerms { unsigned_txid, .. }
        | Payload::ProposalLifecycle { unsigned_txid, .. } => (Some(unsigned_txid), None),
    };
    (txid.map(ToString::to_string), session)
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

    #[derive(Default)]
    struct Records(Mutex<Vec<RelayObservation>>);
    impl RelayObserver for Records {
        fn observe(&self, event: RelayObservation) {
            self.0.lock().unwrap().push(event);
        }
    }

    #[test]
    fn authenticated_subjects_correlate_fixed_sessions_without_exporting_contents() {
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
        assert_eq!(authenticated_subject(&global), (None, None));
    }

    #[test]
    fn actual_refusal_prose_survives_without_changing_protocol_classification() {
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
