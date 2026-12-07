//! Bounded, typed Electrum failure facts; never serializes RPC requests or responses wholesale.

use electrum_client;

use roundtable::table::seams::{BroadcastOutcome, BroadcastRejectReason};
use serde::{Deserialize, Serialize};

const PREFIX: &str = "roundtable-electrum-v1:";
const MAX_REPLY_BYTES: usize = 512;

/// Classify only a definite protocol reply. A timeout mixed with a server
/// refusal remains unknown because another attempt may have reached a node.
/// Server prose is never retained as a payment status.

pub(crate) fn classify_broadcast_error(error: &electrum_client::Error) -> BroadcastOutcome {
    classify_broadcast_error_at_depth(error, 0)
}

fn classify_broadcast_error_at_depth(
    error: &electrum_client::Error,
    depth: usize,
) -> BroadcastOutcome {
    use electrum_client::Error as E;
    if depth > 4 {
        return BroadcastOutcome::Unknown;
    }
    match error {
        E::Protocol(value) => {
            use crate::electrum::BroadcastError as B;
            match B::from_error(value) {
                Some(B::AlreadyKnown) => BroadcastOutcome::Accepted,
                Some(B::NonFinal) => BroadcastOutcome::Rejected(BroadcastRejectReason::NonFinal),
                Some(B::FeePolicy) => BroadcastOutcome::Rejected(BroadcastRejectReason::FeePolicy),
                Some(B::InputsUnavailable) => {
                    BroadcastOutcome::Rejected(BroadcastRejectReason::InputsUnavailable)
                }
                Some(B::Other) => BroadcastOutcome::Rejected(BroadcastRejectReason::Other),
                None => BroadcastOutcome::Unknown,
            }
        }

        E::AllAttemptsErrored(errors) if !errors.is_empty() => {
            let mut all_rejected = true;
            let mut reason = None;
            for error in errors {
                match classify_broadcast_error_at_depth(error, depth + 1) {
                    BroadcastOutcome::Accepted => return BroadcastOutcome::Accepted,
                    BroadcastOutcome::Rejected(found) => {
                        reason = Some(if reason.is_none_or(|prior| prior == found) {
                            found
                        } else {
                            BroadcastRejectReason::Other
                        });
                    }
                    BroadcastOutcome::Unknown => all_rejected = false,
                }
            }
            if all_rejected {
                BroadcastOutcome::Rejected(reason.unwrap_or(BroadcastRejectReason::Other))
            } else {
                BroadcastOutcome::Unknown
            }
        }
        _ => BroadcastOutcome::Unknown,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ElectrumFailure {
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rpc_code: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rpc_message: Option<String>,
    pub rpc_message_truncated: bool,
    pub attempts: u32,
}

impl ElectrumFailure {
    pub(crate) fn capture(error: &electrum_client::Error) -> Self {
        Self::capture_depth(error, 0)
    }
    fn capture_depth(error: &electrum_client::Error, depth: usize) -> Self {
        use electrum_client::Error as E;
        let mut result = Self {
            reason: "electrum_error".into(),
            rpc_code: None,
            rpc_message: None,
            rpc_message_truncated: false,
            attempts: 1,
        };
        result.reason = match error {
            E::IOError(error) => io_reason(error.kind()),
            E::SharedIOError(error) => io_reason(error.kind()),
            E::Protocol(value) => {
                result.rpc_code = value.get("code").and_then(serde_json::Value::as_i64);
                if let Some(message) = value.get("message").and_then(serde_json::Value::as_str) {
                    let mut end = message.len().min(MAX_REPLY_BYTES);
                    while !message.is_char_boundary(end) {
                        end -= 1;
                    }
                    result.rpc_message = Some(message[..end].to_owned());
                    result.rpc_message_truncated = end != message.len();
                }
                "rpc_error"
            }
            E::AllAttemptsErrored(errors) if depth < 4 => {
                if let Some(last) = errors.last() {
                    result = Self::capture_depth(last, depth + 1);
                }
                result.attempts = u32::try_from(errors.len()).unwrap_or(u32::MAX);
                return result;
            }
            E::AllAttemptsErrored(_) => "attempts_exhausted",
            E::JSON(_) => "invalid_json",
            E::Hex(_) | E::Bitcoin(_) => "invalid_bitcoin_data",
            E::InvalidResponse(_) => "invalid_response",
            E::InvalidDNSNameError(_) | E::MissingDomain => "invalid_server_name",

            E::CouldntLockReader => "reader_busy",
            E::Mpsc => "connection_worker_unavailable",
            E::AlreadySubscribed(_) => "already_subscribed",
            E::NotSubscribed(_) => "not_subscribed",
            E::Message(_) => "client_error",
        }
        .to_owned();
        result
    }
    pub(crate) fn encode(&self) -> String {
        format!(
            "{PREFIX}{}",
            serde_json::to_string(self).expect("failure fields serialize")
        )
    }
    pub(crate) fn decode(text: &str) -> Option<Self> {
        let raw = text.strip_prefix(PREFIX)?;
        if raw.len() > 4_096 {
            return None;
        }
        let value: Self = serde_json::from_str(raw).ok()?;
        if value.reason.len() > 64
            || !value
                .reason
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c == b'_')
            || value
                .rpc_message
                .as_ref()
                .is_some_and(|s| s.len() > MAX_REPLY_BYTES)
        {
            return None;
        }
        Some(value)
    }
}
fn io_reason(kind: std::io::ErrorKind) -> &'static str {
    use std::io::ErrorKind as K;
    match kind {
        K::TimedOut | K::WouldBlock => "timeout",
        K::ConnectionRefused => "connection_refused",
        K::ConnectionReset => "connection_reset",
        K::ConnectionAborted => "connection_aborted",
        K::NotConnected => "not_connected",
        K::UnexpectedEof => "connection_closed",
        K::BrokenPipe => "broken_pipe",
        K::AddrNotAvailable | K::NotFound => "address_unavailable",
        _ => "io_error",
    }
}
