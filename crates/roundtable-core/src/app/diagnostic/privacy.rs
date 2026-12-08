//! Version 1 diagnostic disclosure policy, independent of storage and transport.
//!
//! Retains approved structured facts and public correlation IDs, never free-form
//! prose or unknown field names. Opaque references preserve equality, not anonymity:
//! low-entropy values can be guessed and public transaction/table IDs remain public.
//! This projection grants no protocol, signing, storage or export authority.
use bitcoin::hashes::{sha256, Hash, HashEngine};
use serde_json::{Map, Value};

fn hex(value: &str, size: usize) -> bool {
    value.len() == size && value.bytes().all(|c| c.is_ascii_hexdigit())
}
/// Accept only an actual public 32-byte identifier. Never invent a replacement txid.
pub fn public_id(value: &str) -> Option<String> {
    hex(value, 64).then(|| value.to_ascii_lowercase())
}
/// Domain-separated, idempotent equality reference. Domain is a local schema key.
pub fn opaque(domain: &str, value: &str) -> String {
    let prefix = format!("opaque:{domain}:");
    if value.strip_prefix(&prefix).is_some_and(|s| hex(s, 64)) {
        return value.to_ascii_lowercase();
    }
    let mut engine = sha256::Hash::engine();
    engine.input(b"roundtable-diagnostic-privacy-v1\0");
    engine.input(domain.as_bytes());
    engine.input(&[0]);
    engine.input(value.as_bytes());
    format!("{prefix}{}", sha256::Hash::from_engine(engine))
}
/// Host labels are not assumed to be public IDs. Canonical public IDs stay readable.
pub fn correlation(domain: &str, value: &str) -> String {
    let uuid = value.len() == 36
        && value.bytes().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        });
    if (domain == "table" && hex(value, 64))
        || (matches!(domain, "operation" | "run") && (hex(value, 32) || uuid))
    {
        value.to_ascii_lowercase()
    } else {
        opaque(domain, value)
    }
}
/// Never expose credentials, URL routes, ports or non-URL filesystem paths.
/// Exact inputs have distinct references; stripping routes would conflate recovery.
pub fn endpoint(value: &str) -> String {
    opaque("endpoint", value)
}
/// The host of a relay or Electrum URL, and nothing else of it: the one part a person reading
/// the log needs to tell one server from another. A URL that carries credentials gives no
/// name at all, and neither does anything that is not a plain host name or IPv4 address.
pub fn server_name(value: &str) -> Option<String> {
    let (scheme, rest) = value.split_once("://")?;
    if !matches!(scheme, "ws" | "wss" | "tcp" | "ssl" | "http" | "https") {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.contains('@') {
        return None;
    }
    let host = authority.rsplit_once(':').map_or(authority, |(host, port)| {
        if port.bytes().all(|c| c.is_ascii_digit()) {
            host
        } else {
            authority
        }
    });
    host_name(host).then(|| host.to_ascii_lowercase())
}
fn host_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

pub fn operation(value: &str) -> bool {
    matches!(
        value,
        "balance"
            | "transaction"
            | "transaction.broadcast"
            | "session"
            | "wallet.scan"
            | "wallet.record_broadcast"
            | "wallet.sync"
            | "wallet.refresh"
            | "wallet.recovery_scan"
            | "chain.refresh"
            | "execution.refresh"
            | "delivery.resume"
            | "relay.drive"
            | "relay.deliver"
            | "relay.continue-signing"
            | "relay.continue-public-inbox"
            | "backend.connect"
            | "backend.health"
            | "backend.request"
            | "payment.open"
            | "payment.review"
            | "payment.prepare"
            | "payment.prepare_replacement"
            | "payment.approve"
            | "frost.attempt"
            | "musig2.attempt"
            | "payment.preparation_boundary"
            | "payment.preparation_review_boundary"
            | "broadcast.review"
            | "command.execute"
            | "command.preflight"
            | "formation.approve"
            | "formation.reject"
            | "formation.retry"
            | "formation.recovery_verify"
    )
}
pub fn outcome(value: &str) -> Option<String> {
    matches!(
        value,
        "started"
            | "completed"
            | "failed"
            | "canceled"
            | "unknown"
            | "unavailable"
            | "refused"
            | "rejected"
            | "retrying"
            | "deferred"
            | "observed"
            | "confirmed"
            | "unconfirmed"
            | "connected"
            | "written"
            | "committed"
            | "pending"
            | "accepted"
            | "ready"
            | "acknowledged"
    )
    .then(|| value.into())
}
pub fn evidence(value: &str) -> Option<String> {
    matches!(
        value,
        "host_lifecycle"
            | "backend_acknowledgement"
            | "backend_observation"
            | "local_receipt"
            | "wallet_sync_result"
            | "wallet_projection"
            | "local_operation"
            | "committed_state_projection"
            | "transport_observation"
            | "socket_write"
            | "unverified_wire_observation"
            | "protocol_grammar"
            | "local_envelope_prepared"
            | "authenticated_envelope"
            | "ledger_transaction_committed"
            | "courier_state"
            | "courier_state_applied"
            | "connection_state_applied"
    )
    .then(|| value.into())
}
pub fn event(value: &str) -> String {
    let known = matches!(
        value,
        "app.started"
            | "app.shutdown"
            | "app.foreground"
            | "app.background"
            | "worker.queued"
            | "worker.started"
            | "worker.completed"
            | "worker.failed"
            | "worker.deferred"
            | "faucet.requested"
            | "faucet.unanswered"
            | "faucet.unsent"
            | "journal.unclean_end"
            | "journal.started"
            | "journal.stopped"
            | "journal.loss"
            | "journal.persistence_recovered"
            | "capture.changed"
            | "capture.expired"
            | "diagnostic.repeated"
            | "diagnostic.recovered"
            | "formation.state_observed"
            | "formation.state_changed"
            | "signing.state_observed"
            | "signing.state_changed"
            | "signing_data.record_refused"
            | "connection.started"
            | "connection.connected"
            | "connection.failed"
            | "connection.read_failed"
            | "nostr.socket_written"
            | "nostr.reply_observed"
            | "nostr.socket_write_failed"
            | "nostr.message_validated"
            | "nostr.message_rejected"
            | "envelope.prepared"
            | "envelope.authenticated"
            | "delivery.batch_committed"
            | "publication.attempted"
            | "publication.ack_applied"
            | "publication.ack_ignored"
            | "authentication.ack_applied"
            | "transaction.submission_acknowledged"
    ) || value
        .rsplit_once('.')
        .is_some_and(|(op, status)| operation(op) && outcome(status).is_some());
    if known {
        value.into()
    } else {
        opaque("event", value)
    }
}

const WORKER_CODES: &[&str] = &[
    "database",
    "invalid_input",
    "protocol",
    "signing",
    "electrum",
    "internal",
    "unsupported_profile",
    "recovery_custody_mismatch",
    "wrong_roundtable_file",
    "unexpected",
    "execution.CANCELED",
    "execution.DEADLINE",
    "execution.DEFERRED",
    "execution.LIMITED",
    "execution.NEEDS_RECONCILE",
];
/// Compatibility host messages end in a closed worker-failure category. Extract
/// only that exact category; the surrounding prose never becomes record content.
pub fn worker_failure(message: &str) -> Option<&str> {
    let code = message.strip_suffix(')')?.rsplit_once('(')?.1;
    WORKER_CODES.contains(&code).then_some(code)
}

/// The host's table loops (V3RoundtableRepository: executionTurns) and its whole run ("runtime").
const WORKER_LOOPS: &[&str] = &[
    "relay",
    "signing",
    "public-inbox",
    "chain",
    "wallet",
    "projection",
    "invitation",
    "runtime",
];
/// Which of the host's workers failed, from its fixed wording: "<loop> loop stopped (code)",
/// "Relay work failed (code)" or "Bitcoin work failed (code)". Any other message, or a loop
/// not in the closed list, gives nothing.
pub fn worker_loop(message: &str) -> Option<&'static str> {
    worker_failure(message)?;
    match message.rsplit_once(" (")?.0 {
        "Relay work failed" => Some("relay-work"),
        "Bitcoin work failed" => Some("bitcoin-work"),
        "chain work deferred" => Some("chain"),
        "wallet work deferred" => Some("wallet"),
        head => {
            let name = head.strip_suffix(" loop stopped")?;
            WORKER_LOOPS.iter().copied().find(|known| *known == name)
        }
    }
}

fn attempt_step(value: &str) -> bool {
    matches!(
        value,
        "start"
            | "asking"
            | "answered"
            | "planned"
            | "reserved"
            | "saving_record"
            | "publishing"
            | "reading_back"
            | "confirmed"
            | "recording"
            | "ready"
            | "entering"
            | "entered"
            | "computed"
            | "saving"
            | "stopped"
            | "failed"
            | "idle"
    )
}
fn code(key: &str, value: &str) -> Option<String> {
    let known = match key {
        "failure_code" => return WORKER_CODES.contains(&value).then(|| value.into()),
        "worker_loop" => {
            return (WORKER_LOOPS.contains(&value)
                || matches!(value, "relay-work" | "bitcoin-work"))
            .then(|| value.into())
        }
        "scheme" => matches!(value, "script" | "musig2" | "frost"),
        "network" => matches!(value, "regtest" | "signet" | "mutinynet"),
        // What kind of table message an envelope carries (socket/observation.rs, payload_facts).
        "payload" => matches!(
            value,
            "proposal"
                | "proposal_update"
                | "approval"
                | "manifest_fragment"
                | "nonce_offer"
                | "checkpoint"
                | "signing"
        ),
        // The bundle's own identifier (web/page/hosting/make-folder.sh), or an unpackaged build.
        "build" => value == "development" || (value.len() == 16 && hex(value, 16)),
        // Only ever written by the projection itself, from `server_name`.
        "server" => return host_name(value).then(|| value.to_ascii_lowercase()),
        "mode" => matches!(value, "full_scan" | "incremental" | "none"),
        "measurement_scope" => value == "last_persisted_backend_update",
        "message" => matches!(
            value,
            "EVENT"
                | "REQ"
                | "CLOSE"
                | "OK"
                | "EOSE"
                | "CLOSED"
                | "NOTICE"
                | "AUTH"
                | "COUNT"
                | "UNKNOWN"
        ),
        "direction" => matches!(value, "local" | "inbound" | "outbound"),
        "level" => matches!(
            value,
            "trace" | "debug" | "info" | "warn" | "error"
        ),
        "operation" => operation(value),
        "event" | "previous_event" => return Some(event(value)),
        "error_category" => matches!(
            value,
            "invalid_input"
                | "database"
                | "protocol"
                | "unsupported_profile"
                | "signing"
                | "electrum"
                | "execution"
                | "internal"
                | "storage"
                | "persistence"
        ),
        "failure_phase" => matches!(
            value,
            "Configuration"
                | "Dns"
                | "Tcp"
                | "Tls"
                | "WebSocket"
                | "Read"
                | "Write"
                | "Authentication"
                | "History"
                | "Publication"
                | "Unspecified"
        ),
        "failure_kind" => matches!(
            value,
            "Unavailable"
                | "Failed"
                | "Timeout"
                | "Closed"
                | "Protocol"
                | "Limit"
                | "Entropy"
                | "Refused"
                | "Unknown"
        ),
        "phase" => matches!(
            value,
            "ReviewRequired"
                | "WaitingForOthers"
                | "Finalizing"
                | "Broadcast"
                | "Confirmed"
                | "InputAlreadySpent"
                | "CannotComplete"
                | "StoppedHere"
                | "Unknown"
        ),
        "failure" => matches!(
            value,
            "WalletAlreadyPresent"
                | "SeatConflict"
                | "ConflictingDraft"
                | "ForeignApproval"
                | "UnsupportedSize"
        ),
        "backup_state" => matches!(
            value,
            "Required" | "Exporting" | "Verifying" | "Verified" | "Failed"
        ),
        "state" => matches!(
            value,
            "ready"
                | "unavailable"
                | "waiting"
                | "prepared"
                | "complete"
                | "failed"
                | "approved"
                | "needs_approval"
                | "preparing"
                | "waiting_for_nonces"
                | "waiting_for_signatures"
                | "needs_chain_refresh"
                | "needs_unlock"
                | "paused"
                | "closed"
                | "resource_unavailable"
                | "completion_unavailable"
                | "local_fault"
        ),
        // One signing attempt's own record: how it ended, the step it had
        // reached, and each step with its time. Closed words and numbers only.
        "attempt_ending" => matches!(
            value,
            "finished"
                | "deadline"
                | "relay_connection"
                | "host_signal"
                | "writer_ended"
                | "flight_ended"
                | "connection_ended"
                | "owner_ended"
                | "exchange_failed"
                | "session_ended"
                | "payment_closed"
                | "key_material_read_failed"
                | "error"
                | "dropped"
        ),
        "attempt_exchange_failure" => matches!(
            value,
            "binding"
                | "closed"
                | "incomplete"
                | "authentication"
                | "refused"
                | "capacity"
                | "entropy"
                | "transport"
                | "storage"
        ),
        "attempt_step" => attempt_step(value),
        "attempt_steps" => {
            value.len() <= 1024
                && value.split(' ').all(|part| {
                    part.split_once('@').is_some_and(|(step, at)| {
                        attempt_step(step)
                            && !at.is_empty()
                            && at.len() <= 10
                            && at.bytes().all(|b| b.is_ascii_digit())
                    })
                })
        }
        "chain_step" => matches!(
            value,
            "acquire_owner"
                | "read_proposals"
                | "sample_backend"
                | "apply_chain"
                | "progress_signing"
                | "project_motions"
                | "dispatch"
                | "project_status"
        ),
        "stage" => matches!(
            value,
            "WaitingParticipants"
                | "WaitingApprovals"
                | "CertifiedHandoff"
                | "Ready"
                | "Stopped"
                | "Canceled"
                | "WaitingMembers"
                | "AgreeingSetup"
                | "KeyContributions"
                | "KeyConfirmations"
                | "VerifyingRecovery"
                | "ReviewWallet"
                | "FinalAgreement"
                | "RecoveryRequired"
                | "sync_wallet"
                | "wallet_open"
                | "reserved_inputs"
                | "build_candidate"
                | "commit_candidate"
                | "review_payment"
                | "payment_projection"
                | "project_motions"
                | "member"
                | "review"
                | "approve"
                | "musig2"
                | "frost"
        ),
        "status" | "execution_status" | "invocation" => matches!(
            value,
            "Deadline"
                | "Limited"
                | "NeedsReconcile"
                | "NotFound"
                | "NotStarted"
                | "MayHaveStarted"
                | "NotInvoked"
                | "Invoked"
                | "Completed"
                | "Stopped"
                | "Deferred"
                | "Canceled"
                | "TimedOut"
                | "Superseded"
                | "Failed"
                | "Pending"
                | "Unknown"
                | "Running"
                | "Interrupted"
        ),
        "reason" | "reason_code" | "rejection_code" => known_reason(value),
        "execution_boundary" | "boundary" | "rpc_method" => BOUNDARIES.contains(&value),
        "omitted" => value == "serialized_record_budget",
        _ => return None,
    };
    Some(if known {
        value.into()
    } else {
        opaque(key, value)
    })
}

// Explicit local code registries; an unknown value becomes an opaque reference,
// never a newly inferred status. Adding a producer requires reviewing its schema.
pub fn known_reason(value: &str) -> bool {
    REASONS.contains(&value)
}
const REASONS: &[&str] = &[
    // wallet.record_broadcast: listing this device's accepted broadcast in its own wallet.
    "listed",
    "revoked",
    "wallet_replaced",
    "preparation_pending",
    "wallet_opening",
    "scan_current",
    "wallet_completion",
    "wallet_write",
    "oversized",
    "malformed",
    "unrecognized",
    "address_unavailable",
    "already_subscribed",
    "attempts_exhausted",
    "broken_pipe",
    "client_error",
    "connection_aborted",
    "connection_closed",
    "connection_refused",
    "connection_reset",
    "connection_worker_unavailable",
    "invalid_bitcoin_data",
    "invalid_json",
    "invalid_response",
    "invalid_server_name",
    "io_error",
    "not_connected",
    "not_subscribed",
    "reader_busy",
    "timeout",
    "tls_connection_failed",
    "accepted",
    "all_attempts_failed",
    "auth-required",
    "batch_error",
    "blocked",
    "broken_pipe",
    "chain_binding",
    "chain_bounds",
    "chain_changed",
    "chain_creation_block",
    "chain_expired",
    "chain_naming_margin",
    "chain_stale",
    "chain_unavailable",
    "capacity_session_records",
    "capacity_store_size",
    "capacity_free_space",
    "capacity_budget",
    "chain_unsupported_network",
    "chain_wrong_network",
    "coin_selection",
    "recipient_encoding",
    "recipient_network",
    "signet_recipient_network",
    "recipient_type",
    "payment_amount",
    "dust_amount",
    "fee_rate",
    "connection_aborted",
    "connection_refused",
    "connection_reset",
    "database",
    "deferred_to_durable_owner",
    "descriptor",
    "dns_error",
    "drive_body",
    "drive_build",
    "drive_inconsistent",
    "drive_seal",
    // envelope.prepared: a post still owed to relays from before this run, queued again.
    "durable_outbox_replay",
    "electrum",
    "electrum_error",
    "envelope_sent_again",
    "error",
    "external_signer_required",
    "fee_rate_too_low",
    "fee_too_low",
    "hex_error",
    "inputs_unavailable",
    "internal",
    "invalid",
    "invalid_data",
    "invalid_input",
    "invalid_payment",
    "invalid_response",
    "invalid_response_id",
    "io_error",
    "json_error",
    "local_envelope_prepared",
    "lock_time",
    "miniscript_psbt",
    "missing_key_origin",
    "missing_non_witness_utxo",
    "missing_result",
    "no_attempts",
    "no_recipients",
    "no_such_motion",
    "no_utxos_selected",
    "not_connected",
    "not_formed",
    "other",
    "output_below_dust_limit",
    "permission_denied",
    "policy",
    "proposal_changed",
    "proposal_closed",
    "proposal_ineligible",
    "proposal_limit",
    "protocol",
    "protocol_error",
    "psbt",
    "rate-limited",
    "rbf_sequence_csv",
    "replacement_unsupported",
    "restricted",
    "review_changed",
    "rpc_error",
    "signing",
    "signing_data_capacity_unavailable",
    "signing_data_chain_unavailable",
    "signing_data_changed",
    "signing_data_checking",
    "signing_data_evidence_unavailable",
    "signing_data_insufficient",
    "signing_data_policy_changing",
    "signing_data_recovery_required",
    "signing_data_storage_unavailable",
    "signing_route_blocked",
    "signing_unnecessary",
    "spending_policy_required",
    "stale_chain",
    "state_unchanged",
    "store_capacity",
    "store_context_mismatch",
    "store_io",
    "store_latch_refused",
    "store_log",
    "store_no_such_motion",
    "store_reopen_required",
    "store_undurable",
    "timed_out",
    "timeout",
    "tls_error",
    "too_large",
    "transaction_id_mismatch",
    "unexpected_eof",
    "unknown_input",
    "unknown_publication",
    "unknown_relay",
    "unknown_utxo",
    "unsupported_profile",
    "version_one_csv",
    "version_zero",
    "wallet_revision_changed",
    "would_block",
    "wrong_response_id",
];
const BOUNDARIES: &[&str] = &[
    "wallet_scan_acquisition",
    "blockchain.headers.subscribe",
    "blockchain.scripthash.get_history",
    "blockchain.scripthash.listunspent",
    "blockchain.transaction.broadcast",
    "blockchain.transaction.get",
    "command_store_busy",
    "command_store_opening",
    "delivery_owner",
    "preparation_completion_pending",
    "protocol_storage_pending",
    "relay_snapshot",
    "review_delivery",
    "scan_capture_changed",
    "scan_delivery_superseded",
    "scan_observation_changed",
    "scan_owner_superseded",
    "scan_projection_changed",
    "scan_projection_superseded",
    "scan_scope_superseded",
    "storage_completion_owner",
    "unclassified",
];

/// Pure bounded field projection; unapproved names and prose are omitted entirely.
/// A generic marker does not echo a removed key (which itself may contain a secret).
pub fn fields(input: &Value) -> Value {
    let mut out = object(input, 0);
    out.insert("content_withheld".into(), Value::Bool(true));
    out.insert("privacy_policy".into(), Value::from(1));
    Value::Object(out)
}
fn object(input: &Value, depth: usize) -> Map<String, Value> {
    let mut out = Map::new();
    if depth > 4 {
        return out;
    }
    let Some(input) = input.as_object() else {
        return out;
    };
    for (key, value) in input {
        let projected = match key.as_str() {
            "endpoint" => value.as_str().map(endpoint).map(Value::String),
            "table_context" => value
                .as_str()
                .map(|v| correlation("table", v))
                .map(Value::String),
            "first_operation_id" | "last_operation_id" => value
                .as_str()
                .map(|v| correlation("operation", v))
                .map(Value::String),
            "txid"
            | "expected_txid"
            | "returned_txid"
            | "tip_hash"
            | "event_id"
            | "signing_session_id"
            | "formation_candidate_id"
            | "candidate_id"
            | "replaces_txid"
            | "subject_id" => value.as_str().and_then(public_id).map(Value::String),
            "protocol" | "delivery" | "commit" | "sync" | "previous" | "frost" | "musig2"
            | "capture" | "queue_drop_window" => value
                .as_object()
                .map(|_| Value::Object(object(value, depth + 1))),
            "state" if value.is_object() => Some(Value::Object(object(value, depth + 1))),
            "categories" if value.is_array() => Some(Value::Array(
                value
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter_map(|v| {
                        serde_json::from_value::<super::Category>(v.clone())
                            .ok()
                            .and_then(|c| serde_json::to_value(c).ok())
                    })
                    .take(8)
                    .collect(),
            )),
            "categories" if value.is_object() => Some(Value::Object(
                value
                    .as_object()
                    .unwrap()
                    .iter()
                    .filter_map(|(k, v)| {
                        serde_json::from_value::<super::Category>(Value::String(k.clone())).ok()?;
                        v.as_u64().map(|n| (k.clone(), Value::from(n)))
                    })
                    .collect(),
            )),
            "accepted" | "refused" | "pending" => value
                .as_bool()
                .map(Value::Bool)
                .or_else(|| value.as_u64().map(Value::from)),
            "parser_valid"
            | "matched"
            | "applied"
            | "all_accepted"
            | "relay_claimed_accepted"
            | "rpc_message_truncated"
            | "initial_observation"
            | "previously_confirmed"
            | "database_changed"
            | "chain_update_received"
            | "explicit_recovery"
            | "persisted"
            | "approval_saved"
            | "refresh_pending"
            | "backend_ready"
            | "own_join_saved"
            | "own_approval_saved"
            | "complete_roster"
            | "certified"
            | "setup_agreed"
            | "recovery_verified"
            | "retirement_blocked"
            | "history_incomplete"
            | "activated"
            | "signed_by_me"
            | "approved"
            | "prepared"
            | "signature_saved"
            | "signature_queued"
            | "signature_accepted"
            | "content_withheld"
            | "previous_unclean_end"
            | "queued_records_may_be_missing"
            | "previous_unclean"
            | "persistence_healthy" => value.as_bool().map(Value::Bool),
            "rpc_code" | "balance_change_sat" => value.as_i64().map(Value::from),
            "schema_version"
            | "revision"
            | "bytes"
            | "event_kind"
            | "relay_text_original_bytes"
            | "attempts"
            | "elapsed_ms"
            | "stop_gap"
            | "fee_rate_sat_per_vb"
            | "recent_activity_rows"
            | "confirmed_sat"
            | "pending_sat"
            | "fee_sat"
            | "block_or_seen_time"
            | "tip_height"
            | "received_transactions"
            | "received_txouts"
            | "received_anchors"
            | "received_mempool_entries"
            | "received_evictions"
            | "wallet_transactions"
            | "wallet_unspent_outputs"
            | "last_active_external_index"
            | "last_active_internal_index"
            | "claimed_seats"
            | "required_seats"
            | "approvals"
            | "key_contributions"
            | "key_confirmations"
            | "recovery_acknowledgments"
            | "incarnation"
            | "signatures"
            | "threshold"
            | "nonce_seats"
            | "partial_seats"
            | "confirmations"
            | "commitments_received"
            | "signatures_received"
            | "total"
            | "generation"
            | "retry_at_unix"
            | "failures"
            | "acknowledgement_inputs"
            | "publication_state_inputs"
            | "published_inputs"
            | "retained_artifact_inputs"
            | "pending_inbox_inputs"
            | "seen_inputs"
            | "cursor_unix"
            | "count"
            | "total_repeats"
            | "first_unix_ms"
            | "last_unix_ms"
            | "first_failure_unix_ms"
            | "last_failure_unix_ms"
            | "suppressed_repeats"
            | "next_retry"
            | "queue_drops"
            | "suppressed_records"
            | "write_failures"
            | "invalid_records"
            | "expires_unix_ms"
            | "attempt"
            | "limit_ms"
            | "components_saved"
            | "session_proposer_seat"
            | "amount_sat"
            | "relays_accepted"
            | "relays_refused"
            | "relays_unanswered"
            | "relays_total"
            | "author_seat"
            | "psbt_bytes"
            | "memo_bytes"
            | "declines"
            | "signature_groups"
            | "nonces"
            | "fragment_index"
            | "object_bytes"
            | "privacy_policy" => value.as_u64().map(Value::from),
            _ => value.as_str().and_then(|v| code(key, v)).map(Value::String),
        };
        if let Some(v) = projected {
            out.insert(key.clone(), v);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_server_keeps_its_host_and_nothing_else() {
        assert_eq!(server_name("wss://relay.primal.net/").as_deref(), Some("relay.primal.net"));
        assert_eq!(
            server_name("wss://Mutinynet.com:443/electrum-websocket?x=1").as_deref(),
            Some("mutinynet.com")
        );
        assert_eq!(server_name("ws://127.0.0.1:7777").as_deref(), Some("127.0.0.1"));
        for withheld in [
            "wss://user:secret@relay.example/",
            "wss://token@relay.example/",
            "/home/alice/wallet.sqlite",
            "relay.example",
            "file://relay.example/etc/passwd",
            "wss://[::1]:7777/",
            "wss://bad_host.example/",
            "wss:///path",
            "opaque:endpoint:70730c5c3d115d21b20f8e6c82ed608aea3d6fe782e4cd2329d404ea4e0038ac",
        ] {
            assert_eq!(server_name(withheld), None, "{withheld}");
        }
        // The exact endpoint is still only an opaque reference.
        assert!(endpoint("wss://relay.primal.net/").starts_with("opaque:endpoint:"));
    }

    #[test]
    fn a_startup_keeps_its_build_and_a_faucet_request_its_counts() {
        let kept = fields(&json!({"network":"mutinynet","build":"c2a381aa944eb470","server":"Relay.Primal.net",
            "amount_sat":10000,"relays_accepted":1,"relays_total":2}));
        assert_eq!(kept["build"], "c2a381aa944eb470");
        assert_eq!(kept["server"], "relay.primal.net");
        assert_eq!(kept["amount_sat"], 10000);
        assert_eq!(kept["relays_accepted"], 1);
        assert_eq!(kept["relays_total"], 2);
        assert_eq!(fields(&json!({"build":"development"}))["build"], "development");
        let dropped = fields(&json!({"build":"/Users/alice/build","server":"wss://user:pw@relay.example/"}));
        // An unexpected build label is never echoed, and nothing but a host is a server name.
        assert!(dropped["build"].as_str().is_some_and(|v| v.starts_with("opaque:build:")));
        assert!(dropped.get("server").is_none());
        assert_eq!(event("faucet.requested"), "faucet.requested");
        // A message's kind and sizes survive under `protocol`; an unknown kind is never echoed.
        let message = fields(&json!({"protocol":{"payload":"proposal","author_seat":2,"psbt_bytes":412,
            "memo_bytes":14,"memo":"rent for March","replaces_txid":"ab".repeat(32)}}));
        assert_eq!(message["protocol"]["payload"], "proposal");
        assert_eq!(message["protocol"]["author_seat"], 2);
        assert_eq!(message["protocol"]["psbt_bytes"], 412);
        assert_eq!(message["protocol"]["replaces_txid"], "ab".repeat(32));
        assert!(!message.to_string().contains("rent"));
        assert!(!fields(&json!({"protocol":{"payload":"a secret memo"}})).to_string().contains("secret"));
        assert_eq!(event("faucet.unsent"), "faucet.unsent");
        // A request no relay answered in time is told apart from one a relay refused.
        assert_eq!(event("faucet.unanswered"), "faucet.unanswered");
        let silent = fields(&json!({"amount_sat":10000,"relays_accepted":0,"relays_refused":1,
            "relays_unanswered":1,"relays_total":2}));
        assert_eq!(silent["relays_refused"], 1);
        assert_eq!(silent["relays_unanswered"], 1);
        assert!(fields(&json!({"relays_unanswered":"relay.example"})).get("relays_unanswered").is_none());
    }

    #[test]
    fn an_own_broadcast_listing_keeps_its_operation_and_closed_reasons() {
        assert!(operation("wallet.record_broadcast"));
        let reasons = [
            "listed",
            "revoked",
            "would_block",
            "wallet_replaced",
            "preparation_pending",
            "wallet_opening",
            "scan_current",
            "wallet_completion",
            "state_unchanged",
            "wallet_write",
        ];
        for reason in reasons {
            let kept = fields(&json!({"operation": "wallet.record_broadcast", "reason": reason}));
            assert_eq!(kept["operation"], "wallet.record_broadcast");
            assert_eq!(kept["reason"], reason);
        }
        // A word outside the list leaves only an opaque reference.
        let dropped = fields(&json!({"reason": "listed secret"}));
        let shown = dropped["reason"].as_str().unwrap();
        assert!(shown.starts_with("opaque:") && !shown.contains("secret"));
    }
    #[test]
    fn a_stopped_wallet_scan_keeps_its_own_event_name() {
        // A scan a newer one took the place of is not written as a failure.
        assert_eq!(outcome("canceled").as_deref(), Some("canceled"));
        assert_eq!(event("wallet.scan.canceled"), "wallet.scan.canceled");
        assert_eq!(event("wallet.refresh.canceled"), "wallet.refresh.canceled");
        let kept = fields(&json!({"operation": "wallet.scan", "error_category": "execution",
            "execution_status": "Canceled", "elapsed_ms": 64}));
        assert_eq!(kept["operation"], "wallet.scan");
        assert_eq!(kept["execution_status"], "Canceled");
        // An outcome outside the list is still not a name.
        assert!(event("wallet.scan.cancelled by alice").starts_with("opaque:event:"));
    }

    #[test]
    fn a_sent_message_keeps_why_its_line_was_written() {
        // The three reasons crates/roundtable/src/socket/observation.rs gives a sent line.
        for reason in ["local_envelope_prepared", "envelope_sent_again", "durable_outbox_replay"] {
            assert!(known_reason(reason), "{reason}");
            let kept = fields(&json!({"protocol": {"reason": reason, "event_id": "ab".repeat(32)}}));
            assert_eq!(kept["protocol"]["reason"], reason);
        }
        let dropped = fields(&json!({"protocol": {"reason": "durable_outbox_replay of a secret"}}));
        let shown = dropped["protocol"]["reason"].as_str().unwrap();
        assert!(shown.starts_with("opaque:") && !shown.contains("secret"));
    }
    #[test]
    fn a_signing_attempt_record_keeps_its_closed_words_and_times_only() {
        let kept = fields(&json!({
            "operation": "frost.attempt", "attempt_ending": "deadline", "attempt_step": "reading_back",
            "attempt_steps": "asking@0 answered@812 planned@1500 reading_back@29000",
            "limit_ms": 30000, "components_saved": 0, "session_proposer_seat": 1, "elapsed_ms": 30001,
        }));
        assert_eq!(kept["operation"], "frost.attempt");
        assert_eq!(kept["attempt_ending"], "deadline");
        assert_eq!(kept["attempt_step"], "reading_back");
        assert_eq!(kept["attempt_steps"], "asking@0 answered@812 planned@1500 reading_back@29000");
        assert_eq!((kept["limit_ms"].as_u64(), kept["session_proposer_seat"].as_u64()), (Some(30000), Some(1)));
        assert_eq!(event("frost.attempt.failed"), "frost.attempt.failed");
        assert_eq!(event("musig2.attempt.pending"), "musig2.attempt.pending");
        for private in ["secret", "asking@secret", "secret@1", "asking@1 secret"] {
            let dropped = fields(&json!({"attempt_ending": private, "attempt_step": private, "attempt_steps": private}));
            // A word outside the list leaves only an opaque reference, as for every code.
            for key in ["attempt_ending", "attempt_step", "attempt_steps"] {
                let shown = dropped[key].as_str().unwrap();
                assert!(shown.starts_with("opaque:") && !shown.contains("secret"), "{key} {private}");
            }
        }
    }

    #[test]
    fn the_failed_worker_is_named_only_from_its_fixed_wording() {
        assert_eq!(worker_loop("chain loop stopped (protocol)"), Some("chain"));
        assert_eq!(
            worker_loop("public-inbox loop stopped (protocol)"),
            Some("public-inbox")
        );
        assert_eq!(
            worker_loop("runtime loop stopped (execution.DEFERRED)"),
            Some("runtime")
        );
        assert_eq!(
            worker_loop("Relay work failed (electrum)"),
            Some("relay-work")
        );
        assert_eq!(
            worker_loop("Bitcoin work failed (execution.DEFERRED)"),
            Some("bitcoin-work")
        );
        // A loop outside the list, other prose, or no closed code: nothing.
        assert_eq!(worker_loop("seed words loop stopped (protocol)"), None);
        assert_eq!(
            worker_loop("private path chain loop stopped (protocol)"),
            None
        );
        assert_eq!(worker_loop("chain loop stopped (private-secret)"), None);
        assert_eq!(worker_loop("chain loop stopped"), None);
        assert_eq!(
            fields(&json!({"worker_loop":"chain"}))["worker_loop"],
            "chain"
        );
        assert_eq!(
            fields(&json!({"worker_loop":"relay-work"}))["worker_loop"],
            "relay-work"
        );
        assert!(fields(&json!({"worker_loop":"private-secret"}))
            .get("worker_loop")
            .is_none());
    }

    #[test]
    fn closed_worker_failure_survives_without_its_surrounding_prose() {
        assert_eq!(
            worker_failure("private path and seed (execution.DEFERRED)"),
            Some("execution.DEFERRED")
        );
        assert_eq!(worker_failure("failed (private-secret)"), None);
        assert_eq!(
            worker_failure("failed (execution.DEFERRED)private-secret"),
            None
        );
        assert_eq!(
            fields(&json!({"failure_code":"execution.DEFERRED"}))["failure_code"],
            "execution.DEFERRED"
        );
        assert!(fields(&json!({"failure_code":"private-secret"}))
            .get("failure_code")
            .is_none());
    }
    #[test]
    fn projection_is_idempotent_and_preserves_only_schema_facts() {
        let private = "private-nonce-seed-and-bearer";
        let input = json!({private:private,"rpc_message":private,"operation":"transaction.broadcast",
            "reason":"timeout","rpc_code":-26,"attempts":3,"reason_code":private,
            "endpoint":format!("wss://{private}@relay.example/{private}"),
            "protocol":{"accepted":true,"applied":false,"delivery":{"accepted":2,"all_accepted":false}},
            "candidate_id":private,"state":{"failure":private}});
        let out = fields(&input);
        assert!(!out.to_string().contains(private));
        assert_eq!(fields(&out), out);
        assert_eq!(out["reason"], "timeout");
        assert_eq!(out["rpc_code"], -26);
        assert_eq!(out["protocol"]["accepted"], true);
        assert_eq!(out["protocol"]["applied"], false);
        assert!(out.get("candidate_id").is_none());
    }
    #[test]
    fn references_do_not_collapse_routes_and_ids_are_not_invented() {
        let a = endpoint("wss://relay.example/one?secret=1");
        let b = endpoint("wss://relay.example/two?secret=1");
        assert_ne!(a, b);
        assert_eq!(endpoint(&a), a);
        assert!(!a.contains("secret"));
        assert!(!a.contains("relay.example"));
        assert_eq!(correlation("table", &"AB".repeat(32)), "ab".repeat(32));
        let id = correlation("table", "private-table-name");
        assert_eq!(correlation("table", &id), id);
        assert_ne!(correlation("operation", "private-table-name"), id);
        assert_eq!(public_id("private-txid"), None);
    }
}
