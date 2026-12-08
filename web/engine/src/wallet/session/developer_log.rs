//! Bounded, local, non-authoritative diagnostic history. Producers never perform file I/O.
//! The schema distinguishes transport claims, protocol decisions, durable wallet state,
//! backend acknowledgements and chain observations. No custody or protocol payloads.
use super::{invalid, BrowserError, BrowserTableWalletTransaction};
use crate::wallet::os::fs::{self, File, OpenOptions};
use roundtable::clock::{SystemTime, UNIX_EPOCH};
use roundtable::socket::observation::{
    observe_with, ObservationGuard, RelayAction, RelayObservation, RelayObserver,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, Weak};
mod model;
mod privacy;
mod storage;
/// Write every open developer journal's queue: the browser host's tick
/// (`crate::wallet::browser_host::tick`); natively each journal has a writer thread.

pub(crate) fn drain_journals() {
    storage::drain_all();
}
pub use model::*;
use model::{
    clean, clean_endpoint, iso8601, now_ms, unique_id, Event, EventContext, FILE_BYTES,
    RECORD_BYTES,
};
use storage::Journal;
use BrowserTableDeveloperLogCategory as Category;
use BrowserTableDeveloperLogLevel as Level;

impl super::BrowserTableSession {
    pub(super) fn developer_log(&self) -> DeveloperLogContext {
        self.developer_log
            .lock()
            .map(|c| c.clone())
            .unwrap_or_default()
    }
    pub(super) fn set_developer_log_context(&self, context: DeveloperLogContext) {
        let identity = self.inner.lock().ok().map(|s| {
            (
                super::hex(&s.context.identity.wallet_id),
                scheme(s.context.wallet_kind),
            )
        });
        let context = if let Some((table, kind)) = identity {
            context.with_table(Some(table)).with_scheme(kind)
        } else {
            context
        };
        // Last-owner destruction drains the diagnostic writer. Publish the new
        // context and release the capture lock before waiting for that drain.
        let previous = self
            .developer_log
            .lock()
            .ok()
            .map(|mut target| std::mem::replace(&mut *target, context.clone()));
        drop(previous);
        // This projection is local, after attachment. Its baseline is observed state,
        // never a claim that transitions happened during the present process run.
        let _ = self.snapshot();
    }
}
fn scheme(kind: super::BrowserTableWalletKind) -> &'static str {
    match kind {
        super::BrowserTableWalletKind::ScriptMultisig => "script",
        super::BrowserTableWalletKind::Musig2 => "musig2",
        super::BrowserTableWalletKind::Frost => "frost",
    }
}

pub struct BrowserTableDeveloperLog {
    journal: Arc<Journal>,
}

impl BrowserTableDeveloperLog {
    pub fn open(directory: String) -> Result<Arc<Self>, BrowserError> {
        Journal::open(Path::new(&directory))
            .map(|journal| Arc::new(Self { journal }))
            .map_err(|_| invalid("Storage for dev logs is unavailable"))
    }
    pub fn query(
        &self,
        query: BrowserTableDeveloperLogQuery,
    ) -> Result<BrowserTableDeveloperLogPage, BrowserError> {
        self.journal.page(&query)
    }
    pub fn set_capture(
        &self,
        level: Level,
        table_context: Option<String>,
        categories: Vec<Category>,
        duration_seconds: u32,
    ) -> BrowserTableDeveloperLogCapture {
        self.journal
            .set_capture(level, table_context, categories, duration_seconds)
    }
    pub fn export_history(
        &self,
        query: BrowserTableDeveloperLogQuery,
    ) -> Result<BrowserTableDeveloperLogExport, BrowserError> {
        self.journal.export(&query)
    }
    pub fn flush(&self, timeout_ms: u32) -> bool {
        self.journal.flush(timeout_ms)
    }

    /// Host lifecycle metadata only. This cannot inject arbitrary protocol or wallet facts.
    pub fn host_event(
        &self,
        event: String,
        message: String,
        table_context: Option<String>,
        operation_id: Option<String>,
        parent_operation_id: Option<String>,
        root_operation_id: Option<String>,
        trigger: Option<String>,
        network: Option<String>,
        build: Option<String>,
    ) {
        let level = match event.as_str() {
            "app.started" | "app.shutdown" | "faucet.requested" => Level::Info,
            "app.foreground" | "app.background" | "worker.queued" | "worker.started"
            | "worker.completed" | "worker.deferred" => Level::Debug,
            "worker.failed" | "faucet.unsent" => Level::Warn,
            _ => return,
        };
        // A faucet request says what it asked for and how many relays took it, as
        // `name=number` words. Nothing else of its message is read.
        let count = |name: &str| {
            event.starts_with("faucet.").then(|| {
                message
                    .split_whitespace()
                    .find_map(|word| word.strip_prefix(name)?.strip_prefix('=')?.parse::<u64>().ok())
            })?
        };
        // Which of the host's workers a turn belongs to, where its message names one.
        let turn = match message.split_once(" work ") {
            Some(("Relay", _)) => Some("relay-work"),
            Some(("Bitcoin", _)) => Some("bitcoin-work"),
            _ => None,
        };
        self.journal.set_metadata(network.clone(), build.clone());
        let passive = match trigger.as_deref() {
            Some("worker.chain") => Some("chain"),
            Some("worker.wallet") => Some("wallet"),
            _ => None,
        };
        let mut e = Event::new(
            Category::AppRuntime,
            level,
            &event,
            &message,
            EventContext {
                table_id: table_context,
                operation_id,
                parent_operation_id,
                root_operation_id,
                trigger,
                ..Default::default()
            },
            json!({"network":network,"build":build,
                "amount_sat": count("amount"), "relays_accepted": count("accepted"), "relays_total": count("total"),
                "failure_code": if matches!(event.as_str(), "worker.failed" | "worker.deferred") { roundtable::app::diagnostic::privacy::worker_failure(&message) } else { None },
                "worker_loop": if matches!(event.as_str(), "worker.failed" | "worker.deferred") { roundtable::app::diagnostic::privacy::worker_loop(&message) } else { turn }}),
        );
        if let Some(worker) = passive {
            e.fields["worker_loop"] = json!(worker);
            if event == "worker.completed" {
                e.outcome = Some("completed".into());
            }
        }
        e.evidence = Some("host_lifecycle".into());
        self.journal.enqueue(e);
    }
}
impl BrowserTableDeveloperLog {
    pub(super) fn context(&self, table: Option<String>) -> DeveloperLogContext {
        DeveloperLogContext {
            journal: Some(self.journal.clone()),
            context: EventContext {
                table_id: table,
                ..Default::default()
            },
            wallet: Arc::new(Mutex::new(Default::default())),
        }
    }
}

#[derive(Default)]
struct WalletObservations {
    revision: Option<u64>,
    balance: Option<(u64, u64)>,
    transactions: BTreeMap<String, bool>,
    state_revision: Option<u64>,
    formation: Option<Value>,
    signing: BTreeMap<String, Value>,
}
#[derive(Clone, Default)]
pub(super) struct DeveloperLogContext {
    journal: Option<Arc<Journal>>,
    context: EventContext,
    wallet: Arc<Mutex<WalletObservations>>,
}
impl DeveloperLogContext {
    pub(super) fn with_table(mut self, table: Option<String>) -> Self {
        if self.context.table_id != table {
            self.wallet = Arc::new(Mutex::new(Default::default()));
        }
        self.context.table_id = table;
        self
    }
    pub(super) fn with_endpoint(mut self, endpoint: &str) -> Self {
        self.context.server = roundtable::app::diagnostic::privacy::server_name(endpoint);
        self.context.endpoint = Some(clean_endpoint(endpoint));
        self
    }
    pub(super) fn with_scheme(mut self, scheme: &str) -> Self {
        self.context.scheme = Some(clean(scheme, 24));
        self
    }
    pub(super) fn operation(&self, name: &str) -> Self {
        let mut next = self.clone();
        next.context.parent_operation_id = self.context.operation_id.clone();
        next.context.operation_id = Some(unique_id());
        if next.context.root_operation_id.is_none() {
            next.context.root_operation_id = next.context.operation_id.clone();
        }
        if next.context.trigger.is_none() {
            next.context.trigger = Some(clean(name, 96));
        }
        next
    }
    pub(super) fn with_operation(&self, operation: &BrowserTableOperationContext) -> Self {
        let mut next = self.clone();
        next.context.operation_id = Some(if operation.operation_id.is_empty() {
            unique_id()
        } else {
            clean(&operation.operation_id, 160)
        });
        next.context.parent_operation_id = operation
            .parent_operation_id
            .as_ref()
            .map(|s| clean(s, 160));
        next.context.root_operation_id = operation
            .root_operation_id
            .clone()
            .or_else(|| next.context.operation_id.clone());
        next.context.trigger = Some(clean(&operation.trigger, 96));
        next
    }
    pub(super) fn member_refusal(&self, operation: &'static str, details: &str) {
        use roundtable::app::diagnostic::privacy::known_reason;
        let Some(journal) = &self.journal else { return };
        let reason = details
            .strip_prefix("member.")
            .filter(|reason| known_reason(reason))
            .unwrap_or("protocol");
        let name = format!("{operation}.refused");
        let mut event = Event::new(
            Category::AppRuntime,
            Level::Warn,
            &name,
            &name,
            self.context.clone(),
            json!({ "reason_code": reason }),
        );
        event.outcome = Some("refused".into());
        event.evidence = Some("local_operation".into());
        journal.enqueue(event);
    }
    /// A member's session record this device had no room for. When it leaves that member's
    /// history marked incomplete, this device will not sign with that member again, and
    /// nothing later in the log says why: so it is an error, and it names the check.

    pub(super) fn signing_record_refused(&self, refusal: roundtable::store::RecordRefusal) {
        use roundtable::store::CapacityCheck;
        let Some(journal) = &self.journal else { return };
        let reason = match refusal.check {
            CapacityCheck::SessionRecords => "capacity_session_records",
            CapacityCheck::StoreSize => "capacity_store_size",
            CapacityCheck::FreeSpace => "capacity_free_space",
            CapacityCheck::Budget => "capacity_budget",
        };
        let name = "signing_data.record_refused";
        let mut event = Event::new(
            Category::RoundtableSigning,
            if refusal.history_incomplete {
                Level::Error
            } else {
                Level::Warn
            },
            name,
            name,
            self.context.clone(),
            json!({ "reason_code": reason, "history_incomplete": refusal.history_incomplete }),
        );
        event.outcome = Some("refused".into());
        event.evidence = Some("local_operation".into());
        journal.enqueue(event);
    }
    pub(super) fn bitcoin_enabled(&self, operation: &str, status: &str) -> bool {
        let (category, level) = bitcoin_class(operation, status);
        self.journal.as_ref().is_some_and(|j| {
            j.enabled(level, category, self.context.table_id.as_deref())
                || j.wants_recovery(category, status)
        })
    }
    pub(super) fn nostr_scope(&self) -> Option<ObservationGuard> {
        self.journal
            .as_ref()
            .map(|_| observe_with(Arc::new(self.clone())))
    }
    pub(super) fn bitcoin(
        &self,
        operation: &str,
        status: &str,
        correlation: Option<&str>,
        summary: &str,
        mut fields: Value,
    ) {
        let (category, mut level) = bitcoin_class(operation, status);
        let Some(journal) = &self.journal else { return };
        if !self.bitcoin_enabled(operation, status) {
            return;
        }
        let mut context = self.context.clone();
        if let Some(v) = fields.get("endpoint").and_then(Value::as_str) {
            context.server = roundtable::app::diagnostic::privacy::server_name(v);
            context.endpoint = Some(clean_endpoint(v));
            fields["endpoint"] = json!(context.endpoint);
        }
        // Existing producers pass a txid as correlation; reject other shapes rather
        // than silently interpreting an arbitrary subject as a payment identifier.
        if let Some(id) =
            correlation.filter(|v| v.len() == 64 && v.bytes().all(|c| c.is_ascii_hexdigit()))
        {
            context.txid = Some(id.into());
        }
        if let Some(v) = fields.get("txid").and_then(Value::as_str) {
            context.txid = Some(v.into());
        }
        context.formation_candidate_id = fields
            .get("formation_candidate_id")
            .and_then(Value::as_str)
            .map(str::to_owned);
        context.revision = fields.get("revision").and_then(Value::as_u64);
        let reason = fields.get("reason").and_then(Value::as_str);
        if (matches!(
            fields.get("error_category").and_then(Value::as_str),
            Some("database" | "storage" | "internal" | "persistence")
        ) && reason != Some("wallet_revision_changed"))
            || matches!(
                reason,
                Some("store_undurable" | "store_log" | "store_io" | "store_reopen_required")
            )
        {
            level = Level::Error;
        }
        fields["operation"] = json!(operation);
        let event = if operation == "transaction.broadcast" && status == "completed" {
            "transaction.submission_acknowledged".into()
        } else {
            format!("{operation}.{status}")
        };
        let reason = fields
            .get("reason_message")
            .or_else(|| fields.get("rpc_message"))
            .or_else(|| fields.get("reason_code"))
            .or_else(|| fields.get("reason"))
            .and_then(Value::as_str);
        let message = if let Some(reason) = reason {
            format!("{summary}: {}", clean(reason, 240))
        } else {
            summary.into()
        };
        let mut e = Event::new(category, level, &event, &message, context, fields);
        e.outcome = Some(status.into());
        e.evidence = Some(
            match operation {
                "transaction.broadcast" if status == "completed" => "backend_acknowledgement",
                "transaction.broadcast" => "backend_observation",
                "payment.approve" if status == "completed" => "local_receipt",
                "wallet.scan" if status == "completed" => "wallet_sync_result",
                "transaction" | "balance" => "wallet_projection",
                _ => "local_operation",
            }
            .into(),
        );
        journal.enqueue(e);
    }
    pub(super) fn observe_wallet(
        &self,
        revision: u64,
        transactions: &[BrowserTableWalletTransaction],
        confirmed: u64,
        pending: u64,
    ) {
        if self.journal.is_none() {
            return;
        }
        let Ok(mut prior) = self.wallet.try_lock() else {
            return;
        };
        if prior.revision.is_some_and(|r| revision <= r) {
            return;
        }
        prior.revision = Some(revision);
        if prior.balance != Some((confirmed, pending)) {
            self.bitcoin("balance","observed",None,"Wallet balance observed",json!({"revision":revision,"confirmed_sat":confirmed,"pending_sat":pending,"initial_observation":prior.balance.is_none()}));
            prior.balance = Some((confirmed, pending));
        }
        for tx in transactions.iter().take(50) {
            let before = prior.transactions.insert(tx.txid.clone(), tx.confirmed);
            if before != Some(tx.confirmed) {
                let summary = match (before, tx.confirmed) {
                    (Some(true), false) => "Transaction is no longer confirmed",
                    (_, true) => "Confirmed transaction observed",
                    _ => "Unconfirmed transaction observed",
                };
                self.bitcoin("transaction",if tx.confirmed{"confirmed"}else{"unconfirmed"},Some(&tx.txid),summary,json!({"revision":revision,"txid":tx.txid,"balance_change_sat":tx.balance_change_sat,"fee_sat":tx.fee_sat,"previously_confirmed":before,"block_or_seen_time":tx.timestamp,"initial_observation":before.is_none()}));
            }
        }
        while prior.transactions.len() > 1024 {
            prior.transactions.pop_first();
        }
    }
    pub(super) fn observe_state(&self, s: &super::BrowserTableSnapshot) {
        let Some(journal) = &self.journal else { return };
        self.observe_wallet(
            s.revision,
            &s.transactions,
            s.confirmed_balance_sat,
            s.pending_balance_sat,
        );
        let Ok(mut prior) = self.wallet.try_lock() else {
            return;
        };
        if prior.state_revision.is_some_and(|r| s.revision <= r) {
            return;
        }
        prior.state_revision = Some(s.revision);
        let f = &s.formation;
        let formation = json!({
            "candidate_id": f.candidate_id, "stage": format!("{:?}", f.stage),
            "claimed_seats": f.claimed_seats, "required_seats": s.participant_count,
            "approvals": f.approvals, "own_join_saved": f.own_join_saved,
            "own_approval_saved": f.own_approval_saved, "complete_roster": f.complete_roster,
            "certified": s.certified, "failure": f.failure.as_ref().map(|v| format!("{v:?}")),
            "frost": f.frost.as_ref().map(|v| json!({
                "stage": format!("{:?}", v.stage), "setup_agreed": v.setup_agreed,
                "key_contributions": v.key_contributions, "key_confirmations": v.key_confirmations,
                "recovery_verified": v.recovery_verified, "recovery_acknowledgments": v.recovery_acknowledgments,
                "retirement_blocked": v.retirement_blocked, "backup_state": format!("{:?}", v.backup_state),
                "activated": v.activated,
            })),
        });
        let mut context = self.context.clone();
        context.scheme = Some(scheme(s.wallet_kind).into());
        context.table_id = Some(s.wallet_id.clone());
        context.revision = Some(s.revision);
        context.formation_candidate_id = f.candidate_id.clone();
        if prior.formation.as_ref() != Some(&formation) {
            let initial = prior.formation.is_none();
            let stage = f
                .frost
                .as_ref()
                .map(|v| format!("{:?}", v.stage))
                .unwrap_or_else(|| format!("{:?}", f.stage));
            let mut e = Event::new(
                Category::RoundtableFormation,
                if f.failure.is_some() {
                    Level::Warn
                } else {
                    Level::Info
                },
                if initial {
                    "formation.state_observed"
                } else {
                    "formation.state_changed"
                },
                &format!(
                    "Formation {}: {stage}",
                    if initial { "observed" } else { "progressed" }
                ),
                context.clone(),
                json!({"state":formation,"previous":prior.formation}),
            );
            e.evidence = Some("committed_state_projection".into());
            journal.enqueue(e);
            prior.formation = Some(formation);
        }
        for motion in s.motions.iter().take(1024) {
            let mut context = context.clone();
            context.formation_candidate_id = None;
            context.txid = Some(motion.txid.clone());
            context.signing_session_id = None;
            let signing = json!({"phase":format!("{:?}",motion.phase),"incarnation":motion.incarnation,"signed_by_me":motion.signed_by_me,"signatures":motion.signatures,"threshold":motion.threshold,"nonce_seats":motion.nonce_seats,"partial_seats":motion.partial_seats,"confirmations":motion.confirmations,"musig2":motion.musig2.as_ref().map(|v|json!({"state":v.state,"approved":v.approved,"prepared":v.prepared,"signature_saved":v.signature_saved,"signature_queued":v.signature_queued,"signature_accepted":v.signature_accepted})),"frost":motion.frost.as_ref().map(|v|json!({"state":v.state,"approved":v.approved,"prepared":v.prepared,"signature_saved":v.signature_saved,"signature_queued":v.signature_queued,"signature_accepted":v.signature_accepted,"commitments_received":v.commitments_received,"signatures_received":v.signatures_received}))});
            let before = prior.signing.insert(motion.txid.clone(), signing.clone());
            if before.as_ref() != Some(&signing) {
                let initial = before.is_none();
                let mut e = Event::new(
                    Category::RoundtableSigning,
                    Level::Info,
                    if initial {
                        "signing.state_observed"
                    } else {
                        "signing.state_changed"
                    },
                    &format!(
                        "Signing {}: {:?}",
                        if initial { "observed" } else { "progressed" },
                        motion.phase
                    ),
                    context,
                    json!({"state":signing,"previous":before}),
                );
                e.evidence = Some("committed_state_projection".into());
                journal.enqueue(e);
            }
        }
        while prior.signing.len() > 1024 {
            prior.signing.pop_first();
        }
    }
}
fn bitcoin_class(op: &str, status: &str) -> (Category, Level) {
    let category = if op.starts_with("formation.") {
        Category::RoundtableFormation
    } else if op.starts_with("musig2.") || op.starts_with("frost.") || op == "payment.approve" {
        Category::RoundtableSigning
    } else if op.starts_with("backend.")
        || op.starts_with("chain.")
        || op == "transaction.broadcast"
    {
        Category::BitcoinBackend
    } else {
        Category::BitcoinWallet
    };
    let level = if matches!(status, "failed" | "unknown" | "unavailable" | "refused") {
        Level::Warn
    } else if status == "started"
        || matches!(
            op,
            "wallet.scan"
                | "wallet.refresh"
                | "wallet.sync"
                | "wallet.recovery_scan"
                | "chain.refresh"
                | "session"
        )
    {
        Level::Debug
    } else {
        Level::Info
    };
    (category, level)
}
fn relay_class(action: RelayAction) -> (Category, Level) {
    match action {
        RelayAction::Connecting => (Category::NostrConnection, Level::Debug),
        RelayAction::Connected => (Category::NostrConnection, Level::Info),
        RelayAction::ConnectFailed | RelayAction::ReadFailed => {
            (Category::NostrConnection, Level::Warn)
        }
        RelayAction::Sent | RelayAction::Received => (Category::NostrSubscription, Level::Trace),
        RelayAction::SendFailed => (Category::NostrDelivery, Level::Warn),
        RelayAction::MessageValidated | RelayAction::MessageRejected => {
            (Category::NostrSubscription, Level::Debug)
        }
        // What the table sent and what it received, each named by its kind: the relay
        // traffic a person reads the log for.
        RelayAction::EnvelopePrepared | RelayAction::EnvelopeAuthenticated => {
            (Category::NostrDelivery, Level::Info)
        }
        RelayAction::DeliveryBatchCommitted => (Category::NostrDelivery, Level::Debug),
        RelayAction::PublicationAttempted | RelayAction::PublicationAckIgnored => {
            (Category::NostrDelivery, Level::Debug)
        }
        RelayAction::PublicationAckApplied => (Category::NostrDelivery, Level::Info),
        RelayAction::AuthenticationAckApplied => (Category::NostrConnection, Level::Info),
    }
}
impl RelayObserver for DeveloperLogContext {
    fn table_scope(&self) -> Option<&str> {
        self.context.table_id.as_deref()
    }
    fn enabled(&self, action: RelayAction) -> bool {
        let (category, level) = relay_class(action);
        self.journal
            .as_ref()
            .is_some_and(|j| j.enabled(level, category, self.context.table_id.as_deref()))
    }
    fn observe(&self, observation: RelayObservation) {
        let Some(journal) = &self.journal else { return };
        let (category, mut level) = relay_class(observation.action);
        let mut context = self.context.clone();
        context.server = observation.server.clone();
        context.endpoint =
            (!observation.relay.is_empty()).then(|| clean_endpoint(&observation.relay));
        context.connection_id = observation
            .connection_id
            .map(|v| format!("{}:{v}", journal.run_id));
        let (event, message, evidence, outcome) = match observation.action {
            RelayAction::Connecting => (
                "connection.started",
                "Connecting to relay",
                "transport_observation",
                Some("started"),
            ),
            RelayAction::Connected => (
                "connection.connected",
                "Relay connected",
                "transport_observation",
                Some("connected"),
            ),
            RelayAction::ConnectFailed => (
                "connection.failed",
                "Relay connection failed",
                "transport_observation",
                Some("failed"),
            ),
            RelayAction::Sent => (
                "nostr.socket_written",
                "Nostr frame written to socket",
                "socket_write",
                Some("written"),
            ),
            RelayAction::Received => (
                "nostr.reply_observed",
                "Nostr relay reply observed",
                "unverified_wire_observation",
                None,
            ),
            RelayAction::SendFailed => (
                "nostr.socket_write_failed",
                "Nostr socket write failed",
                "transport_observation",
                Some("unknown"),
            ),
            RelayAction::ReadFailed => (
                "connection.read_failed",
                "Relay read failed",
                "transport_observation",
                Some("failed"),
            ),
            RelayAction::MessageValidated => (
                "nostr.message_validated",
                "Nostr message grammar validated",
                "protocol_grammar",
                None,
            ),
            RelayAction::MessageRejected => (
                "nostr.message_rejected",
                "Nostr message grammar rejected",
                "protocol_grammar",
                Some("rejected"),
            ),
            RelayAction::EnvelopePrepared => (
                "envelope.prepared",
                "Local publication envelope associated with known payment",
                "local_envelope_prepared",
                None,
            ),
            RelayAction::EnvelopeAuthenticated => (
                "envelope.authenticated",
                "Nostr envelope authenticated; semantic admission is separate",
                "authenticated_envelope",
                None,
            ),
            RelayAction::DeliveryBatchCommitted => (
                "delivery.batch_committed",
                "Delivery ledger transaction committed",
                "ledger_transaction_committed",
                Some("committed"),
            ),
            RelayAction::PublicationAttempted => (
                "publication.attempted",
                "Publication attempt charged to relay",
                "courier_state",
                Some("pending"),
            ),
            RelayAction::PublicationAckApplied => (
                "publication.ack_applied",
                "Publication acknowledgement applied",
                "courier_state_applied",
                None,
            ),
            RelayAction::PublicationAckIgnored => (
                "publication.ack_ignored",
                "Publication reply did not change courier state",
                "courier_state",
                None,
            ),
            RelayAction::AuthenticationAckApplied => (
                "authentication.ack_applied",
                "Authentication reply applied",
                "connection_state_applied",
                None,
            ),
        };
        let mut fields = json!({"bytes":observation.bytes});
        let mut summary = message.to_owned();
        let mut effective_outcome = outcome.map(str::to_owned);
        let mut truncated = vec![];
        let mut escaped = vec![];
        if let Some(m) = observation.message {
            context.nostr_event_id = m.event_id;
            context.subscription_id = m.subscription;
            fields["message"] = json!(m.name);
            fields["event_kind"] = json!(m.event_kind);
            fields["relay_claimed_accepted"] = json!(m.accepted);
            fields["relay_text"] = json!(m.relay_text);
            fields["relay_text_original_bytes"] = json!(m.relay_text_original_bytes);
            if m.relay_text_truncated {
                truncated.push("fields.relay_text".into());
            }
            if m.relay_text_escaped {
                escaped.push("fields.relay_text".into());
            }
            if let Some(text) = m.relay_text.filter(|v| !v.is_empty()) {
                summary.push_str(": ");
                summary.push_str(&clean(&text, 300));
            }
        }
        if let Some(p) = observation.protocol {
            if p.event_id.is_some() {
                context.nostr_event_id = p.event_id.clone();
            }
            if p.txid.is_some() {
                context.txid = p.txid.clone();
            }
            if p.signing_session_id.is_some() {
                context.signing_session_id = p.signing_session_id.clone();
            }
            if matches!(
                observation.action,
                RelayAction::PublicationAckApplied | RelayAction::AuthenticationAckApplied
            ) && p.applied == Some(true)
            {
                effective_outcome = Some(
                    if p.accepted == Some(true) {
                        "accepted"
                    } else if observation.action == RelayAction::PublicationAckApplied
                        && p.retry_at_unix.is_some()
                    {
                        "pending"
                    } else {
                        "refused"
                    }
                    .into(),
                );
                if p.accepted == Some(false) {
                    level = Level::Warn;
                }
            }
            fields["reason_code"] = json!(p.rejection_code.as_ref().or(p.reason.as_ref()));
            fields["protocol"] = json!(p);
        }
        if let Some(f) = observation.failure {
            fields["failure_phase"] = json!(format!("{:?}", f.phase));
            fields["failure_kind"] = json!(format!("{:?}", f.kind));
        }
        let mut e = Event::new(category, level, event, &summary, context, fields);
        e.outcome = effective_outcome;
        e.evidence = Some(evidence.into());
        e.truncated_fields = truncated;
        e.escaped_fields = escaped;
        journal.enqueue(e);
    }
}
