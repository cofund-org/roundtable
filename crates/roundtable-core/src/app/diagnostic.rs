//! Detached diagnostic values used by the original native journal and application.
//!
//! These observations carry no wallet, journal, export-file or invocation authority.
//! Storage, producers, capture deadlines and export ownership stay with the host.
//! The shared privacy module defines its retained-record disclosure policy. The existing enum/capture serde is retained metadata, not a bounded
//! worker codec: in particular capture expiry remains a JSON number. The worker
//! boundary must provide its own strict bounds and exact decimal integer encoding.
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Channel {
    Nostr,
    Bitcoin,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}
impl Level {
    pub fn important(self) -> bool {
        !matches!(self, Self::Trace | Self::Debug)
    }
    pub fn code(self) -> &'static str {
        match self {
            Self::Trace => "TRACE",
            Self::Debug => "DEBUG",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub enum Category {
    #[serde(rename = "nostr.connection")]
    NostrConnection,
    #[serde(rename = "nostr.subscription")]
    NostrSubscription,
    #[serde(rename = "nostr.delivery")]
    NostrDelivery,
    #[serde(rename = "roundtable.formation")]
    RoundtableFormation,
    #[serde(rename = "roundtable.signing")]
    RoundtableSigning,
    #[serde(rename = "bitcoin.wallet")]
    BitcoinWallet,
    #[serde(rename = "bitcoin.backend")]
    BitcoinBackend,
    #[serde(rename = "app.runtime")]
    AppRuntime,
}
impl Category {
    pub fn code(self) -> &'static str {
        match self {
            Self::NostrConnection => "nostr.connection",
            Self::NostrSubscription => "nostr.subscription",
            Self::NostrDelivery => "nostr.delivery",
            Self::RoundtableFormation => "roundtable.formation",
            Self::RoundtableSigning => "roundtable.signing",
            Self::BitcoinWallet => "bitcoin.wallet",
            Self::BitcoinBackend => "bitcoin.backend",
            Self::AppRuntime => "app.runtime",
        }
    }
    pub fn channel(self) -> Channel {
        if matches!(
            self,
            Self::NostrConnection | Self::NostrSubscription | Self::NostrDelivery
        ) {
            Channel::Nostr
        } else {
            Channel::Bitcoin
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationContext {
    pub operation_id: String,
    pub parent_operation_id: Option<String>,
    pub root_operation_id: Option<String>,
    pub trigger: String,
}

#[derive(Clone, Debug)]
pub struct Entry {
    pub sequence: u64,
    pub timestamp_unix_ms: u64,
    pub channel: Channel,
    pub table_context: Option<String>,
    pub endpoint: Option<String>,
    pub direction: String,
    pub operation: String,
    pub status: String,
    pub summary: String,
    pub schema_version: u32,
    pub timestamp: String,
    pub run_id: String,
    pub category: Category,
    pub level: Level,
    pub event: String,
    pub outcome: Option<String>,
    pub evidence: Option<String>,
    pub operation_id: Option<String>,
    pub parent_operation_id: Option<String>,
    pub root_operation_id: Option<String>,
    pub trigger: Option<String>,
    pub scheme: Option<String>,
    pub txid: Option<String>,
    pub signing_session_id: Option<String>,
    pub formation_candidate_id: Option<String>,
    pub nostr_event_id: Option<String>,
    pub subscription_id: Option<String>,
    pub connection_id: Option<String>,
    pub revision: Option<u64>,
    pub fields_json: String,
    pub truncated_fields: Vec<String>,
}
#[derive(Clone, Debug, Eq, PartialEq, Default)]
pub struct Query {
    pub categories: Vec<Category>,
    pub minimum_level: Option<Level>,
    pub table_context: Option<String>,
    pub endpoint: Option<String>,
    pub search: Option<String>,
    pub operation_id: Option<String>,
    pub txid: Option<String>,
    pub scheme: Option<String>,
    pub run_id: Option<String>,
    pub since_unix_ms: Option<u64>,
    pub until_unix_ms: Option<u64>,
    pub before: Option<u64>,
    pub after: Option<u64>,
    pub limit: u32,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Capture {
    pub level: Level,
    pub table_context: Option<String>,
    pub categories: Vec<Category>,
    pub expires_unix_ms: Option<u64>,
}
impl Default for Capture {
    fn default() -> Self {
        Self {
            level: Level::Info,
            table_context: None,
            categories: Vec::new(),
            expires_unix_ms: None,
        }
    }
}
#[derive(Clone, Debug)]
pub struct Page {
    pub entries: Vec<Entry>,
    pub oldest_retained_sequence: Option<u64>,
    pub latest_sequence: u64,
    pub next_before: Option<u64>,
    pub dropped_records: u64,
    pub persistence_healthy: bool,
    pub total_matching: u64,
    pub oldest_timestamp_unix_ms: Option<u64>,
    pub latest_timestamp_unix_ms: Option<u64>,
    pub tables: Vec<String>,
    pub categories: Vec<Category>,
    pub endpoints: Vec<String>,
    pub queue_drops: u64,
    pub suppressed_records: u64,
    pub write_failures: u64,
    pub invalid_records: u64,
    pub capture: Capture,
}

/// Bounded detached page transfer; the host retains the original query and owner.
pub mod transfer;

/// Shared record disclosure policy for native and future browser journals.
pub mod privacy;
