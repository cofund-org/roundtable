//! Complete transfer of one already captured diagnostic page in bounded pieces.
//!
//! The transfer label is correlation, never authority to query a journal or fetch
//! an export. Hosts must assign a fresh label per captured query (or bind it to
//! the original application request digest), keep that owner/query and drain invoked
//! work. No journal reread or retry is performed here. Contents remain untrusted
//! diagnostic data: framing is not redaction, authentication or signing evidence.
use super::{Capture, Category, Channel, Entry, Level, Page};
use crate::app::bridge::envelope::{bounds, Error, Label};
use crate::app::bridge::{required_option, Unsigned64};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub const VERSION: u16 = 1;
pub const MAX_FRAME_BYTES: usize = 128 * 1024;
pub const MAX_TRANSFER_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_ENTRIES: usize = 100;
pub const MAX_FACETS: usize = 65_536;
pub const FACETS_PER_FRAME: usize = 64;
const MAX_TEXT_BYTES: usize = 32 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Frame {
    pub version: u16,
    pub transfer: Label,
    pub index: u32,
    pub body: Body,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(
    target_pointer_width = "64",
    expect(
        clippy::large_enum_variant,
        reason = "Frame and total transfer sizes are bounded; preserve the by-value wire entry adapter."
    )
)]
pub enum Body {
    Header(Header),
    Entry(#[serde(with = "EntryWire")] Entry),
    Tables(Vec<String>),
    Endpoints(Vec<String>),
    End {},
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Header {
    pub entries: u32,
    pub tables: u32,
    pub endpoints: u32,
    #[serde(with = "optional_u64")]
    pub oldest_retained_sequence: Option<u64>,
    #[serde(with = "exact_u64")]
    pub latest_sequence: u64,
    #[serde(with = "optional_u64")]
    pub next_before: Option<u64>,
    #[serde(with = "exact_u64")]
    pub dropped_records: u64,
    pub persistence_healthy: bool,
    #[serde(with = "exact_u64")]
    pub total_matching: u64,
    #[serde(with = "optional_u64")]
    pub oldest_timestamp_unix_ms: Option<u64>,
    #[serde(with = "optional_u64")]
    pub latest_timestamp_unix_ms: Option<u64>,
    pub categories: Vec<Category>,
    #[serde(with = "exact_u64")]
    pub queue_drops: u64,
    #[serde(with = "exact_u64")]
    pub suppressed_records: u64,
    #[serde(with = "exact_u64")]
    pub write_failures: u64,
    #[serde(with = "exact_u64")]
    pub invalid_records: u64,
    #[serde(with = "CaptureWire")]
    pub capture: Capture,
}
#[derive(Serialize, Deserialize)]
#[serde(remote = "Capture", deny_unknown_fields)]
pub(crate) struct CaptureWire {
    level: Level,
    #[serde(deserialize_with = "required_option")]
    table_context: Option<String>,
    categories: Vec<Category>,
    #[serde(with = "optional_u64")]
    expires_unix_ms: Option<u64>,
}

#[derive(Serialize, Deserialize)]
#[serde(remote = "Entry", deny_unknown_fields)]
struct EntryWire {
    #[serde(with = "exact_u64")]
    sequence: u64,
    #[serde(with = "exact_u64")]
    timestamp_unix_ms: u64,
    channel: Channel,
    #[serde(deserialize_with = "required_option")]
    table_context: Option<String>,
    #[serde(deserialize_with = "required_option")]
    endpoint: Option<String>,
    direction: String,
    operation: String,
    status: String,
    summary: String,
    schema_version: u32,
    timestamp: String,
    run_id: String,
    category: Category,
    level: Level,
    event: String,
    #[serde(deserialize_with = "required_option")]
    outcome: Option<String>,
    #[serde(deserialize_with = "required_option")]
    evidence: Option<String>,
    #[serde(deserialize_with = "required_option")]
    operation_id: Option<String>,
    #[serde(deserialize_with = "required_option")]
    parent_operation_id: Option<String>,
    #[serde(deserialize_with = "required_option")]
    root_operation_id: Option<String>,
    #[serde(deserialize_with = "required_option")]
    trigger: Option<String>,
    #[serde(deserialize_with = "required_option")]
    scheme: Option<String>,
    #[serde(deserialize_with = "required_option")]
    txid: Option<String>,
    #[serde(deserialize_with = "required_option")]
    signing_session_id: Option<String>,
    #[serde(deserialize_with = "required_option")]
    formation_candidate_id: Option<String>,
    #[serde(deserialize_with = "required_option")]
    nostr_event_id: Option<String>,
    #[serde(deserialize_with = "required_option")]
    subscription_id: Option<String>,
    #[serde(deserialize_with = "required_option")]
    connection_id: Option<String>,
    #[serde(with = "optional_u64")]
    revision: Option<u64>,
    #[serde(with = "text_parts")]
    fields_json: String,
    truncated_fields: Vec<String>,
}
mod exact_u64 {
    use super::*;
    pub fn serialize<S: Serializer>(v: &u64, s: S) -> Result<S::Ok, S::Error> {
        Unsigned64::new(*v).serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
        Unsigned64::deserialize(d).map(Unsigned64::get)
    }
}
mod optional_u64 {
    use super::*;
    pub fn serialize<S: Serializer>(v: &Option<u64>, s: S) -> Result<S::Ok, S::Error> {
        v.map(Unsigned64::new).serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
        Option::<Unsigned64>::deserialize(d).map(|v| v.map(Unsigned64::get))
    }
}
/// Structured diagnostic fields can span several text chunks. Each fragment remains
/// ordinary bounded UTF-8; splitting never loses a code point or changes text.
mod text_parts {
    use super::*;
    use serde::ser::SerializeSeq;
    pub fn serialize<S: Serializer>(v: &str, s: S) -> Result<S::Ok, S::Error> {
        if v.len() > MAX_TEXT_BYTES {
            return Err(serde::ser::Error::custom("diagnostic text bound"));
        }
        let mut seq = s.serialize_seq(None)?;
        let mut remaining = v;
        while !remaining.is_empty() {
            let mut n = remaining.len().min(4096);
            while !remaining.is_char_boundary(n) {
                n -= 1;
            }
            seq.serialize_element(&remaining[..n])?;
            remaining = &remaining[n..];
        }
        seq.end()
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
        let parts = Vec::<String>::deserialize(d)?;
        // The outer preflight bounds allocation before this typed decoder.
        let mut result = String::new();
        for part in parts {
            if part.is_empty()
                || part.len() > 4096
                || result.len() > MAX_TEXT_BYTES.saturating_sub(part.len())
            {
                return Err(serde::de::Error::custom("diagnostic text bound"));
            }
            result.push_str(&part);
        }
        Ok(result)
    }
}
impl Frame {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        bounds::encode(self, MAX_FRAME_BYTES)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let frame: Self = bounds::decode(bytes, MAX_FRAME_BYTES)?;
        frame.validate()?;
        Ok(frame)
    }
    fn validate(&self) -> Result<(), Error> {
        if self.version != VERSION {
            return Err(Error::Version);
        }
        match &self.body {
            Body::Header(h) => h.validate(),
            Body::Tables(v) | Body::Endpoints(v) if v.is_empty() || v.len() > FACETS_PER_FRAME => {
                Err(Error::Size)
            }
            _ => Ok(()),
        }
    }
}
impl Header {
    fn validate(&self) -> Result<(), Error> {
        if self.entries as usize > MAX_ENTRIES
            || self.tables as usize > MAX_FACETS
            || self.endpoints as usize > MAX_FACETS
            || self.categories.len() > 8
            || self.capture.categories.len() > 8
        {
            return Err(Error::Size);
        }
        Ok(())
    }
    fn from_page(p: &Page) -> Result<Self, Error> {
        if p.entries.len() > MAX_ENTRIES
            || p.tables.len() > MAX_FACETS
            || p.endpoints.len() > MAX_FACETS
            || p.categories.len() > 8
            || p.capture.categories.len() > 8
        {
            return Err(Error::Size);
        }
        let h = Self {
            entries: p.entries.len() as u32,
            tables: p.tables.len() as u32,
            endpoints: p.endpoints.len() as u32,
            oldest_retained_sequence: p.oldest_retained_sequence,
            latest_sequence: p.latest_sequence,
            next_before: p.next_before,
            dropped_records: p.dropped_records,
            persistence_healthy: p.persistence_healthy,
            total_matching: p.total_matching,
            oldest_timestamp_unix_ms: p.oldest_timestamp_unix_ms,
            latest_timestamp_unix_ms: p.latest_timestamp_unix_ms,
            categories: p.categories.clone(),
            queue_drops: p.queue_drops,
            suppressed_records: p.suppressed_records,
            write_failures: p.write_failures,
            invalid_records: p.invalid_records,
            capture: p.capture.clone(),
        };
        h.validate()?;
        Ok(h)
    }
    #[cfg(test)]
    fn empty_page(self) -> Page {
        Page {
            entries: Vec::new(),
            tables: Vec::new(),
            endpoints: Vec::new(),
            oldest_retained_sequence: self.oldest_retained_sequence,
            latest_sequence: self.latest_sequence,
            next_before: self.next_before,
            dropped_records: self.dropped_records,
            persistence_healthy: self.persistence_healthy,
            total_matching: self.total_matching,
            oldest_timestamp_unix_ms: self.oldest_timestamp_unix_ms,
            latest_timestamp_unix_ms: self.latest_timestamp_unix_ms,
            categories: self.categories,
            queue_drops: self.queue_drops,
            suppressed_records: self.suppressed_records,
            write_failures: self.write_failures,
            invalid_records: self.invalid_records,
            capture: self.capture,
        }
    }
}

/// Owns a single immutable query result, never a journal handle. Each call moves
/// at most one entry or 64 facets; hosts schedule/cancel between calls.
pub struct Sender {
    label: Label,
    header: Option<Header>,
    entries: std::vec::IntoIter<Entry>,
    tables: std::vec::IntoIter<String>,
    endpoints: std::vec::IntoIter<String>,
    index: u32,
    bytes: usize,
    ended: bool,
}
impl Sender {
    pub fn new(label: Label, page: Page) -> Result<Self, Error> {
        let header = Header::from_page(&page)?;
        Ok(Self {
            label,
            header: Some(header),
            entries: page.entries.into_iter(),
            tables: page.tables.into_iter(),
            endpoints: page.endpoints.into_iter(),
            index: 0,
            bytes: 0,
            ended: false,
        })
    }
    /// Encoding failure terminates this transfer; it never returns an empty page
    /// or permits restarting the same source as a successful continuation.
    pub fn next_frame(&mut self) -> Result<Vec<u8>, Error> {
        if self.ended {
            return Err(Error::Consumed);
        }
        let body = if let Some(h) = self.header.take() {
            Body::Header(h)
        } else if let Some(entry) = self.entries.next() {
            Body::Entry(entry)
        } else if self.tables.len() > 0 {
            Body::Tables(self.tables.by_ref().take(FACETS_PER_FRAME).collect())
        } else if self.endpoints.len() > 0 {
            Body::Endpoints(self.endpoints.by_ref().take(FACETS_PER_FRAME).collect())
        } else {
            self.ended = true;
            Body::End {}
        };
        let result = Frame {
            version: VERSION,
            transfer: self.label.clone(),
            index: self.index,
            body,
        }
        .encode();
        match result {
            Ok(bytes) if bytes.len() <= MAX_TRANSFER_BYTES - self.bytes => {
                self.index += 1;
                self.bytes += bytes.len();
                Ok(bytes)
            }
            Ok(_) => {
                self.ended = true;
                Err(Error::Size)
            }
            Err(e) => {
                self.ended = true;
                Err(e)
            }
        }
    }
}

/// Only `End` with every declared item present yields a page. Any refusal or
/// successful delivery consumes the receiver; callers cannot rescue a prefix by
/// replaying, skipping a frame or relabeling a different snapshot.
#[cfg(test)]
pub struct Receiver {
    label: Label,
    index: u32,
    bytes: usize,
    page: Option<Page>,
    counts: (usize, usize, usize),
    ended: bool,
}
#[cfg(test)]
impl Receiver {
    pub fn new(label: Label) -> Self {
        Self {
            label,
            index: 0,
            bytes: 0,
            page: None,
            counts: (0, 0, 0),
            ended: false,
        }
    }
    pub fn accept(&mut self, bytes: &[u8]) -> Result<Option<Page>, Error> {
        if self.ended {
            return Err(Error::Consumed);
        }
        let result = self.accept_inner(bytes);
        if result.is_err() {
            self.ended = true;
            self.page = None;
        }
        result
    }
    fn accept_inner(&mut self, bytes: &[u8]) -> Result<Option<Page>, Error> {
        if bytes.len() > MAX_TRANSFER_BYTES - self.bytes {
            return Err(Error::Size);
        }
        let frame = Frame::decode(bytes)?;
        if frame.transfer != self.label || frame.index != self.index {
            return Err(Error::Correlation);
        }
        self.index = self.index.checked_add(1).ok_or(Error::Exhausted)?;
        self.bytes += bytes.len();
        if let Body::Header(header) = frame.body {
            if self.page.is_some() || frame.index != 0 {
                return Err(Error::Correlation);
            }
            self.counts = (
                header.entries as usize,
                header.tables as usize,
                header.endpoints as usize,
            );
            self.page = Some(header.empty_page());
            return Ok(None);
        }
        let page = self.page.as_mut().ok_or(Error::Correlation)?;
        let (entries, tables, endpoints) = self.counts;
        match frame.body {
            Body::Entry(entry)
                if page.entries.len() < entries
                    && page.tables.is_empty()
                    && page.endpoints.is_empty() =>
            {
                page.entries.push(entry)
            }
            Body::Tables(values)
                if page.entries.len() == entries
                    && page.endpoints.is_empty()
                    && values.len() <= tables - page.tables.len() =>
            {
                page.tables.extend(values)
            }
            Body::Endpoints(values)
                if page.entries.len() == entries
                    && page.tables.len() == tables
                    && values.len() <= endpoints - page.endpoints.len() =>
            {
                page.endpoints.extend(values)
            }
            Body::End {}
                if page.entries.len() == entries
                    && page.tables.len() == tables
                    && page.endpoints.len() == endpoints =>
            {
                self.ended = true;
                return Ok(self.page.take());
            }
            _ => return Err(Error::Correlation),
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests;
