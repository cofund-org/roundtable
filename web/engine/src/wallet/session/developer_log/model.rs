use super::*;

pub(super) const FILE_BYTES: u64 = 2 * 1024 * 1024;
pub(super) const RECORD_BYTES: usize = 8 * 1024;

pub use roundtable::app::diagnostic::Capture as BrowserTableDeveloperLogCapture;
pub use roundtable::app::diagnostic::Category as BrowserTableDeveloperLogCategory;
pub use roundtable::app::diagnostic::Entry as BrowserTableDeveloperLogEntry;
pub use roundtable::app::diagnostic::Level as BrowserTableDeveloperLogLevel;
pub use roundtable::app::diagnostic::OperationContext as BrowserTableOperationContext;
pub use roundtable::app::diagnostic::Page as BrowserTableDeveloperLogPage;
pub use roundtable::app::diagnostic::Query as BrowserTableDeveloperLogQuery;

#[derive(Clone, Debug)]
pub struct BrowserTableDeveloperLogExport {
    pub text_path: String,
    pub jsonl_path: String,
    pub metadata_path: String,
    pub record_count: u64,
    pub high_water: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(super) struct EventContext {
    /// The host of the relay or Electrum server this record is about, taken before its address
    /// became an opaque reference. Not part of the stored context: the projection moves it into
    /// the record's fields as `server`.
    #[serde(skip)]
    pub server: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub table_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_operation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_operation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trigger: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub txid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signing_session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub formation_candidate_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nostr_event_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subscription_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connection_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Event {
    pub schema_version: u32,
    pub timestamp: String,
    pub timestamp_unix_ms: u64,
    pub run_id: String,
    pub sequence: u64,
    pub category: BrowserTableDeveloperLogCategory,
    pub level: BrowserTableDeveloperLogLevel,
    pub event: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    pub context: EventContext,
    pub fields: Value,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub truncated_fields: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub escaped_fields: Vec<String>,
}
impl Event {
    pub(super) fn new(
        category: BrowserTableDeveloperLogCategory,
        level: BrowserTableDeveloperLogLevel,
        event: &str,
        message: &str,
        context: EventContext,
        fields: Value,
    ) -> Self {
        let now = now_ms();
        Self {
            schema_version: 2,
            timestamp: iso8601(now),
            timestamp_unix_ms: now,
            run_id: String::new(),
            sequence: 0,
            category,
            level,
            event: event.into(),
            message: message.into(),
            outcome: None,
            evidence: None,
            context,
            fields,
            truncated_fields: vec![],
            escaped_fields: vec![],
        }
    }
    pub(super) fn entry(&self) -> BrowserTableDeveloperLogEntry {
        let c = &self.context;
        let fields_json = self.fields.to_string();
        BrowserTableDeveloperLogEntry {
            sequence: self.sequence,
            timestamp_unix_ms: self.timestamp_unix_ms,
            channel: self.category.channel(),
            table_context: c.table_id.clone(),
            endpoint: c.endpoint.clone(),
            direction: self
                .fields
                .get("direction")
                .and_then(Value::as_str)
                .unwrap_or("local")
                .into(),
            operation: self
                .fields
                .get("operation")
                .and_then(Value::as_str)
                .unwrap_or(&self.event)
                .into(),
            status: self.outcome.clone().unwrap_or_else(|| "observed".into()),
            summary: self.message.clone(),
            schema_version: self.schema_version,
            timestamp: self.timestamp.clone(),
            run_id: self.run_id.clone(),
            category: self.category,
            level: self.level,
            event: self.event.clone(),
            outcome: self.outcome.clone(),
            evidence: self.evidence.clone(),
            operation_id: c.operation_id.clone(),
            parent_operation_id: c.parent_operation_id.clone(),
            root_operation_id: c.root_operation_id.clone(),
            trigger: c.trigger.clone(),
            scheme: c.scheme.clone(),
            txid: c.txid.clone(),
            signing_session_id: c.signing_session_id.clone(),
            formation_candidate_id: c.formation_candidate_id.clone(),
            nostr_event_id: c.nostr_event_id.clone(),
            subscription_id: c.subscription_id.clone(),
            connection_id: c.connection_id.clone(),
            revision: c.revision,
            fields_json,
            truncated_fields: self.truncated_fields.clone(),
        }
    }
    pub(super) fn matches(&self, q: &BrowserTableDeveloperLogQuery) -> bool {
        use roundtable::app::diagnostic::privacy as policy;
        let c = &self.context;
        (q.categories.is_empty() || q.categories.contains(&self.category))
            && q.minimum_level.is_none_or(|minimum| self.level >= minimum)
            && q.table_context.as_ref().is_none_or(|v| {
                c.table_id.as_deref() == Some(policy::correlation("table", v).as_str())
            })
            && q.endpoint
                .as_ref()
                .is_none_or(|v| c.endpoint.as_deref() == Some(policy::endpoint(v).as_str()))
            && q.operation_id.as_ref().is_none_or(|raw| {
                let normalized = policy::correlation("operation", raw);
                let v = &normalized;
                c.operation_id.as_ref() == Some(v)
                    || c.parent_operation_id.as_ref() == Some(v)
                    || c.root_operation_id.as_ref() == Some(v)
            })
            && q.txid
                .as_ref()
                .is_none_or(|v| policy::public_id(v).is_some_and(|id| c.txid.as_ref() == Some(&id)))
            && q.scheme
                .as_ref()
                .is_none_or(|v| c.scheme.as_ref() == Some(v))
            && q.run_id
                .as_ref()
                .is_none_or(|v| self.run_id == policy::correlation("run", v))
            && q.since_unix_ms.is_none_or(|v| self.timestamp_unix_ms >= v)
            && q.until_unix_ms.is_none_or(|v| self.timestamp_unix_ms <= v)
            && q.search.as_ref().is_none_or(|v| {
                v.is_empty()
                    || serde_json::to_string(self)
                        .unwrap_or_default()
                        .to_lowercase()
                        .contains(&v.to_lowercase())
            })
    }
    pub(super) fn text(&self) -> String {
        format!("{} {} [{}] {} {} run={} seq={} context={} outcome={} evidence={} fields={} truncated={} escaped={}\n",
            self.timestamp,self.level.code(),self.category.code(),self.event,self.message,self.run_id,self.sequence,
            serde_json::to_string(&self.context).unwrap_or_default(),self.outcome.as_deref().unwrap_or("-"),self.evidence.as_deref().unwrap_or("-"),self.fields,
            serde_json::to_string(&self.truncated_fields).unwrap_or_default(),serde_json::to_string(&self.escaped_fields).unwrap_or_default())
    }
    // Budget before serializing; never cut serialized JSON, even at a Unicode boundary.
    pub(super) fn bounded(mut self) -> Self {
        fn bound(
            s: &mut String,
            path: &str,
            max: usize,
            tr: &mut Vec<String>,
            esc: &mut Vec<String>,
        ) {
            let original = s.clone();
            *s = escaped(s);
            if *s != original {
                esc.push(path.into())
            }
            if s.len() > max {
                cut(s, max);
                tr.push(path.into());
            }
        }
        bound(
            &mut self.message,
            "message",
            512,
            &mut self.truncated_fields,
            &mut self.escaped_fields,
        );
        bound(
            &mut self.event,
            "event",
            96,
            &mut self.truncated_fields,
            &mut self.escaped_fields,
        );
        let c = &mut self.context;
        for (name, value) in [
            ("table_id", &mut c.table_id),
            ("scheme", &mut c.scheme),
            ("operation_id", &mut c.operation_id),
            ("parent_operation_id", &mut c.parent_operation_id),
            ("root_operation_id", &mut c.root_operation_id),
            ("trigger", &mut c.trigger),
            ("txid", &mut c.txid),
            ("signing_session_id", &mut c.signing_session_id),
            ("formation_candidate_id", &mut c.formation_candidate_id),
            ("nostr_event_id", &mut c.nostr_event_id),
            ("subscription_id", &mut c.subscription_id),
            ("connection_id", &mut c.connection_id),
            ("endpoint", &mut c.endpoint),
        ] {
            if let Some(s) = value {
                bound(
                    s,
                    &format!("context.{name}"),
                    if name == "endpoint" { 384 } else { 160 },
                    &mut self.truncated_fields,
                    &mut self.escaped_fields,
                )
            }
        }
        fn walk(
            v: &mut Value,
            path: &str,
            depth: usize,
            tr: &mut Vec<String>,
            esc: &mut Vec<String>,
        ) {
            if depth > 4 {
                *v = Value::Null;
                tr.push(path.into());
                return;
            }
            match v {
                Value::String(s) => bound(s, path, 1024, tr, esc),
                Value::Array(a) => {
                    if a.len() > 32 {
                        a.truncate(32);
                        tr.push(path.into());
                    }
                    for (i, v) in a.iter_mut().enumerate() {
                        walk(v, &format!("{path}.{i}"), depth + 1, tr, esc)
                    }
                }
                Value::Object(o) => {
                    if o.len() > 48 {
                        let keep: Vec<_> = o.keys().take(48).cloned().collect();
                        o.retain(|k, _| keep.contains(k));
                        tr.push(path.into());
                    }
                    for (k, v) in o {
                        walk(v, &format!("{path}.{k}"), depth + 1, tr, esc)
                    }
                }
                _ => {}
            }
        }
        if !self.fields.is_object() {
            self.fields = json!({"value":self.fields});
        }
        walk(
            &mut self.fields,
            "fields",
            0,
            &mut self.truncated_fields,
            &mut self.escaped_fields,
        );
        self.truncated_fields.truncate(64);
        self.escaped_fields.truncate(64);
        // Leave room for the writer's sequence and run ID. If many short fields escape
        // to a large JSON representation, omit the fields object as a whole.
        if serde_json::to_vec(&self).map_or(true, |b| b.len() > RECORD_BYTES - 160) {
            self.fields = json!({"omitted":"serialized_record_budget"});
            self.truncated_fields = vec!["fields".into()];
            self.escaped_fields.clear();
        }
        self
    }
}

pub(super) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u64::MAX as u128) as u64
}
pub(super) fn unique_id() -> String {
    let bytes: [u8; 16] = rand::random();
    super::super::hex(&bytes)
}
pub(super) fn cut(s: &mut String, max: usize) {
    if s.len() > max {
        let mut n = max;
        while !s.is_char_boundary(n) {
            n -= 1;
        }
        s.truncate(n);
    }
}
pub(super) fn escaped(s: &str) -> String {
    s.chars()
        .flat_map(|c| {
            if c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}') {
                c.escape_default().collect::<Vec<_>>()
            } else {
                vec![c]
            }
        })
        .collect()
}
pub(super) fn clean(s: &str, max: usize) -> String {
    let mut s = escaped(s);
    cut(&mut s, max);
    s
}
pub(super) fn clean_endpoint(value: &str) -> String {
    roundtable::app::diagnostic::privacy::endpoint(value)
}
// Proleptic Gregorian civil-date conversion, independent of process timezone.
pub(super) fn iso8601(ms: u64) -> String {
    let sec = ms / 1000;
    let days = (sec / 86400) as i64;
    let z = days + 719468;
    let era = z / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    y += i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z",
        sec % 86400 / 3600,
        sec % 3600 / 60,
        sec % 60,
        ms % 1000
    )
}
