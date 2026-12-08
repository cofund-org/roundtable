//! Native integration of the shared record disclosure policy and safe export metadata.
use super::*;

pub(super) fn query_metadata(q: &BrowserTableDeveloperLogQuery) -> Value {
    // A user can paste custody, a bearer invitation or a path into any filter.
    // Record selection still uses the original query; the export describes its
    // shape without echoing free-form values or reversible encodings of them.
    json!({
        "categories":q.categories,"minimum_level":q.minimum_level,
        "table_context_set":q.table_context.is_some(),"endpoint_set":q.endpoint.is_some(),
        "search_set":q.search.is_some(),"operation_id_set":q.operation_id.is_some(),
        "txid_set":q.txid.is_some(),"scheme_set":q.scheme.is_some(),"run_id_set":q.run_id.is_some(),
        "since_unix_ms":q.since_unix_ms,"until_unix_ms":q.until_unix_ms,
    })
}
pub(super) fn capture_metadata(c: &BrowserTableDeveloperLogCapture) -> Value {
    json!({"level":c.level,"table_context_set":c.table_context.is_some(),
        "categories":c.categories,"expires_unix_ms":c.expires_unix_ms})
}
pub(super) fn build_metadata(metadata: &Value) -> Value {
    // Library/build capability facts come from this binary. Host-provided build
    // text is not trusted merely because it occupies a field named 'build'.
    let network = metadata
        .get("network")
        .and_then(Value::as_str)
        .filter(|s| matches!(*s, "regtest" | "signet" | "mutinynet"));
    json!({"library_version":env!("CARGO_PKG_VERSION"),
        "frost_enabled":cfg!(feature="roundtable-frost"),
        "network":network,"network_set":metadata.get("network").is_some(),
        "app_build_set":metadata.get("build").is_some()})
}

// All producer and reopened v2 records pass this projection before they can be
// searched, become facets, participate in repeats/recovery or enter an export.
impl super::Event {
    pub(super) fn private_projection(mut self) -> Self {
        use roundtable::app::diagnostic::privacy as policy;
        self.timestamp = super::iso8601(self.timestamp_unix_ms);
        self.run_id = policy::correlation("run", &self.run_id);
        self.event = policy::event(&self.event);
        self.outcome = self.outcome.as_deref().and_then(policy::outcome);
        self.evidence = self.evidence.as_deref().and_then(policy::evidence);
        self.fields = policy::fields(&self.fields);
        // A server's address is only ever an opaque reference. Its host is kept beside it, so
        // a line can name the relay or Electrum server it is about. A record read back from
        // the journal has no host in its context, and keeps the one in its fields.
        if let Some(server) = self.context.server.take() {
            self.fields["server"] = serde_json::Value::String(server);
        }
        // Original prose is never made safe by escaping, truncation or keyword scans.
        self.message = self.event.clone();
        if let Some(reason) = self
            .fields
            .get("reason_code")
            .or_else(|| self.fields.get("reason"))
            .or_else(|| self.fields.get("failure_code"))
            .and_then(serde_json::Value::as_str)
        {
            self.message.push_str(": ");
            self.message.push_str(reason);
        }
        // Which of the host's workers failed: one of a closed list (policy::worker_loop).
        match self
            .fields
            .get("worker_loop")
            .and_then(serde_json::Value::as_str)
        {
            Some("relay-work") => self.message.push_str(" · relay work"),
            Some("bitcoin-work") => self.message.push_str(" · Bitcoin work"),
            Some(name) => {
                self.message.push_str(" · ");
                self.message.push_str(name);
                self.message.push_str(" loop");
            }
            None => {}
        }
        let c = &mut self.context;
        for (domain, v) in [
            ("table", &mut c.table_id),
            ("operation", &mut c.operation_id),
            ("operation", &mut c.parent_operation_id),
            ("operation", &mut c.root_operation_id),
        ] {
            *v = v.as_deref().map(|s| policy::correlation(domain, s));
        }
        c.endpoint = c.endpoint.as_deref().map(policy::endpoint);
        c.trigger = c.trigger.as_deref().map(|v| policy::opaque("trigger", v));
        c.subscription_id = c
            .subscription_id
            .as_deref()
            .map(|v| policy::opaque("subscription", v));
        c.connection_id = c
            .connection_id
            .as_deref()
            .map(|v| policy::opaque("connection", v));
        c.scheme = c
            .scheme
            .take()
            .filter(|s| matches!(s.as_str(), "script" | "musig2" | "frost"));
        for v in [
            &mut c.txid,
            &mut c.signing_session_id,
            &mut c.formation_candidate_id,
            &mut c.nostr_event_id,
        ] {
            *v = v.as_deref().and_then(policy::public_id);
        }
        // Older truncation paths can themselves contain unapproved object keys.
        for flags in [&mut self.truncated_fields, &mut self.escaped_fields] {
            if !flags.is_empty() {
                *flags = vec!["input".into()];
            }
        }
        self
    }
}
