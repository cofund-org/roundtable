//! Bounded scripted-relay observations for failed maximum handoff diagnostics.
//! Only request filters and actually queued outer IDs; never encrypted bodies,
//! plaintext messages, scalars, or evidence granting a successful read.
use super::*;

#[derive(Default)]
pub(super) struct Trace {
    rows: VecDeque<Value>,
    dropped: usize,
}
impl Trace {
    pub(super) fn push(&mut self, row: Value) {
        if self.rows.len() == 256 {
            self.rows.pop_front();
            self.dropped += 1;
        }
        self.rows.push_back(row);
    }
}

pub(super) struct Capture {
    history: Arc<Mutex<History>>,
    author: usize,
    enabled: bool,
}
impl Capture {
    pub(super) fn start(history: &Arc<Mutex<History>>, author: usize, enabled: bool) -> Self {
        if enabled {
            let mut h = history.lock().unwrap();
            assert!(h.read_trace.is_none());
            h.read_trace = Some(Trace::default());
        }
        Self {
            history: history.clone(),
            author,
            enabled,
        }
    }
}
impl Drop for Capture {
    fn drop(&mut self) {
        if !self.enabled {
            return;
        }
        let Ok(mut history) = self.history.lock() else {
            eprintln!(
                "Dependency history trace: author={} unavailable=poisoned",
                self.author
            );
            return;
        };
        let Some(trace) = history.read_trace.take() else {
            return;
        };
        let failed = std::thread::panicking();
        eprintln!(
            "Dependency history trace: author={} retained={} dropped={} failed={failed}",
            self.author,
            trace.rows.len(),
            trace.dropped
        );
        if failed {
            for row in trace.rows {
                eprintln!("Dependency history query: author={} {row}", self.author);
            }
        }
    }
}

fn relay(history: Arc<Mutex<History>>) -> Relay {
    Relay {
        evidence: BTreeMap::new(),
        history,
        incoming: VecDeque::new(),
        subscriptions: BTreeMap::new(),
        delivered: BTreeSet::new(),
        authority: Authority::adopted(),
        url: "ws://127.0.0.1:1/".into(),
        prefix_serial: 0,
        prefixes: BTreeMap::new(),
    }
}
fn event(n: usize) -> Value {
    json!({"id":format!("{n:064x}"),"pubkey":"fixture","created_at":100,"kind":9389,"tags":[],"content":"not recorded"})
}
#[test]
fn history_trace_records_only_the_events_actually_queued() {
    let history = Arc::new(Mutex::new(History::default()));
    let capture = Capture::start(&history, 1, true);
    for n in 1..=3 {
        let event = event(n);
        history
            .lock()
            .unwrap()
            .events
            .insert(event["id"].as_str().unwrap().into(), event);
    }
    let mut relay = relay(history.clone());
    let filters = [json!({"kinds":[9389],"limit":1})];
    assert!(relay.deliver("one", &filters, true));
    let messages: Vec<Value> = relay
        .incoming
        .iter()
        .map(|step| match step {
            LinkStep::Message(bytes) => serde_json::from_slice(bytes).unwrap(),
            _ => panic!("unexpected scripted event"),
        })
        .collect();
    let h = history.lock().unwrap();
    let row = &h.read_trace.as_ref().unwrap().rows[0];
    assert_eq!(row["matched"], 3);
    assert_eq!(row["returned_count"], 1);
    assert_eq!(row["returned_ids"], json!([messages[0][2]["id"]]));
    assert_eq!(row["returned_ids_complete"], true);
    assert_eq!(row["filters_complete"], true);
    assert!(!row.to_string().contains("not recorded"));
    drop(h);
    assert!(!relay.deliver("empty", &[json!({"ids":["absent"],"limit":16})], true));
    assert_eq!(
        history.lock().unwrap().read_trace.as_ref().unwrap().rows[1]["returned_count"],
        0
    );
    drop(capture);
    assert!(history.lock().unwrap().read_trace.is_none());
}
#[test]
fn history_trace_bounds_records_identifiers_and_filters_without_hiding_omissions() {
    let history = Arc::new(Mutex::new(History::default()));
    let capture = Capture::start(&history, 1, true);
    for n in 1..=130 {
        let event = event(n);
        history
            .lock()
            .unwrap()
            .events
            .insert(event["id"].as_str().unwrap().into(), event);
    }
    let mut relay = relay(history.clone());
    relay.deliver("large", &[json!({"kinds":[9389],"limit":130})], true);
    let h = history.lock().unwrap();
    let row = &h.read_trace.as_ref().unwrap().rows[0];
    assert_eq!(row["returned_count"], 130);
    assert_eq!(row["returned_ids"].as_array().unwrap().len(), 128);
    assert_eq!(row["returned_ids_complete"], false);
    drop(h);
    relay.deliver("large-filter", &[json!({"ids":["x".repeat(5000)]})], true);
    let h = history.lock().unwrap();
    assert_eq!(
        h.read_trace.as_ref().unwrap().rows[1]["filters_complete"],
        false
    );
    assert!(h.read_trace.as_ref().unwrap().rows[1]["filters"].is_null());
    drop(h);
    for n in 0..260 {
        relay.deliver(&format!("empty-{n}"), &[json!({"ids":["absent"]})], true);
    }
    let h = history.lock().unwrap();
    let trace = h.read_trace.as_ref().unwrap();
    assert_eq!(trace.rows.len(), 256);
    assert_eq!(trace.dropped, 6);
    drop(h);
    drop(capture);
}

#[test]
fn history_trace_keeps_historical_caps_and_live_delivery_after_refill() {
    let history = Arc::new(Mutex::new(History::default()));
    let capture = Capture::start(&history, 1, true);
    for n in 1..=3 {
        let event = event(n);
        history
            .lock()
            .unwrap()
            .events
            .insert(event["id"].as_str().unwrap().into(), event);
    }
    let mut relay = relay(history.clone());
    let filters = [json!({"kinds": [9389], "limit": 1})];
    assert!(relay.deliver("capped", &filters, true));
    let take_id = |relay: &mut Relay| match relay.incoming.pop_front().unwrap() {
        LinkStep::Message(bytes) => {
            serde_json::from_slice::<Value>(&bytes).unwrap()[2]["id"].clone()
        }
        _ => panic!("unexpected scripted event"),
    };
    assert_eq!(take_id(&mut relay), event(1)["id"]);
    assert!(relay.incoming.is_empty());
    // Historical entries beyond the cap must not leak through the live stream.
    assert!(relay.deliver("capped", &filters, false));
    assert!(relay.incoming.is_empty());
    let mut added = event(4);
    added["created_at"] = json!(99);
    history
        .lock()
        .unwrap()
        .events
        .insert(added["id"].as_str().unwrap().into(), added);
    assert!(relay.deliver("capped", &filters, false));
    assert_eq!(take_id(&mut relay), event(4)["id"]);
    assert!(relay.incoming.is_empty());
    // A new exact-ID subscription still retrieves an older capped event.
    assert!(!relay.deliver(
        "repair",
        &[json!({"ids": [event(2)["id"]], "limit": 16})],
        true
    ));
    assert_eq!(take_id(&mut relay), event(2)["id"]);
    assert!(relay.incoming.is_empty());
    let h = history.lock().unwrap();
    let trace = h.read_trace.as_ref().unwrap();
    assert_eq!(trace.rows.len(), 2);
    assert_eq!(trace.rows[0]["matched"], 3);
    assert_eq!(trace.rows[0]["returned_ids"], json!([event(1)["id"]]));
    assert_eq!(trace.rows[1]["returned_ids"], json!([event(2)["id"]]));
    drop(h);
    drop(capture);
}
