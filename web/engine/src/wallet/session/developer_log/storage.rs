use super::*;
use crate::wallet::os::unix::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use roundtable::clock::Instant;

use roundtable::elapsed::{Error as ClockError, Observation};
use std::io::{Error, ErrorKind, Read, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::Duration;

const QUEUE_ROWS: usize = 256;
const DIAGNOSTIC_QUEUE_ROWS: usize = 192;
const STREAM_LEAVES: [&str; 2] = ["important-v2.jsonl", "diagnostic-v2.jsonl"];
struct Retained {
    event: Event,
    stream: usize,
    generation: u64,
    bytes: usize,
}
pub(super) struct JournalState {
    rows: BTreeMap<u64, Retained>,
    pub sequence: u64,
    generations: [u64; 2],
    stream_bytes: [usize; 2],
    pub metadata: Value,
}
pub(super) struct Shared {
    state: Mutex<JournalState>,
    pub healthy: AtomicBool,
    pub queue_drops: AtomicU64,
    pub suppressed: AtomicU64,
    pub write_failures: AtomicU64,
    pub invalid: AtomicU64,
    loss_window: Mutex<LossWindow>,
    pending_low: AtomicUsize,
    failed_categories: AtomicU64,
    capture: Mutex<(BrowserTableDeveloperLogCapture, Option<CaptureWindow>)>,
}

// This is permission to collect optional diagnostic detail, not wallet
// authority. It includes system sleep and cannot recover after a failed read.
struct CaptureWindow {
    observation: Option<Observation>,
    lifetime: Duration,
}
impl CaptureWindow {
    fn active(&mut self) -> bool {
        self.active_with(Observation::elapsed)
    }

    fn active_with(
        &mut self,
        read: impl FnOnce(&Observation) -> Result<Duration, ClockError>,
    ) -> bool {
        let active = self
            .observation
            .as_ref()
            .is_some_and(|origin| read(origin).is_ok_and(|elapsed| elapsed < self.lifetime));
        if !active {
            self.observation = None;
        }
        active
    }
}
#[derive(Default, Serialize)]
struct LossWindow {
    first_unix_ms: Option<u64>,
    last_unix_ms: Option<u64>,
    categories: BTreeMap<String, u64>,
}
enum Command {
    Record(Event, bool),
    /// Natively a flush is handed to the writer thread; the browser flushes
    /// its writer directly.
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    Flush(mpsc::SyncSender<bool>),
}
pub(super) struct Journal {
    sender: Option<mpsc::SyncSender<Command>>,
    pub shared: Arc<Shared>,
    pub run_id: String,
    directory: PathBuf,
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    done: Mutex<mpsc::Receiver<()>>,
    /// The browser has no writer thread: the writer lives here and the host's
    /// tick drains its queue (`drain`).
    browser: Mutex<Option<BrowserWriter>>,
}

struct BrowserWriter {
    writer: Writer,
    receiver: mpsc::Receiver<Command>,
    _lease: File,
    maintained: Instant,
}
static JOURNALS: OnceLock<Mutex<HashMap<PathBuf, Weak<Journal>>>> = OnceLock::new();

impl Journal {
    pub(super) fn open(directory: &Path) -> std::io::Result<Arc<Self>> {
        match fs::DirBuilder::new().mode(0o700).create(directory) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        let stat = fs::symlink_metadata(directory)?;
        if !stat.is_dir()
            || stat.uid() != crate::wallet::os::geteuid().as_raw()
            || stat.mode() & 0o077 != 0
        {
            return Err(Error::other("invalid diagnostic directory"));
        }
        let directory = fs::canonicalize(directory)?;
        let mut registry = JOURNALS
            .get_or_init(Default::default)
            .lock()
            .map_err(|_| Error::other("diagnostics unavailable"))?;
        registry.retain(|_, j| j.strong_count() > 0);
        if let Some(j) = registry.get(&directory).and_then(Weak::upgrade) {
            return Ok(j);
        }
        if registry.len() >= 64 {
            return Err(Error::other("diagnostic directory limit"));
        }
        let lease = private_file(&directory.join("writer.lock"), true)?;
        crate::wallet::os::rfs::flock(
            &lease,
            crate::wallet::os::rfs::FlockOperation::NonBlockingLockExclusive,
        )?;
        let mut state = JournalState {
            rows: BTreeMap::new(),
            sequence: 0,
            generations: [1, 1],
            stream_bytes: [0, 0],
            metadata: json!({"library_version":env!("CARGO_PKG_VERSION"),"frost_enabled":cfg!(feature="roundtable-frost")}),
        };
        let mut invalid = 0;
        for (stream, leaf) in STREAM_LEAVES.iter().enumerate() {
            for previous in [true, false] {
                let path = directory.join(format!("{leaf}{}", if previous { ".1" } else { "" }));
                let mut file = match private_file(&path, false) {
                    Ok(f) => f,
                    Err(e) if e.kind() == ErrorKind::NotFound => continue,
                    Err(e) => return Err(e),
                };
                let bytes = read_bounded(&mut file, FILE_BYTES)?;
                let complete = bytes.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
                if complete != bytes.len() {
                    invalid += 1;
                    if !previous {
                        file.set_len(complete as u64)?;
                    }
                }
                for line in bytes[..complete]
                    .split(|b| *b == b'\n')
                    .filter(|b| !b.is_empty())
                {
                    if line.len() + 1 > RECORD_BYTES {
                        invalid += 1;
                        continue;
                    }
                    match serde_json::from_slice::<Event>(line) {
                        Ok(e)
                            if e.schema_version == 2
                                && e.sequence > 0
                                && e.level.important() == (stream == 0) =>
                        {
                            state.sequence = state.sequence.max(e.sequence);
                            let seq = e.sequence;
                            if state
                                .rows
                                .insert(
                                    seq,
                                    Retained {
                                        event: e.private_projection().bounded(),
                                        stream,
                                        generation: if previous { 0 } else { 1 },
                                        bytes: line.len() + 1,
                                    },
                                )
                                .is_some()
                            {
                                invalid += 1;
                            }
                            state.stream_bytes[stream] += line.len() + 1;
                        }
                        _ => invalid += 1,
                    }
                }
            }
        }
        let previous_unclean = read_private(&directory.join("run-state.json"), 4096)
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .is_some_and(|v| v.get("clean") == Some(&Value::Bool(false)));
        let run_id = unique_id();
        let initial_healthy = write_marker(&directory, &run_id, false).is_ok();
        let shared = Arc::new(Shared {
            state: Mutex::new(state),
            healthy: AtomicBool::new(initial_healthy),
            queue_drops: AtomicU64::new(0),
            suppressed: AtomicU64::new(0),
            write_failures: AtomicU64::new(u64::from(!initial_healthy)),
            invalid: AtomicU64::new(invalid),
            loss_window: Mutex::new(LossWindow::default()),
            pending_low: AtomicUsize::new(0),
            failed_categories: AtomicU64::new(0),
            capture: Mutex::new((Default::default(), None)),
        });
        let (sender, receiver) = mpsc::sync_channel(QUEUE_ROWS);
        let (done_tx, done_rx) = mpsc::sync_channel(1);
        let worker_path = directory.clone();
        let worker_shared = shared.clone();
        let worker_run = run_id.clone();

        let browser = {
            drop(done_tx);
            let mut writer = Writer::new(worker_path, worker_shared, worker_run, initial_healthy);
            writer.begin(previous_unclean);
            BrowserWriter {
                writer,
                receiver,
                _lease: lease,
                maintained: Instant::now(),
            }
        };
        let journal = Arc::new(Self {
            sender: Some(sender),
            shared,
            run_id,
            directory: directory.clone(),
            done: Mutex::new(done_rx),

            browser: Mutex::new(Some(browser)),
        });
        registry.insert(directory, Arc::downgrade(&journal));
        Ok(journal)
    }
    /// What the journal keeps. Verbose (DEBUG) lines are kept without being asked for, so that
    /// switching them on shows what just happened. Socket traffic (TRACE) is kept only while a
    /// person is recording it.
    pub(super) fn enabled(&self, level: Level, category: Category, table: Option<&str>) -> bool {
        level.important() || level == Level::Debug || self.capturing(level, category, table)
    }
    /// Whether a recording that a person started covers this line.
    pub(super) fn capturing(&self, level: Level, category: Category, table: Option<&str>) -> bool {
        self.shared.capture.lock().is_ok_and(|mut c| {
            c.1.as_mut().is_some_and(CaptureWindow::active)
                && level >= c.0.level
                && (c.0.categories.is_empty() || c.0.categories.contains(&category))
                && c.0.table_context.as_deref().is_none_or(|t| {
                    table.is_some_and(|v| {
                        roundtable::app::diagnostic::privacy::correlation("table", v) == t
                    })
                })
        })
    }
    pub(super) fn capture(&self) -> BrowserTableDeveloperLogCapture {
        self.shared
            .capture
            .lock()
            .map(|mut c| {
                if c.1.as_mut().is_some_and(|window| !window.active()) {
                    Default::default()
                } else {
                    c.0.clone()
                }
            })
            .unwrap_or_default()
    }
    pub(super) fn set_capture(
        &self,
        level: Level,
        table: Option<String>,
        categories: Vec<Category>,
        duration: u32,
    ) -> BrowserTableDeveloperLogCapture {
        self.set_capture_with(level, table, categories, duration, Observation::now)
    }

    fn set_capture_with(
        &self,
        level: Level,
        table: Option<String>,
        categories: Vec<Category>,
        duration: u32,
        observe: impl FnOnce() -> Result<Observation, ClockError>,
    ) -> BrowserTableDeveloperLogCapture {
        let diagnostic = matches!(level, Level::Debug | Level::Trace);
        let duration = duration.clamp(1, 3600);
        // Capture before the settings lock; waiting cannot extend this opt-in.
        let mut window = diagnostic
            .then(|| observe().ok())
            .flatten()
            .map(|origin| CaptureWindow {
                observation: Some(origin),
                lifetime: Duration::from_secs(u64::from(duration)),
            });
        let mut settings = if window.is_some() {
            BrowserTableDeveloperLogCapture {
                level,
                table_context: table
                    .map(|s| roundtable::app::diagnostic::privacy::correlation("table", &s)),
                categories,
                expires_unix_ms: Some(now_ms() + u64::from(duration) * 1000),
            }
        } else {
            Default::default()
        };
        if let Ok(mut c) = self.shared.capture.lock() {
            if !window.as_mut().is_some_and(CaptureWindow::active) {
                settings = Default::default();
                window = None;
            }
            *c = (settings.clone(), window);
        } else {
            // Do not report an opt-in that was never installed.
            settings = Default::default();
        }
        self.enqueue(Event::new(
            Category::AppRuntime,
            Level::Info,
            "capture.changed",
            "Diagnostic capture settings changed",
            Default::default(),
            json!({"capture":settings}),
        ));
        settings
    }
    pub(super) fn wants_recovery(&self, category: Category, status: &str) -> bool {
        matches!(
            status,
            "completed" | "connected" | "accepted" | "ready" | "acknowledged"
        ) && self.shared.failed_categories.load(Ordering::Relaxed) & (1 << category as u64) != 0
    }
    fn queue_drop(&self, category: Category) {
        self.shared.queue_drops.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut w) = self.shared.loss_window.try_lock() {
            let now = now_ms();
            w.first_unix_ms.get_or_insert(now);
            w.last_unix_ms = Some(now);
            *w.categories.entry(category.code().into()).or_insert(0) += 1;
        }
    }
    pub(super) fn enqueue(&self, event: Event) {
        let event = event.private_projection();
        let category = event.category;
        // The host marks every turn of its workers with three lines that say nothing else.
        // They would be most of the journal, so they are kept only while recording.
        let turn = matches!(
            event.event.as_str(),
            "worker.queued" | "worker.started" | "worker.completed"
        );
        let persist = if turn {
            self.capturing(event.level, event.category, event.context.table_id.as_deref())
        } else {
            self.enabled(event.level, event.category, event.context.table_id.as_deref())
        };
        if !persist && !self.wants_recovery(event.category, event.outcome.as_deref().unwrap_or(""))
        {
            return;
        }
        let low = !event.level.important();
        if low
            && self
                .shared
                .pending_low
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                    (n < DIAGNOSTIC_QUEUE_ROWS).then_some(n + 1)
                })
                .is_err()
        {
            self.queue_drop(category);
            return;
        }
        if self.sender.as_ref().is_none_or(|s| {
            s.try_send(Command::Record(event.bounded(), persist))
                .is_err()
        }) {
            if low {
                self.shared.pending_low.fetch_sub(1, Ordering::Relaxed);
            }
            self.queue_drop(category);
        }
    }
    pub(super) fn flush(&self, timeout_ms: u32) -> bool {
        {
            let _ = timeout_ms;
            self.drain();
            return self
                .browser
                .lock()
                .ok()
                .and_then(|mut browser| {
                    browser.as_mut().map(|browser| {
                        browser.writer.summaries(true);
                        browser.writer.flush()
                    })
                })
                .unwrap_or(false);
        }
    }

    pub(super) fn page(
        &self,
        q: &BrowserTableDeveloperLogQuery,
    ) -> Result<BrowserTableDeveloperLogPage, BrowserError> {
        if q.before.is_some() && q.after.is_some() {
            return Err(invalid("Choose one dev log cursor"));
        }
        let s = self
            .shared
            .state
            .lock()
            .map_err(|_| invalid("Dev logs unavailable"))?;
        let all: Vec<_> = s.rows.values().map(|r| &r.event).collect();
        let matching: Vec<_> = all.iter().copied().filter(|e| e.matches(q)).collect();
        let limit = q.limit.clamp(1, 100) as usize;
        let cursor_match = |e: &&Event| {
            q.before.is_none_or(|v| e.sequence < v) && q.after.is_none_or(|v| e.sequence > v)
        };
        let mut selected: Vec<_> = if q.after.is_some() {
            matching
                .iter()
                .copied()
                .filter(cursor_match)
                .take(limit)
                .collect()
        } else {
            matching
                .iter()
                .rev()
                .copied()
                .filter(cursor_match)
                .take(limit)
                .collect()
        };
        if q.after.is_some() {
            selected.reverse();
        }
        let latest = if q.after.is_some() {
            selected.first().map_or(s.sequence, |e| e.sequence)
        } else {
            s.sequence
        };
        let next = selected
            .last()
            .map(|e| e.sequence)
            .filter(|n| matching.iter().any(|e| e.sequence < *n));
        let facets = |f: fn(&Event) -> Option<String>| {
            all.iter()
                .filter_map(|e| f(e))
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>()
        };
        Ok(BrowserTableDeveloperLogPage {
            entries: selected.iter().map(|e| e.entry()).collect(),
            oldest_retained_sequence: all.first().map(|e| e.sequence),
            latest_sequence: latest,
            next_before: next,
            dropped_records: self.shared.queue_drops.load(Ordering::Relaxed)
                + self.shared.invalid.load(Ordering::Relaxed),
            persistence_healthy: self.shared.healthy.load(Ordering::Relaxed),
            total_matching: matching.len() as u64,
            oldest_timestamp_unix_ms: all.iter().map(|e| e.timestamp_unix_ms).min(),
            latest_timestamp_unix_ms: all.iter().map(|e| e.timestamp_unix_ms).max(),
            tables: facets(|e| e.context.table_id.clone()),
            categories: all
                .iter()
                .map(|e| e.category)
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect(),
            endpoints: facets(|e| e.context.endpoint.clone()),
            queue_drops: self.shared.queue_drops.load(Ordering::Relaxed),
            suppressed_records: self.shared.suppressed.load(Ordering::Relaxed),
            write_failures: self.shared.write_failures.load(Ordering::Relaxed),
            invalid_records: self.shared.invalid.load(Ordering::Relaxed),
            capture: self.capture(),
        })
    }
    pub(super) fn set_metadata(&self, network: Option<String>, build: Option<String>) {
        if let Ok(mut s) = self.shared.state.lock() {
            if let Some(v) = network {
                s.metadata["network"] = json!(clean(&v, 80));
            }
            if let Some(v) = build {
                s.metadata["build"] = json!(clean(&v, 160));
            }
        }
    }
    pub(super) fn export(
        &self,
        query: &BrowserTableDeveloperLogQuery,
    ) -> Result<BrowserTableDeveloperLogExport, BrowserError> {
        let flushed = self.flush(2000);
        let mut q = query.clone();
        q.before = None;
        q.after = None;
        // Snapshot under one lock, including records: later rotations and arrivals cannot
        // change this export's contents. Only this explicit export holds the extra <=8MiB.
        let (events, high_water, metadata) = {
            let s = self
                .shared
                .state
                .lock()
                .map_err(|_| invalid("Dev logs unavailable"))?;
            let events: Vec<_> = s
                .rows
                .values()
                .map(|r| &r.event)
                .filter(|e| e.matches(&q))
                .cloned()
                .collect();
            let metadata = json!({"record_type":"export_metadata","schema_version":2,"exported_at":iso8601(now_ms()),"run_id":self.run_id,"high_water":s.sequence,"record_count":events.len(),"build":privacy::build_metadata(&s.metadata),"capture":privacy::capture_metadata(&self.capture()),"flush_completed":flushed,"persistence_healthy":self.shared.healthy.load(Ordering::Relaxed),"queue_drops":self.shared.queue_drops.load(Ordering::Relaxed),"suppressed_records":self.shared.suppressed.load(Ordering::Relaxed),"write_failures":self.shared.write_failures.load(Ordering::Relaxed),"invalid_records":self.shared.invalid.load(Ordering::Relaxed),"oldest_retained_sequence":s.rows.keys().next(),"oldest_retained_timestamp_unix_ms":s.rows.values().map(|r|r.event.timestamp_unix_ms).min(),"sequence_note":"sequence orders events within this journal","query":privacy::query_metadata(&q)});
            (events, s.sequence, metadata)
        };
        let result = (|| -> std::io::Result<_> {
            let export_dir = self.directory.join(format!("export-{}", unique_id()));
            fs::DirBuilder::new().mode(0o700).create(&export_dir)?;
            let json_path = export_dir.join("roundtable.jsonl");
            let text_path = export_dir.join("roundtable.log");
            let meta_path = export_dir.join("metadata.json");
            let mut json_file = private_file(&json_path, true)?;
            let mut text_file = private_file(&text_path, true)?;
            let mut meta = private_file(&meta_path, true)?;
            serde_json::to_writer(&mut meta, &metadata)?;
            meta.write_all(b"\n")?;
            serde_json::to_writer(&mut json_file, &metadata)?;
            json_file.write_all(b"\n")?;
            writeln!(text_file, "# RoundTable developer history\n# {metadata}")?;
            for e in &events {
                serde_json::to_writer(&mut json_file, e)?;
                json_file.write_all(b"\n")?;
                text_file.write_all(e.text().as_bytes())?;
            }
            json_file.flush()?;
            text_file.flush()?;
            meta.flush()?;

            Ok(BrowserTableDeveloperLogExport {
                text_path: text_path.to_string_lossy().into_owned(),
                jsonl_path: json_path.to_string_lossy().into_owned(),
                metadata_path: meta_path.to_string_lossy().into_owned(),
                record_count: events.len() as u64,
                high_water,
            })
        })();
        result.map_err(|_| invalid("Dev logs export could not be saved"))
    }
}
impl Drop for Journal {
    fn drop(&mut self) {
        self.sender.take();

        {
            self.drain();
            if let Some(mut browser) = self.browser.get_mut().ok().and_then(Option::take) {
                browser.writer.end();
            }
        }
    }
}

impl Journal {
    /// Write what has been queued, and run the writer's maintenance about as
    /// often as its native thread does.
    fn drain(&self) {
        let Ok(mut browser) = self.browser.lock() else {
            return;
        };
        let Some(browser) = browser.as_mut() else {
            return;
        };
        let mut handled = false;
        while let Ok(command) = browser.receiver.try_recv() {
            browser.writer.handle(command);
            browser.writer.maintenance();
            handled = true;
        }
        if handled || browser.maintained.elapsed() >= Duration::from_millis(250) {
            if !handled {
                browser.writer.maintenance();
            }
            browser.maintained = Instant::now();
        }
    }
}
/// Write every open journal's queue: the browser host's tick
/// (`crate::wallet::browser_host::tick`), in place of the writer threads.

pub(super) fn drain_all() {
    let journals = JOURNALS
        .get()
        .and_then(|journals| journals.lock().ok())
        .map(|journals| {
            journals
                .values()
                .filter_map(Weak::upgrade)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    for journal in journals {
        journal.drain();
    }
}

struct Repeat {
    first: u64,
    last: u64,
    count: u64,
    total: u64,
    first_operation_id: Option<String>,
    event: Event,
    reported: Instant,
}
struct Writer {
    directory: PathBuf,
    shared: Arc<Shared>,
    run_id: String,
    files: [Option<File>; 2],
    stream_healthy: [bool; 2],
    stream_flush_failed: [bool; 2],
    reporting_health: bool,
    pending_shutdown: bool,
    clean_marked: bool,
    repeats: HashMap<String, Repeat>,
    last_losses: [u64; 4],
    last_report: Instant,
}
impl Writer {
    fn new(directory: PathBuf, shared: Arc<Shared>, run_id: String, healthy: bool) -> Self {
        Writer {
            directory,
            shared,
            run_id,
            files: [None, None],
            stream_healthy: [healthy; 2],
            stream_flush_failed: [false; 2],
            reporting_health: false,
            pending_shutdown: false,
            clean_marked: false,
            repeats: HashMap::new(),
            last_losses: [0; 4],
            last_report: Instant::now(),
        }
    }
    /// The journal's first records.
    fn begin(&mut self, previous_unclean: bool) {
        let mut started = Event::new(
            Category::AppRuntime,
            Level::Info,
            "journal.started",
            "Developer journal opened",
            Default::default(),
            json!({"previous_unclean_end":previous_unclean,"schema_version":2}),
        );
        started.evidence = Some("local_journal".into());
        self.write(started);
        if previous_unclean {
            // A browser tab is reloaded or closed without a shutdown, so this is how nearly
            // every run there ends. It says the last run's final lines may be missing; it is
            // not a fault to pick out among the warnings.
            self.write(Event::new(
                Category::AppRuntime,
                Level::Info,
                "journal.unclean_end",
                "Previous journal run ended without a clean shutdown",
                Default::default(),
                json!({"queued_records_may_be_missing":true}),
            ));
        }
    }
    fn handle(&mut self, command: Command) {
        match command {
            Command::Record(e, persist) => {
                if !e.level.important() {
                    self.shared.pending_low.fetch_sub(1, Ordering::Relaxed);
                }
                self.consume(e, persist);
            }
            Command::Flush(reply) => {
                self.summaries(true);
                let ok = self.flush();
                let _ = reply.try_send(ok);
            }
        }
    }
    /// The journal's last records and its clean-shutdown marker.
    fn end(&mut self) {
        self.summaries(true);
        self.write(Event::new(
            Category::AppRuntime,
            Level::Info,
            "journal.stopped",
            "Developer journal closed",
            Default::default(),
            json!({}),
        ));
        let ok = self.flush();
        let _ = write_marker(&self.directory, &self.run_id, ok);
    }
    fn consume(&mut self, e: Event, persist: bool) {
        let passive_timeout = e.category == Category::AppRuntime
            && e.event == "worker.failed"
            && matches!(e.fields["worker_loop"].as_str(), Some("chain" | "wallet"))
            && e.fields["failure_code"] == "execution.DEADLINE";
        let failure = matches!(e.level, Level::Warn | Level::Error)
            && (e.category != Category::AppRuntime || passive_timeout);
        if failure {
            let key = format!(
                "{:?}|{:?}|{:?}|{}|{}|{}|{}",
                e.category,
                e.context.table_id,
                e.context.endpoint,
                format!(
                    "{}|{:?}|{:?}|{:?}",
                    e.event, e.context.nostr_event_id, e.context.txid, e.context.signing_session_id
                ),
                e.fields
                    .get("reason_code")
                    .or_else(|| e.fields.get("reason"))
                    .or_else(|| e.fields.get("failure_kind"))
                    .or_else(|| e.fields.get("failure_code"))
                    .unwrap_or(&Value::Null),
                e.fields
                    .get("relay_text")
                    .or_else(|| e.fields.get("rpc_message"))
                    .unwrap_or(&Value::Null),
                e.fields
                    .get("stage")
                    .or_else(|| e.fields.get("worker_loop"))
                    .unwrap_or(&Value::Null)
            );
            if let Some(r) = self.repeats.get_mut(&key) {
                r.count += 1;
                r.total += 1;
                r.last = e.timestamp_unix_ms;
                r.event = e;
                self.shared.suppressed.fetch_add(1, Ordering::Relaxed);
                return;
            }
            if self.repeats.len() >= 256 {
                self.summaries(true);
                self.repeats.clear();
            }
            self.repeats.insert(
                key,
                Repeat {
                    first: e.timestamp_unix_ms,
                    last: e.timestamp_unix_ms,
                    count: 0,
                    total: 0,
                    first_operation_id: e.context.operation_id.clone(),
                    event: e.clone(),
                    reported: Instant::now(),
                },
            );
        } else if matches!(
            e.outcome.as_deref(),
            Some("completed" | "connected" | "accepted" | "ready" | "acknowledged")
        ) {
            // Only recover the same subsystem/endpoint/table; a successful socket write
            // does not recover a publication refusal, nor another table's failure.
            let family = event_family(&e);
            let keys: Vec<_> = self
                .repeats
                .iter()
                .filter(|(_, r)| {
                    r.event.category == e.category
                        && r.event.context.table_id == e.context.table_id
                        && r.event.context.endpoint == e.context.endpoint
                        && (e.category != Category::AppRuntime
                            || r.event.fields["worker_loop"] == e.fields["worker_loop"])
                        && event_family(&r.event) == family
                        && r.event.context.nostr_event_id == e.context.nostr_event_id
                        && r.event.context.txid == e.context.txid
                        && r.event.context.signing_session_id == e.context.signing_session_id
                })
                .map(|(k, _)| k.clone())
                .collect();
            for key in keys {
                if let Some(r) = self.repeats.remove(&key) {
                    self.repeat_summary(&r);
                    let mut recovered = Event::new(
                        e.category,
                        Level::Info,
                        "diagnostic.recovered",
                        "Previously failing operation recovered",
                        e.context.clone(),
                        json!({"previous_event":r.event.event,"first_failure_unix_ms":r.first,"last_failure_unix_ms":r.last,"suppressed_repeats":r.total}),
                    );
                    recovered.evidence = e.evidence.clone();
                    self.write(recovered);
                }
            }
        }
        self.shared.failed_categories.store(
            self.repeats
                .values()
                .fold(0u64, |bits, r| bits | (1 << r.event.category as u64)),
            Ordering::Relaxed,
        );
        if persist {
            self.write(e);
        }
    }
    fn repeat_summary(&mut self, r: &Repeat) {
        if r.count > 0 {
            let mut e = Event::new(
                r.event.category,
                r.event.level,
                "diagnostic.repeated",
                "Repeated diagnostic summarized",
                r.event.context.clone(),
                json!({"event":r.event.event,"worker_loop":r.event.fields.get("worker_loop"),"failure_code":r.event.fields.get("failure_code"),"reason":r.event.fields.get("reason_code").or_else(||r.event.fields.get("reason")),"count":r.count,"total_repeats":r.total,"first_operation_id":r.first_operation_id,"last_operation_id":r.event.context.operation_id,"first_unix_ms":r.first,"last_unix_ms":r.last,"next_retry":r.event.fields.get("retry_at_unix")}),
            );
            e.outcome = r.event.outcome.clone();
            e.evidence = r.event.evidence.clone();
            self.write(e);
        }
    }
    fn summaries(&mut self, force: bool) {
        let keys: Vec<_> = self
            .repeats
            .iter()
            .filter(|(_, r)| {
                r.count > 0 && (force || r.reported.elapsed() >= Duration::from_secs(30))
            })
            .map(|(k, _)| k.clone())
            .collect();
        for k in keys {
            if let Some(mut r) = self.repeats.remove(&k) {
                self.repeat_summary(&r);
                r.count = 0;
                r.reported = Instant::now();
                self.repeats.insert(k, r);
            }
        }
    }
    fn maintenance(&mut self) {
        let expired = self
            .shared
            .capture
            .lock()
            .ok()
            .and_then(|mut c| {
                if c.1.as_mut().is_some_and(|window| !window.active()) {
                    *c = (Default::default(), None);
                    Some(true)
                } else {
                    None
                }
            })
            .unwrap_or(false);
        if expired {
            self.write(Event::new(
                Category::AppRuntime,
                Level::Info,
                "capture.expired",
                "Diagnostic capture expired; recording INFO and above",
                Default::default(),
                json!({}),
            ));
        }
        if self.last_report.elapsed() < Duration::from_secs(1) {
            return;
        }
        self.last_report = Instant::now();
        self.summaries(false);
        let counters = [
            self.shared.queue_drops.load(Ordering::Relaxed),
            self.shared.suppressed.load(Ordering::Relaxed),
            self.shared.write_failures.load(Ordering::Relaxed),
            self.shared.invalid.load(Ordering::Relaxed),
        ];
        if counters[0] != self.last_losses[0]
            || counters[2] != self.last_losses[2]
            || counters[3] != self.last_losses[3]
        {
            self.last_losses = counters;
            self.write(Event::new(Category::AppRuntime,Level::Warn,"journal.loss","Developer history has diagnostic gaps",Default::default(),json!({"queue_drops":counters[0],"suppressed_repeats":counters[1],"write_failures":counters[2],"invalid_records":counters[3],"queue_drop_window":self.shared.loss_window.lock().ok().and_then(|w|serde_json::to_value(&*w).ok())})));
            self.last_losses[2] = self.shared.write_failures.load(Ordering::Relaxed);
        }
    }
    fn write(&mut self, mut e: Event) {
        if self.clean_marked {
            let _ = write_marker(&self.directory, &self.run_id, false);
            self.clean_marked = false;
            self.pending_shutdown = false;
        }
        if e.event == "app.shutdown" {
            self.pending_shutdown = true;
        }
        e = e.private_projection().bounded();
        e.run_id = self.run_id.clone();
        let stream = usize::from(!e.level.important());
        if let Ok(s) = self.shared.state.lock() {
            // Only the writer allocates IDs. Publish the head together with its row
            // after I/O, so an incremental reader cannot advance past an unseen row.
            e.sequence = s.sequence.saturating_add(1);
        } else {
            return;
        }
        let mut bytes = match serde_json::to_vec(&e) {
            Ok(b) => b,
            Err(_) => {
                self.shared.invalid.fetch_add(1, Ordering::Relaxed);
                return;
            }
        };
        bytes.push(b'\n');
        if bytes.len() > RECORD_BYTES {
            self.shared.invalid.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let result = self.append(stream, &bytes);
        let healthy = result.is_ok();
        let previous = self.shared.healthy.load(Ordering::Relaxed);
        self.stream_healthy[stream] = healthy;
        let globally_healthy =
            self.stream_healthy.iter().all(|v| *v) && !self.stream_flush_failed.iter().any(|v| *v);
        self.shared
            .healthy
            .store(globally_healthy, Ordering::Relaxed);
        if !healthy {
            self.shared.write_failures.fetch_add(1, Ordering::Relaxed);
        }
        if let Ok(mut s) = self.shared.state.lock() {
            s.sequence = e.sequence;
            let generation = s.generations[stream];
            s.stream_bytes[stream] += bytes.len();
            s.rows.insert(
                e.sequence,
                Retained {
                    event: e,
                    stream,
                    generation,
                    bytes: bytes.len(),
                },
            );
            while s.stream_bytes[stream] > 2 * FILE_BYTES as usize {
                let key = s
                    .rows
                    .iter()
                    .find(|(_, r)| r.stream == stream)
                    .map(|(k, _)| *k);
                if let Some(k) = key {
                    if let Some(r) = s.rows.remove(&k) {
                        s.stream_bytes[stream] = s.stream_bytes[stream].saturating_sub(r.bytes);
                    }
                } else {
                    break;
                }
            }
        }
        if globally_healthy && !previous && !self.reporting_health {
            self.reporting_health = true;
            self.write(Event::new(
                Category::AppRuntime,
                Level::Info,
                "journal.persistence_recovered",
                "Developer journal writes recovered",
                Default::default(),
                json!({"write_failures":self.shared.write_failures.load(Ordering::Relaxed)}),
            ));
            self.reporting_health = false;
        }
    }
    fn append(&mut self, stream: usize, bytes: &[u8]) -> std::io::Result<()> {
        let path = self.directory.join(STREAM_LEAVES[stream]);
        if self.files[stream].is_none() {
            self.files[stream] = Some(private_file(&path, true)?);
        }
        if self.files[stream].as_ref().unwrap().metadata()?.len() + bytes.len() as u64 > FILE_BYTES
        {
            self.files[stream] = None;
            fs::rename(
                &path,
                self.directory.join(format!("{}.1", STREAM_LEAVES[stream])),
            )?;
            if let Ok(mut s) = self.shared.state.lock() {
                s.generations[stream] += 1;
                let oldest = s.generations[stream] - 1;
                let keys: Vec<_> = s
                    .rows
                    .iter()
                    .filter(|(_, r)| r.stream == stream && r.generation < oldest)
                    .map(|(k, _)| *k)
                    .collect();
                for key in keys {
                    if let Some(r) = s.rows.remove(&key) {
                        s.stream_bytes[stream] = s.stream_bytes[stream].saturating_sub(r.bytes);
                    }
                }
            }
            self.files[stream] = Some(private_file(&path, true)?);
        }
        let f = self.files[stream].as_mut().unwrap();
        let length = f.metadata()?.len();
        if let Err(e) = f.write_all(bytes) {
            let _ = f.set_len(length);
            self.files[stream] = None;
            return Err(e);
        }
        Ok(())
    }
    fn flush(&mut self) -> bool {
        let previous = self.shared.healthy.load(Ordering::Relaxed);
        for (stream, file) in self.files.iter_mut().enumerate() {
            if let Some(file) = file {
                let failed = file.flush().and_then(|_| file.sync_data()).is_err();
                self.stream_flush_failed[stream] = failed;
                if failed {
                    self.shared.write_failures.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        let healthy =
            self.stream_healthy.iter().all(|v| *v) && !self.stream_flush_failed.iter().any(|v| *v);
        self.shared.healthy.store(healthy, Ordering::Relaxed);
        if healthy && !previous {
            self.write(Event::new(
                Category::AppRuntime,
                Level::Info,
                "journal.persistence_recovered",
                "Developer journal flush recovered",
                Default::default(),
                json!({"write_failures":self.shared.write_failures.load(Ordering::Relaxed)}),
            ));
        }
        let healthy = self.shared.healthy.load(Ordering::Relaxed);
        if healthy && self.pending_shutdown {
            self.clean_marked = write_marker(&self.directory, &self.run_id, true).is_ok();
        }
        healthy
    }
}
fn event_family(event: &Event) -> &str {
    event
        .fields
        .get("operation")
        .and_then(Value::as_str)
        .unwrap_or_else(|| {
            event
                .event
                .rsplit_once('.')
                .map_or(event.event.as_str(), |(family, _)| family)
        })
}
pub(super) fn private_file(path: &Path, create: bool) -> std::io::Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .append(true)
        .create(create)
        .mode(0o600)
        .custom_flags(crate::wallet::os::rfs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)?;
    let m = f.metadata()?;
    if !m.is_file()
        || m.uid() != crate::wallet::os::geteuid().as_raw()
        || m.mode() & 0o077 != 0
        || m.nlink() != 1
    {
        Err(Error::other("invalid diagnostic file"))
    } else {
        Ok(f)
    }
}
fn read_private(path: &Path, max: usize) -> std::io::Result<Vec<u8>> {
    read_bounded(&mut private_file(path, false)?, max as u64)
}

// The journal lease protects the current files. Request each bounded snapshot
// at its known size, so a browser read need not repeatedly cross to the file worker.
fn read_bounded(file: &mut File, max: u64) -> std::io::Result<Vec<u8>> {
    let length = file.metadata()?.len();
    if length > max {
        return Err(Error::other("diagnostic file exceeds bound"));
    }
    let mut bytes = vec![0; length as usize];
    file.read_exact(&mut bytes)?;
    Ok(bytes)
}
fn write_marker(dir: &Path, run: &str, clean: bool) -> std::io::Result<()> {
    let mut marker = serde_json::to_vec(&json!({"run_id":run,"clean":clean}))?;
    marker.push(b'\n');
    let mut f = private_file(&dir.join("run-state.json"), true)?;
    f.set_len(0)?;
    f.write_all(&marker)?;
    f.flush()?;
    if clean {
        f.sync_data()?;
    }
    Ok(())
}
