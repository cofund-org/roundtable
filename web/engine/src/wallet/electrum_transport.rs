//! Process-owned, exclusively leased Electrum connections. No client escapes a lease.
use roundtable::clock::Instant;
use roundtable::elapsed::Deadline as NativeDeadline;
use std::borrow::Borrow;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::Duration;

use crate::wallet::electrum_memory::MemoryGuard;
use crate::wallet::network_runtime::{ExecutionToken, InterruptRegistration};
use crate::wallet::{BrowserError, BrowserExecutionStatus, BrowserNetwork};
use electrum_client::*;
// The browser's connection: a WebSocket the browser opens and frames itself.

mod browser_socket;
mod shared_client;

use bdk_wallet::bitcoin::{consensus::deserialize, Script, Transaction, Txid};
use roundtable_core::transport::lifecycle::RecoveryWake;
use shared_client::NativeClient;

const LINE_LIMIT: usize = 16 * 1024 * 1024;
const WIRE_LIMIT: usize = 32 * 1024 * 1024;
const QUEUE_LIMIT: usize = 64;
const IDLE_RETIRE: Duration = Duration::from_secs(60);
static NEXT_WAITER: AtomicU64 = AtomicU64::new(1);
static NETWORK_EPOCH: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Role {
    Evidence,
    ReviewEvidence,
    Bulk,
}
impl Role {
    fn index(self) -> usize {
        match self {
            Self::Evidence | Self::ReviewEvidence => 0,
            Self::Bulk => 1,
        }
    }
    fn idle(self) -> Duration {
        match self {
            Self::Evidence | Self::ReviewEvidence => Duration::from_secs(3),
            Self::Bulk => Duration::from_secs(30),
        }
    }
}

fn status(status: BrowserExecutionStatus, details: &str) -> BrowserError {
    BrowserError::Execution {
        status,
        details: details.to_owned(),
    }
}
fn io_failure(kind: io::ErrorKind, message: &'static str) -> io::Error {
    io::Error::new(kind, message)
}

struct Operation {
    memory: MemoryGuard,
    token: ExecutionToken,
    deadline: NativeDeadline,
    idle: Duration,
    wire: usize,
    line: usize,
}
struct Control {
    network_epoch: u64,

    observation_clock: roundtable::runtime::SharedClock,
    fixed_memory: MemoryGuard,
    operation: Mutex<Option<Operation>>,
    fatal: AtomicBool,
    limited: AtomicBool,
    allocation_limited: AtomicBool,

    shutdown: std::sync::OnceLock<crate::browser_net::Closer>,
}
impl Control {
    fn charge(&self, bytes: usize) -> bool {
        if self.remaining().is_err() {
            return false;
        }
        let operation = self.operation.lock().unwrap_or_else(|e| e.into_inner());
        if operation.as_ref().is_some_and(|op| op.memory.charge(bytes)) {
            true
        } else {
            self.allocation_limited.store(true, Ordering::Release);
            self.limited.store(true, Ordering::Release);
            self.retire();
            false
        }
    }
    fn remaining(&self) -> io::Result<Duration> {
        let op = self
            .operation
            .lock()
            .map_err(|_| io_failure(io::ErrorKind::Other, "operation lock poisoned"))?;
        let op = op
            .as_ref()
            .ok_or_else(|| io_failure(io::ErrorKind::NotConnected, "connection is idle"))?;
        op.token.check().map_err(|_| {
            io_failure(
                io::ErrorKind::ConnectionAborted,
                "execution canceled or expired",
            )
        })?;
        let remaining = op
            .deadline
            .remaining()
            .ok()
            .ok_or_else(|| io_failure(io::ErrorKind::TimedOut, "absolute Electrum deadline"))?;
        if self.fatal.load(Ordering::Acquire)
            || self.network_epoch != NETWORK_EPOCH.load(Ordering::Acquire)
        {
            return Err(io_failure(
                io::ErrorKind::ConnectionAborted,
                "Electrum connection retired",
            ));
        }
        Ok(remaining.min(op.idle).max(Duration::from_millis(1)))
    }
    fn record_plaintext(&self, bytes: &[u8], lines: bool) -> io::Result<()> {
        self.remaining()?;
        let mut op = self
            .operation
            .lock()
            .map_err(|_| io_failure(io::ErrorKind::Other, "operation lock poisoned"))?;
        let op = op
            .as_mut()
            .ok_or_else(|| io_failure(io::ErrorKind::NotConnected, "connection is idle"))?;
        // The shared framer/decoder reserves retained memory before allocation.
        // This physical-stream counter also charges incomplete/trailing input
        // against this exact native lease's wire and line limits.
        op.wire = op.wire.saturating_add(bytes.len());
        for byte in bytes {
            op.line = if !lines || *byte == b'\n' {
                0
            } else {
                op.line.saturating_add(1)
            };
            if op.line > LINE_LIMIT || op.wire > WIRE_LIMIT {
                self.limited.store(true, Ordering::Release);
                self.retire();
                return Err(io_failure(
                    io::ErrorKind::InvalidData,
                    "Electrum response budget exceeded",
                ));
            }
        }
        Ok(())
    }
    fn retire(&self) {
        let already_retired = self.fatal.swap(true, Ordering::AcqRel);

        if !already_retired {
            // The fatal flag closes admission before taking the short clock
            // lock. Every cloned observation then loses the same clock epoch.
            let _ = self.observation_clock.invalidate();
        }

        if let Some(closer) = self.shutdown.get() {
            closer.close();
        }
    }
}

struct Connection {
    network: BrowserNetwork,
    key: String,
    raw: NativeClient,
    control: Arc<Control>,
    idle_since: Instant,
}
struct Waiter {
    id: u64,
    generation: u64,
    key: String,
    priority: bool,
    review: bool,
    token: ExecutionToken,
    deadline: NativeDeadline,
}
#[derive(Default)]
struct Slot {
    busy: bool,
    active: std::sync::Weak<Control>,
    connection: Option<Connection>,
    waiters: VecDeque<Waiter>,
    priority_streak: u8,
}
struct Backoff {
    failures: u32,
    until: Instant,
    recovery: RecoveryWake,
    review_at: Instant,
    review_interval: Duration,
}

#[derive(Clone, Copy, PartialEq)]
enum ConnectionSource {
    Pooled,
    Dial,
    ReviewProbe,
}

impl Backoff {
    fn eligible(&self, now: Instant, review: bool) -> bool {
        self.recovery.eligible(now >= self.until) || (review && now >= self.review_at)
    }

    fn admit(&mut self, now: Instant, review: bool) -> Option<ConnectionSource> {
        if self.recovery.admit(now >= self.until) {
            return Some(ConnectionSource::Dial);
        }
        if review && now >= self.review_at {
            self.review_at = now + self.review_interval;
            return Some(ConnectionSource::ReviewProbe);
        }
        None
    }
}

#[derive(Default)]
struct ManagerState {
    slots: [Slot; 2],
    dialing: BTreeSet<String>,
    backoff: BTreeMap<String, Backoff>,
}
impl ManagerState {
    fn failed(&mut self, key: String) {
        // Failure history is an optimization, never authority. Its capacity is
        // independent of how many endpoint strings a process has visited.
        if self.backoff.len() >= 256 && !self.backoff.contains_key(&key) {
            if let Some(oldest) = self
                .backoff
                .iter()
                .min_by_key(|(_, failure)| failure.until)
                .map(|(key, _)| key.clone())
            {
                self.backoff.remove(&oldest);
            }
        }
        let failures = self
            .backoff
            .get(&key)
            .map_or(1, |value| value.failures.saturating_add(1));
        let recovery = self
            .backoff
            .get(&key)
            .map_or_else(RecoveryWake::default, |value| value.recovery);
        let cap = (1u64 << failures.saturating_sub(1).min(6)).min(60);
        let jitter = NEXT_WAITER
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_mul(6364136223846793005)
            % (cap * 500 + 1);
        let now = Instant::now();
        let cooldown_ms = cap * 500 + jitter;
        // At most three extra dials during one scheduled cooldown, shared by
        // all open reviews at this endpoint. Short outages keep ordinary pacing.
        let review_interval = Duration::from_millis(cooldown_ms.div_ceil(4).max(4_000));
        self.backoff.insert(
            key,
            Backoff {
                failures,
                until: now + Duration::from_millis(cooldown_ms),
                recovery,
                review_at: now + review_interval,
                review_interval,
            },
        );
    }
}
impl ManagerState {
    /// Retire idle connections past their idle limit: natively every second
    /// on the retirement thread, in a browser whenever a lease is requested.
    fn retire_idle(&mut self) {
        for slot in &mut self.slots {
            if slot
                .connection
                .as_ref()
                .is_some_and(|c| c.idle_since.elapsed() >= IDLE_RETIRE)
            {
                if let Some(connection) = slot.connection.take() {
                    connection.control.retire();
                }
            }
        }
    }
}
struct Manager {
    stopping: AtomicBool,
    state: Mutex<ManagerState>,
    wake: Condvar,

    workers: Mutex<Vec<std::thread::JoinHandle<()>>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ProcessPhase {
    Stopped,
    Running,
    Stopping,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ProcessStatus {
    pub phase: ProcessPhase,
    pub generation: u64,
}
#[derive(Default)]
struct ProcessRegistry {
    generation: u64,
    manager: Option<Arc<Manager>>,
}
static REGISTRY: OnceLock<Mutex<ProcessRegistry>> = OnceLock::new();
fn registry() -> &'static Mutex<ProcessRegistry> {
    REGISTRY.get_or_init(|| Mutex::new(ProcessRegistry::default()))
}

impl ProcessRegistry {
    fn reap(&mut self) {
        let retired = self.manager.as_ref().is_some_and(|manager| {
            manager.stopping.load(Ordering::Acquire)
                && Arc::strong_count(manager) == 1
                && manager
                    .workers
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .iter()
                    .all(std::thread::JoinHandle::is_finished)
        });
        if retired {
            self.manager = None;
        }
    }
    fn status(&self) -> ProcessStatus {
        ProcessStatus {
            generation: self.generation,
            phase: self
                .manager
                .as_ref()
                .map_or(ProcessPhase::Stopped, |manager| {
                    if manager.stopping.load(Ordering::Acquire) {
                        ProcessPhase::Stopping
                    } else {
                        ProcessPhase::Running
                    }
                }),
        }
    }
}
impl Manager {
    /// The browser's manager has no threads: the browser resolves names
    /// itself, and idle connections are retired when a lease is requested.

    fn start(generation: u64) -> Arc<Self> {
        let _ = generation;
        Arc::new(Manager {
            stopping: AtomicBool::new(false),
            state: Mutex::new(ManagerState::default()),
            wake: Condvar::new(),
            workers: Mutex::new(Vec::new()),
        })
    }

    fn invalidate(&self) {
        self.retire_connections(false);
    }
    fn recover(&self) {
        self.retire_connections(true);
    }
    fn retire_connections(&self, recovery_hint: bool) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if recovery_hint {
            for backoff in state.backoff.values_mut() {
                backoff.recovery.hint();
            }
        }
        for slot in &mut state.slots {
            if let Some(active) = slot.active.upgrade() {
                active.retire();
            }
            if let Some(idle) = slot.connection.take() {
                idle.control.retire();
            }
        }
        self.wake.notify_all();
    }
}
fn manager() -> Result<Arc<Manager>, BrowserError> {
    let mut registry = registry().lock().unwrap_or_else(|e| e.into_inner());
    registry.reap();
    if let Some(manager) = registry.manager.as_ref() {
        if manager.stopping.load(Ordering::Acquire) {
            return Err(status(
                BrowserExecutionStatus::Deferred,
                "Electrum process is still retiring",
            ));
        }
        return Ok(Arc::clone(manager));
    }
    registry.generation = registry
        .generation
        .checked_add(1)
        .ok_or_else(|| BrowserError::internal("Electrum generation exhausted"))?;
    let manager = Manager::start(registry.generation);
    registry.manager = Some(Arc::clone(&manager));
    Ok(manager)
}
/// Observation never starts a service or grants execution.
pub(crate) fn process_status() -> ProcessStatus {
    let mut registry = registry().lock().unwrap_or_else(|e| e.into_inner());
    registry.reap();
    registry.status()
}
/// Stop is nonblocking. A subsequent acquire waits for actual old worker/lease
/// retirement; it cannot overlap a fresh generation with a blocked old DNS job.
pub(crate) fn request_process_stop() -> ProcessStatus {
    let manager = {
        let mut registry = registry().lock().unwrap_or_else(|e| e.into_inner());
        registry.reap();
        registry.manager.as_ref().map(|manager| {
            manager.stopping.store(true, Ordering::Release);
            Arc::clone(manager)
        })
    };
    if let Some(manager) = manager {
        NETWORK_EPOCH.fetch_add(1, Ordering::AcqRel);

        manager.invalidate();
    }
    process_status()
}

/// A route/suspend hint invalidates observations but never creates execution authority.
pub(crate) fn network_epoch() -> u64 {
    NETWORK_EPOCH.load(Ordering::Acquire)
}
pub(crate) fn invalidate_network() {
    NETWORK_EPOCH.fetch_add(1, Ordering::AcqRel);
    let manager = registry()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .manager
        .clone();
    if let Some(manager) = manager {
        manager.recover();
    }
}

/// Exactly one owned slot, never Clone or Deref. Every RPC is observed here.
pub(crate) struct ElectrumLease {
    memory: MemoryGuard,
    manager: Arc<Manager>,
    role: Role,
    source: ConnectionSource,
    connection: Option<Connection>,
    registration: Option<InterruptRegistration>,
    token: ExecutionToken,
    deadline: NativeDeadline,
}
#[derive(Clone)]
pub(crate) struct EvidenceEpoch {
    control: std::sync::Weak<Control>,
    _memory: MemoryGuard,
}
impl EvidenceEpoch {
    pub(crate) fn same_connection(&self, other: &Self) -> bool {
        self.control.ptr_eq(&other.control) && self.is_current()
    }
    pub(crate) fn is_current(&self) -> bool {
        self.control.upgrade().is_some_and(|control| {
            !control.fatal.load(Ordering::Acquire)
                && control.network_epoch == NETWORK_EPOCH.load(Ordering::Acquire)
        })
    }
}
impl ElectrumLease {
    pub(crate) fn observation_clock(&self) -> roundtable::runtime::SharedClock {
        self.connection().control.observation_clock.clone()
    }

    pub(crate) fn exact_network(&self) -> BrowserNetwork {
        self.connection().network
    }
    pub(crate) fn network_epoch(&self) -> u64 {
        self.connection().control.network_epoch
    }
    pub(crate) fn watch_scripts(
        &self,
        scripts: &[bitcoin::ScriptBuf],
    ) -> Result<u64, BrowserError> {
        self.invoke(|client| client.watch_scripts(scripts))
            .map_err(BrowserError::electrum)
    }

    pub(crate) fn evidence_epoch(&self) -> EvidenceEpoch {
        EvidenceEpoch {
            control: Arc::downgrade(&self.connection().control),
            _memory: self.memory.clone(),
        }
    }
    pub(crate) fn acquire(
        endpoint: &str,
        network: BrowserNetwork,
        role: Role,
        token: &ExecutionToken,
        deadline: NativeDeadline,
        priority: bool,
    ) -> Result<Self, BrowserError> {
        Self::acquire_with_memory(
            endpoint,
            network,
            role,
            token,
            deadline,
            priority,
            MemoryGuard::new(),
        )
    }

    pub(crate) fn memory_guard(&self) -> MemoryGuard {
        self.memory.clone()
    }

    pub(crate) fn acquire_with_memory(
        endpoint: &str,
        network: BrowserNetwork,
        role: Role,
        token: &ExecutionToken,
        deadline: NativeDeadline,
        priority: bool,
        memory: MemoryGuard,
    ) -> Result<Self, BrowserError> {
        crate::wallet::validate_electrum_endpoint(endpoint)?;
        token.check()?;
        memory.require(16 * 1024)?;
        let deadline = token.deadline().map_or(deadline, |d| d.intersect(deadline));
        let key = format!("{network:?}|{endpoint}");
        let manager = manager()?;
        let id = NEXT_WAITER.fetch_add(1, Ordering::Relaxed);
        let mut state = manager
            .state
            .lock()
            .map_err(|_| BrowserError::internal("Electrum manager poisoned"))?;

        state.retire_idle();
        let slot = &mut state.slots[role.index()];
        if slot.waiters.len() >= QUEUE_LIMIT
            || slot
                .waiters
                .iter()
                .any(|w| w.generation == token.generation())
        {
            return Err(status(
                BrowserExecutionStatus::Deferred,
                "Electrum admission queue full or consumer already queued",
            ));
        }
        slot.waiters.push_back(Waiter {
            id,
            generation: token.generation(),
            key: key.clone(),
            priority,
            review: role == Role::ReviewEvidence,
            token: token.clone(),
            deadline,
        });
        loop {
            if manager.stopping.load(Ordering::Acquire) {
                state.slots[role.index()].waiters.retain(|w| w.id != id);
                manager.wake.notify_all();
                return Err(status(
                    BrowserExecutionStatus::Deferred,
                    "Electrum process is retiring",
                ));
            }
            if let Err(error) = token.check() {
                state.slots[role.index()].waiters.retain(|w| w.id != id);
                manager.wake.notify_all();
                return Err(error.into());
            }
            if deadline.remaining().is_err() {
                state.slots[role.index()].waiters.retain(|w| w.id != id);
                manager.wake.notify_all();
                return Err(status(
                    BrowserExecutionStatus::Deadline,
                    "Electrum admission deadline",
                ));
            }
            let now = Instant::now();
            state.slots[role.index()]
                .waiters
                .retain(|w| w.token.is_current() && w.deadline.remaining().is_ok());
            let slot = &state.slots[role.index()];
            let eligible = |w: &&Waiter| {
                // Dial serialization/backoff governs new sockets. A different
                // role's pending dial cannot block an already usable connection.
                slot.connection.as_ref().is_some_and(|connection| {
                    connection.key == w.key
                        && !connection.control.fatal.load(Ordering::Acquire)
                        && connection.control.network_epoch == NETWORK_EPOCH.load(Ordering::Acquire)
                }) || (!state.dialing.contains(&w.key)
                    && state
                        .backoff
                        .get(&w.key)
                        .is_none_or(|b| b.eligible(now, w.review)))
            };
            let selected = if slot.priority_streak < 2 {
                slot.waiters
                    .iter()
                    .filter(eligible)
                    .find(|w| w.priority)
                    .or_else(|| slot.waiters.iter().filter(eligible).next())
            } else {
                slot.waiters.iter().filter(eligible).next()
            };
            if !slot.busy && selected.is_some_and(|w| w.id == id) {
                let slot = &mut state.slots[role.index()];
                slot.waiters.retain(|w| w.id != id);
                slot.busy = true;
                slot.priority_streak = if priority {
                    slot.priority_streak.saturating_add(1)
                } else {
                    0
                };
                let mut connection = slot.connection.take();
                if connection
                    .as_ref()
                    .is_some_and(|c| c.key != key || c.control.fatal.load(Ordering::Acquire))
                {
                    if let Some(old) = connection.take() {
                        old.control.retire();
                        drop(old);
                    }
                }
                let owns_dial = connection.is_none();
                let source = if owns_dial {
                    // Pick and consume under the same lock, after checking the
                    // owner, deadline and capacity. A pooled socket needs no dial.
                    let source = state
                        .backoff
                        .get_mut(&key)
                        .map_or(Some(ConnectionSource::Dial), |backoff| {
                            backoff.admit(now, role == Role::ReviewEvidence)
                        });
                    let Some(source) = source else {
                        state.slots[role.index()].busy = false;
                        manager.wake.notify_all();
                        return Err(status(
                            BrowserExecutionStatus::Deferred,
                            "Electrum retry admission changed",
                        ));
                    };
                    state.dialing.insert(key.clone());
                    source
                } else {
                    ConnectionSource::Pooled
                };
                // Keep an idle-to-active handoff visible to invalidate(), and
                // capture its epoch before releasing the same registry lock.
                let epoch = NETWORK_EPOCH.load(Ordering::Acquire);
                if let Some(connection) = &connection {
                    state.slots[role.index()].active = Arc::downgrade(&connection.control);
                }
                drop(state);

                let created = match connection {
                    Some(connection) => Ok(connection),
                    None => connect(
                        &manager,
                        endpoint,
                        network,
                        key.clone(),
                        role,
                        token,
                        deadline,
                        epoch,
                        memory.clone(),
                    ),
                };
                let created = created.and_then(|connection| {
                    if NETWORK_EPOCH.load(Ordering::Acquire) != epoch
                        || connection.control.network_epoch != epoch
                        || connection.control.fatal.load(Ordering::Acquire)
                    {
                        connection.control.retire();
                        Err(status(
                            BrowserExecutionStatus::Deferred,
                            "network changed during Electrum admission",
                        ))
                    } else {
                        Ok(connection)
                    }
                });
                let mut state = manager.state.lock().unwrap_or_else(|e| e.into_inner());
                if owns_dial {
                    state.dialing.remove(&key);
                }
                let created = created.and_then(|connection| {
                    if manager.stopping.load(Ordering::Acquire)
                        || connection.control.network_epoch != NETWORK_EPOCH.load(Ordering::Acquire)
                        || connection.control.fatal.load(Ordering::Acquire)
                    {
                        connection.control.retire();
                        Err(status(
                            BrowserExecutionStatus::Deferred,
                            "Electrum connection invalidated before lease adoption",
                        ))
                    } else {
                        Ok(connection)
                    }
                });
                match created {
                    Ok(connection) => {
                        let mut operation = connection
                            .control
                            .operation
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        let line = operation.as_ref().map_or(0, |op| op.line);
                        let wire = operation
                            .as_ref()
                            .filter(|op| op.token.generation() == token.generation())
                            .map_or(0, |op| op.wire);
                        *operation = Some(Operation {
                            memory: memory.clone(),
                            token: token.clone(),
                            deadline,
                            idle: role.idle(),
                            wire,
                            line,
                        });
                        drop(operation);
                        state.slots[role.index()].active = Arc::downgrade(&connection.control);
                        let control = Arc::clone(&connection.control);
                        let registration = token.add_interrupt(Arc::new(move || control.retire()));
                        drop(state);
                        return Ok(Self {
                            memory,
                            manager,
                            role,
                            source,
                            connection: Some(connection),
                            registration: Some(registration),
                            token: token.clone(),
                            deadline,
                        });
                    }
                    Err(error) => {
                        state.slots[role.index()].busy = false;
                        if token.is_current()
                            && !manager.stopping.load(Ordering::Acquire)
                            && NETWORK_EPOCH.load(Ordering::Acquire) == epoch
                            && (source == ConnectionSource::Dial
                                || !state.backoff.contains_key(&key))
                            && !matches!(
                                error,
                                BrowserError::Execution {
                                    status: BrowserExecutionStatus::Limited
                                        | BrowserExecutionStatus::Deferred,
                                    ..
                                }
                            )
                        {
                            state.failed(key);
                        }
                        manager.wake.notify_all();
                        if let Err(cause) = token.check() {
                            return Err(cause.into());
                        }
                        if deadline.remaining().is_err() {
                            return Err(status(
                                BrowserExecutionStatus::Deadline,
                                "Electrum connection deadline",
                            ));
                        }
                        return Err(error);
                    }
                }
            }
            // A browser worker has one thread: nothing can free the slot or
            // end a dial's backoff while this call waits, so the wait ends the
            // budget now, with the error a native wait gives when it runs out.

            {
                state.slots[role.index()].waiters.retain(|w| w.id != id);
                return Err(status(
                    BrowserExecutionStatus::Deadline,
                    "Electrum admission deadline",
                ));
            }
        }
    }

    pub(crate) fn check(&self) -> Result<(), BrowserError> {
        self.token.check()?;
        if self.deadline.remaining().is_err() {
            return Err(status(
                BrowserExecutionStatus::Deadline,
                "Electrum job deadline",
            ));
        }
        if self.connection().control.limited.load(Ordering::Acquire) {
            return Err(status(
                BrowserExecutionStatus::Limited,
                "Electrum response budget",
            ));
        }
        if self.connection().control.network_epoch != NETWORK_EPOCH.load(Ordering::Acquire) {
            return Err(status(
                BrowserExecutionStatus::Deferred,
                "Electrum connection belongs to an earlier network epoch",
            ));
        }
        if self.connection().control.fatal.load(Ordering::Acquire) {
            return Err(BrowserError::electrum("Electrum connection retired"));
        }
        Ok(())
    }
    fn connection(&self) -> &Connection {
        self.connection.as_ref().expect("live Electrum lease")
    }
    fn invoke<T>(&self, call: impl FnOnce(&NativeClient) -> Result<T, Error>) -> Result<T, Error> {
        self.connection()
            .control
            .remaining()
            .map_err(Error::IOError)?;
        if !self.connection().control.charge(4096) {
            return Err(Error::IOError(io_failure(
                io::ErrorKind::InvalidData,
                "Electrum work budget",
            )));
        }
        let result = call(&self.connection().raw);
        if matches!(&result, Err(error) if !matches!(error, Error::Protocol(_) | Error::AlreadySubscribed(_)))
        {
            self.connection().control.retire();
        }
        // Even cache-only calls and long JSON deserialization must pass a post-call deadline.
        if result.is_ok() {
            self.connection()
                .control
                .remaining()
                .map_err(Error::IOError)?;
        }
        result
    }
    pub(crate) fn map_error(&self, error: Error) -> BrowserError {
        if matches!(&error, Error::InvalidResponse(value) if value.as_str() == Some("server_tip_below_previous_tip"))
        {
            return status(
                BrowserExecutionStatus::NeedsReconcile,
                "server tip is below the wallet checkpoint",
            );
        }
        if !matches!(&error, Error::Protocol(_) | Error::AlreadySubscribed(_)) {
            self.connection().control.retire();
        }
        if let Err(cause) = self.check() {
            if matches!(cause, BrowserError::Execution { .. }) {
                return cause;
            }
        }
        BrowserError::electrum_rpc(error)
    }
}
impl Drop for ElectrumLease {
    fn drop(&mut self) {
        self.registration.take();
        if let Some(mut connection) = self.connection.take() {
            let healthy = self.token.is_current()
                && self.deadline.remaining().is_ok()
                && !connection.control.fatal.load(Ordering::Acquire)
                && connection.raw.finish_operation().is_ok();
            let mut state = self.manager.state.lock().unwrap_or_else(|e| e.into_inner());
            if healthy {
                *connection
                    .control
                    .operation
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = None;
                connection.idle_since = Instant::now();
                state.backoff.remove(&connection.key);
                state.slots[self.role.index()].connection = Some(connection);
            } else {
                // Both pooled roles can lose their sockets in one outage.
                // A pooled failure or early review probe leaves the scheduled retry in place.
                if self.token.is_current()
                    && connection.control.fatal.load(Ordering::Acquire)
                    && !connection
                        .control
                        .allocation_limited
                        .load(Ordering::Acquire)
                    && !self.manager.stopping.load(Ordering::Acquire)
                    && connection.control.network_epoch == NETWORK_EPOCH.load(Ordering::Acquire)
                    && (self.source == ConnectionSource::Dial
                        || !state.backoff.contains_key(&connection.key))
                {
                    state.failed(connection.key.clone());
                }
                connection.control.retire();
                drop(connection);
            }
            state.slots[self.role.index()].active = std::sync::Weak::new();
            state.slots[self.role.index()].busy = false;
            self.manager.wake.notify_all();
        }
    }
}

/// The browser's connection: the browser resolves the name, opens the TLS
/// session and frames messages, so only `wss://` endpoints can be reached.
/// Budgets, the chain check and admission rules are the native ones.

#[allow(clippy::too_many_arguments)]
fn connect(
    manager: &Arc<Manager>,
    endpoint: &str,
    network: BrowserNetwork,
    key: String,
    role: Role,
    token: &ExecutionToken,
    deadline: NativeDeadline,
    epoch: u64,
    memory: MemoryGuard,
) -> Result<Connection, BrowserError> {
    let endpoint = crate::wallet::native_electrum_endpoint(endpoint)?;
    if endpoint.transport() != roundtable_core::transport::endpoint::ElectrumTransport::WebSocketTls
    {
        return Err(BrowserError::invalid(
            "a browser reaches Electrum only over wss://",
        ));
    }
    let fixed_memory = MemoryGuard::new_in(memory.budget());
    fixed_memory.require(1024 * 1024)?;
    let control = Arc::new(Control {
        network_epoch: epoch,

        observation_clock: roundtable::runtime::SharedClock::new()
            .map_err(|_| BrowserError::internal("chain observation clock unavailable"))?,
        fixed_memory,
        operation: Mutex::new(Some(Operation {
            memory,
            token: token.clone(),
            deadline,
            idle: role.idle(),
            wire: 0,
            line: 0,
        })),
        fatal: AtomicBool::new(false),
        limited: AtomicBool::new(false),
        allocation_limited: AtomicBool::new(false),
        shutdown: OnceLock::new(),
    });
    manager
        .state
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .slots[role.index()]
    .active = Arc::downgrade(&control);
    if NETWORK_EPOCH.load(Ordering::Acquire) != epoch {
        control.retire();
        return Err(status(
            BrowserExecutionStatus::Deferred,
            "network changed before TLS admission",
        ));
    }
    let interrupt = Arc::clone(&control);
    let _connecting_interrupt = token.add_interrupt(Arc::new(move || interrupt.retire()));
    let raw = NativeClient::new_browser(endpoint.original(), Arc::clone(&control), role).map_err(
        |error| {
            if control.limited.load(Ordering::Acquire) {
                status(
                    BrowserExecutionStatus::Limited,
                    "Electrum admission retained-memory budget",
                )
            } else {
                BrowserError::electrum_rpc(error)
            }
        },
    )?;
    crate::wallet::validate_electrum_chain(network, |height| {
        raw.block_header(height as usize)
            .map(|h| h.block_hash())
            .map_err(BrowserError::electrum_rpc)
    })?;
    token.check()?;
    control.remaining().map_err(BrowserError::electrum)?;
    Ok(Connection {
        network,
        key,
        raw,
        control,
        idle_since: Instant::now(),
    })
}

impl ElectrumApi for ElectrumLease {
    fn block_header(&self, height: usize) -> Result<bdk_wallet::bitcoin::block::Header, Error> {
        self.invoke(|client| client.block_header(height))
    }
    fn block_headers_subscribe(&self) -> Result<HeaderNotification, Error> {
        self.invoke(|client| client.block_headers_subscribe())
    }
    fn block_headers_pop(&self) -> Result<Option<HeaderNotification>, Error> {
        self.invoke(|client| client.block_headers_pop())
    }
    fn transaction_get(&self, txid: &Txid) -> Result<Transaction, Error> {
        self.invoke(|client| client.transaction_get(txid))
    }
    fn batch_transaction_get<'t, I>(&self, txids: I) -> Result<Vec<Transaction>, Error>
    where
        I: IntoIterator + Clone,
        I::Item: Borrow<&'t Txid>,
    {
        self.invoke(|client| client.batch_transaction_get(txids))
    }
    fn batch_block_header<I>(
        &self,
        heights: I,
    ) -> Result<Vec<bdk_wallet::bitcoin::block::Header>, Error>
    where
        I: IntoIterator + Clone,
        I::Item: Borrow<u32>,
    {
        self.invoke(|client| client.batch_block_header(heights))
    }

    fn raw_call(
        &self,
        method_name: &str,
        params: impl IntoIterator<Item = Param>,
    ) -> Result<serde_json::Value, Error> {
        self.invoke(|client| client.raw_call(method_name, params))
    }

    fn batch_call(&self, batch: &Batch) -> Result<Vec<serde_json::Value>, Error> {
        self.invoke(|client| client.batch_call(batch))
    }

    fn block_headers_subscribe_raw(&self) -> Result<RawHeaderNotification, Error> {
        self.invoke(|client| client.block_headers_subscribe_raw())
    }

    fn block_headers_pop_raw(&self) -> Result<Option<RawHeaderNotification>, Error> {
        self.invoke(|client| client.block_headers_pop_raw())
    }

    fn block_header_raw(&self, height: usize) -> Result<Vec<u8>, Error> {
        self.invoke(|client| client.block_header_raw(height))
    }

    fn block_headers(&self, start_height: usize, count: usize) -> Result<GetHeadersRes, Error> {
        self.invoke(|client| client.block_headers(start_height, count))
    }

    fn estimate_fee(&self, number: usize, mode: Option<EstimationMode>) -> Result<f64, Error> {
        self.invoke(|client| client.estimate_fee(number, mode))
    }

    fn relay_fee(&self) -> Result<f64, Error> {
        self.invoke(|client| client.relay_fee())
    }

    fn script_subscribe(&self, script: &Script) -> Result<Option<ScriptStatus>, Error> {
        self.invoke(|client| client.script_subscribe(script))
    }

    fn batch_script_subscribe<'s, I>(&self, scripts: I) -> Result<Vec<Option<ScriptStatus>>, Error>
    where
        I: IntoIterator + Clone,
        I::Item: Borrow<&'s Script>,
    {
        self.invoke(|client| client.batch_script_subscribe(scripts))
    }

    fn script_unsubscribe(&self, script: &Script) -> Result<bool, Error> {
        self.invoke(|client| client.script_unsubscribe(script))
    }

    fn script_pop(&self, script: &Script) -> Result<Option<ScriptStatus>, Error> {
        self.invoke(|client| client.script_pop(script))
    }

    fn script_get_balance(&self, script: &Script) -> Result<GetBalanceRes, Error> {
        self.invoke(|client| client.script_get_balance(script))
    }

    fn batch_script_get_balance<'s, I>(&self, scripts: I) -> Result<Vec<GetBalanceRes>, Error>
    where
        I: IntoIterator + Clone,
        I::Item: Borrow<&'s Script>,
    {
        self.invoke(|client| client.batch_script_get_balance(scripts))
    }

    fn script_get_history(&self, script: &Script) -> Result<Vec<GetHistoryRes>, Error> {
        self.invoke(|client| client.script_get_history(script))
    }

    fn batch_script_get_history<'s, I>(&self, scripts: I) -> Result<Vec<Vec<GetHistoryRes>>, Error>
    where
        I: IntoIterator + Clone,
        I::Item: Borrow<&'s Script>,
    {
        self.invoke(|client| client.batch_script_get_history(scripts))
    }

    fn script_list_unspent(&self, script: &Script) -> Result<Vec<ListUnspentRes>, Error> {
        self.invoke(|client| client.script_list_unspent(script))
    }

    fn batch_script_list_unspent<'s, I>(
        &self,
        scripts: I,
    ) -> Result<Vec<Vec<ListUnspentRes>>, Error>
    where
        I: IntoIterator + Clone,
        I::Item: Borrow<&'s Script>,
    {
        self.invoke(|client| client.batch_script_list_unspent(scripts))
    }

    fn transaction_get_raw(&self, txid: &Txid) -> Result<Vec<u8>, Error> {
        self.invoke(|client| client.transaction_get_raw(txid))
    }

    fn batch_transaction_get_raw<'t, I>(&self, txids: I) -> Result<Vec<Vec<u8>>, Error>
    where
        I: IntoIterator + Clone,
        I::Item: Borrow<&'t Txid>,
    {
        self.invoke(|client| client.batch_transaction_get_raw(txids))
    }

    fn batch_block_header_raw<I>(&self, heights: I) -> Result<Vec<Vec<u8>>, Error>
    where
        I: IntoIterator + Clone,
        I::Item: Borrow<u32>,
    {
        self.invoke(|client| client.batch_block_header_raw(heights))
    }

    fn batch_estimate_fee<I>(&self, numbers: I) -> Result<Vec<f64>, Error>
    where
        I: IntoIterator + Clone,
        I::Item: Borrow<usize>,
    {
        self.invoke(|client| client.batch_estimate_fee(numbers))
    }

    fn transaction_broadcast_raw(&self, raw_tx: &[u8]) -> Result<Txid, Error> {
        if !self
            .connection()
            .control
            .charge(raw_tx.len().saturating_mul(8))
        {
            return Err(Error::IOError(io_failure(
                io::ErrorKind::InvalidData,
                "broadcast encoding work budget",
            )));
        }
        let expected: Transaction = deserialize(raw_tx)?;
        let _dispatch = self.token.begin().map_err(|error| {
            Error::IOError(io::Error::new(io::ErrorKind::ConnectionAborted, error))
        })?;
        self.invoke(|client| {
            let returned = client.transaction_broadcast_raw(raw_tx)?;
            if returned != expected.compute_txid() {
                return Err(Error::InvalidResponse(
                    "broadcast_transaction_id_mismatch".into(),
                ));
            }
            Ok(returned)
        })
    }

    fn transaction_broadcast_package_raw<T: AsRef<[u8]>>(
        &self,
        raw_txs: &[T],
    ) -> Result<BroadcastPackageRes, Error> {
        self.invoke(|client| client.transaction_broadcast_package_raw(raw_txs))
    }

    fn transaction_get_merkle(&self, txid: &Txid, height: usize) -> Result<GetMerkleRes, Error> {
        self.invoke(|client| client.transaction_get_merkle(txid, height))
    }

    fn batch_transaction_get_merkle<I>(
        &self,
        txids_and_heights: I,
    ) -> Result<Vec<GetMerkleRes>, Error>
    where
        I: IntoIterator + Clone,
        I::Item: Borrow<(Txid, usize)>,
    {
        self.invoke(|client| client.batch_transaction_get_merkle(txids_and_heights))
    }

    fn txid_from_pos(&self, height: usize, tx_pos: usize) -> Result<Txid, Error> {
        self.invoke(|client| client.txid_from_pos(height, tx_pos))
    }

    fn txid_from_pos_with_merkle(
        &self,
        height: usize,
        tx_pos: usize,
    ) -> Result<TxidFromPosRes, Error> {
        self.invoke(|client| client.txid_from_pos_with_merkle(height, tx_pos))
    }

    fn server_features(&self) -> Result<ServerFeaturesRes, Error> {
        self.invoke(|client| client.server_features())
    }

    fn mempool_get_info(&self) -> Result<MempoolInfoRes, Error> {
        self.invoke(|client| client.mempool_get_info())
    }

    fn ping(&self) -> Result<(), Error> {
        self.invoke(|client| client.ping())
    }

    fn calls_made(&self) -> Result<usize, Error> {
        self.invoke(|client| client.calls_made())
    }
}
