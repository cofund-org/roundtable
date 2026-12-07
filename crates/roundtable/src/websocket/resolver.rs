//! Bounded DNS resolution for the native asynchronous relay hub.
//! A caller stops waiting at its deadline. Blocking system lookups run on a
//! fixed worker pool, which also bounds work after a caller times out.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, TryLockError};
use std::thread::{self, JoinHandle};

use crate::websocket::budget::WireDeadline;

/// Maximum addresses one bounded resolver may return for a relay hostname.
pub const MAX_RESOLVED_RELAY_ADDRESSES: usize = 8;
/// Redaction-safe resolver failure supplied by an injected resolver.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelayResolverError {
    /// This resolver deliberately has no implementation for the requested host.
    Unavailable,
    /// The resolver's mechanically enforced deadline elapsed.
    DeadlineExceeded,
    /// Resolution failed without any remotely supplied diagnostic retention.
    Failed,
}

/// Fixed-capacity result from one injected resolver call.
#[derive(Clone, Eq, PartialEq)]
pub struct ResolvedRelayAddresses {
    addresses: [SocketAddr; MAX_RESOLVED_RELAY_ADDRESSES],
    len: u8,
}

impl ResolvedRelayAddresses {
    /// Copy one through eight addresses into the bounded resolver result.
    pub fn from_slice(addresses: &[SocketAddr]) -> Result<Self, RelayResolverError> {
        if addresses.is_empty() || addresses.len() > MAX_RESOLVED_RELAY_ADDRESSES {
            return Err(RelayResolverError::Failed);
        }
        let placeholder = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
        let mut bounded = [placeholder; MAX_RESOLVED_RELAY_ADDRESSES];
        bounded[..addresses.len()].copy_from_slice(addresses);
        Ok(Self {
            addresses: bounded,
            len: addresses.len() as u8,
        })
    }

    /// Exact bounded address view.
    #[must_use]
    pub fn as_slice(&self) -> &[SocketAddr] {
        &self.addresses[..usize::from(self.len)]
    }
}

impl fmt::Debug for ResolvedRelayAddresses {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResolvedRelayAddresses")
            .field("address_count", &self.len)
            .finish()
    }
}

/// Synchronous resolver seam whose implementation owns deadline enforcement.
///
/// This is the one piece of the production `wss://` path the crate refuses to
/// supply directly, and the boundary is deliberate. The standard library's
/// `ToSocketAddrs` has no deadline: `getaddrinfo` cannot be cancelled merely by
/// stopping the caller's wait. The connector ships [`NumericLoopbackResolver`]
/// for a resolver-free Regtest path. The service layer also ships
/// [`BoundedDnsResolver`](crate::websocket::resolver::BoundedDnsResolver) for public
/// hostnames; that adapter is explicit that it bounds caller wait and
/// process-wide worker growth, not the operating system call itself.
///
/// # The contract
///
/// - **The caller deadline binds mechanically.** [`Self::resolve`] must return
///   by `deadline`. A natively bounded lookup, preloaded cache, or cancellable
///   runtime is preferred. An adapter over an uncancellable system resolver
///   must instead own a fixed-size worker pool, abandon only the caller's wait,
///   discard generation-stale answers, and fail closed once that fixed ceiling
///   is stranded. It must never spawn one detached worker per call or otherwise
///   let repeated attempts grow process work without bound.
/// - **The connector checks both sides.** It rejects an expired deadline
///   before calling and again on return, so an implementation that overruns is
///   caught rather than trusted. That check is defence in depth and does not
///   relieve the implementation of bounding its own work.
/// - **At most [`MAX_RESOLVED_RELAY_ADDRESSES`] addresses.** Build the result
///   with [`ResolvedRelayAddresses::from_slice`], which enforces one-to-eight
///   and copies into fixed storage; the connector re-checks the bound before
///   dialing. One relay transaction dials this bounded set once, in order,
///   under the same deadline.
/// - **Retain no remote diagnostics.** A relay's DNS answer is attacker
///   influenced. Return addresses and a closed [`RelayResolverError`] only: no
///   hostnames, alias chains, resolver messages, or other remote bytes may be
///   stored, logged, or carried out of the call.
pub trait DeadlineResolver {
    /// Resolve an exact hostname and port without retaining remote diagnostics.
    ///
    /// `host` and `port` are the exact values the connector parsed out of the
    /// roster URL. An implementation resolves that name and no other: no
    /// redirect, alias substitution, or search-domain expansion, because the
    /// roster — not the network — decides which relay this is.
    ///
    /// # Errors
    ///
    /// [`RelayResolverError::DeadlineExceeded`] once the deadline is reached,
    /// and [`RelayResolverError::Unavailable`] or [`RelayResolverError::Failed`]
    /// for a refused or unusable answer. The variants are closed on purpose, so
    /// a resolver failure cannot become a channel for remote text.
    fn resolve(
        &mut self,
        host: &str,
        port: u16,
        deadline: WireDeadline,
    ) -> Result<ResolvedRelayAddresses, RelayResolverError>;
}

/// Hard ceiling on lookup worker threads one shared pool may ever own.
///
/// Two, not one, so a single overrunning lookup does not disarm the next
/// attempt; and two, not more, because the ceiling is the whole point — every
/// connector minted for every charged attempt shares this one pool, so this is
/// the number of threads the process can be holding for DNS at any moment.
pub const MAX_LOOKUP_WORKER_THREADS: usize = 2;

/// Longest host this resolver will look up, matching the DNS name limit the
/// connector's own URL profile enforces.
const MAX_LOOKUP_HOST_BYTES: usize = 253;

/// Longest single label, matching the connector's URL profile.
const MAX_LOOKUP_LABEL_BYTES: usize = 63;

/// Most addresses [`SystemHostLookup`] will carry out of one system answer.
///
/// Not the contract's bound — that is [`MAX_RESOLVED_RELAY_ADDRESSES`], applied
/// where the answer is judged. This is a cap on how much remotely influenced
/// data is copied out of the resolver's reply at all. The system resolver has
/// already materialized its whole answer by the time this code sees it, so this
/// bounds what the host carries, not what the operating system allocated.
pub const MAX_CARRIED_SYSTEM_ADDRESSES: usize = 64;

/// Thread name every lookup worker is given, so a stack dump names the pool.
const LOOKUP_WORKER_THREAD_NAME: &str = "mdk-roundtable-dns";

/// The name lookup one worker performs, behind a seam with no channel for text.
///
/// The signature is how clause 5 is enforced structurally rather than by
/// discipline: an implementation returns addresses or [`None`], and there is
/// nowhere for a hostname, an alias chain, an errno, or a resolver library's
/// message to travel. Whatever diagnostic the system produced is discarded at
/// the narrowest point in the program, by the type.
///
/// `host` arrives in **absolute** form, with the root label already appended,
/// and `port` is the roster port. An implementation resolves that exact name:
/// no redirect, no alias substitution, no search-list expansion.
///
/// The production implementation is [`SystemHostLookup`]. Injecting another is
/// the supported escape hatch for a host that cannot accept a parked worker —
/// a preloaded cache or a natively cancellable resolver are both bounded by
/// construction, and both are named as acceptable by the [`DeadlineResolver`]
/// contract itself.
pub trait HostLookup: Send + 'static {
    /// Resolve one absolute name, retaining no diagnostic of any kind.
    fn lookup(&mut self, host: &str, port: u16) -> Option<Vec<SocketAddr>>;
}

/// The production lookup: the operating system's own resolver, asked once.
///
/// [`ToSocketAddrs`] applies the platform's configured resolution — hosts file,
/// search behaviour for absolute names (none), IPv4/IPv6 policy, and the
/// RFC 6724 destination ordering that makes "the first eight" a meaningful
/// truncation rather than an arbitrary one.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemHostLookup;

impl HostLookup for SystemHostLookup {
    fn lookup(&mut self, host: &str, port: u16) -> Option<Vec<SocketAddr>> {
        // `.ok()` is the whole of clause 5 for the production path: the
        // `io::Error` — the only place an operating-system string could enter —
        // is dropped here and never named again.
        let answer = (host, port).to_socket_addrs().ok()?;
        Some(answer.take(MAX_CARRIED_SYSTEM_ADDRESSES).collect())
    }
}

/// One lookup handed to a worker, tagged with the generation that asked.
struct LookupRequest {
    generation: u64,
    host: String,
    port: u16,
    reply: SyncSender<LookupAnswer>,
}

/// One worker's reply, tagged with the generation it was asked for.
struct LookupAnswer {
    generation: u64,
    addresses: Option<Vec<SocketAddr>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WorkerStatus {
    Idle,
    Busy(u64),
    Stranded(u64),
}

struct WorkerState {
    status: WorkerStatus,
}

impl WorkerState {
    fn complete(&mut self, generation: u64) {
        match self.status {
            WorkerStatus::Busy(current) | WorkerStatus::Stranded(current)
                if current == generation =>
            {
                self.status = WorkerStatus::Idle;
            }
            _ => {}
        }
    }

    fn strand(&mut self, generation: u64) {
        if self.status == WorkerStatus::Busy(generation) {
            self.status = WorkerStatus::Stranded(generation);
        }
    }
}

/// One owned worker thread, its bounded request sender, and synchronized state.
struct WorkerSlot {
    requests: SyncSender<LookupRequest>,
    state: Arc<Mutex<WorkerState>>,
    handle: JoinHandle<()>,
}

impl WorkerSlot {
    /// Atomically claim this worker only if no request is running.
    fn reserve(&self, generation: u64) -> bool {
        let Ok(mut state) = self.state.try_lock() else {
            return false;
        };
        if state.status != WorkerStatus::Idle {
            return false;
        }
        state.status = WorkerStatus::Busy(generation);
        true
    }
}

/// The request-specific receive end a caller waits on without the pool lock.
struct LookupReservation {
    generation: u64,
    replies: Receiver<LookupAnswer>,
    worker_state: Arc<Mutex<WorkerState>>,
}

impl LookupReservation {
    fn wait(self, deadline: WireDeadline) -> Result<Vec<SocketAddr>, RelayResolverError> {
        loop {
            let Some(remaining) = deadline.remaining() else {
                self.strand();
                return Err(RelayResolverError::DeadlineExceeded);
            };
            match self
                .replies
                .recv_timeout(remaining.min(std::time::Duration::from_millis(100)))
            {
                Ok(answer) if answer.generation == self.generation => {
                    if deadline.is_expired() {
                        self.strand();
                        return Err(RelayResolverError::DeadlineExceeded);
                    }
                    self.complete();
                    return answer.addresses.ok_or(RelayResolverError::Failed);
                }
                // This channel belongs to exactly one request, so a different
                // generation is an invariant violation. Refuse it and keep
                // waiting only long enough to observe the sender close.
                Ok(_) => {}
                // The wait is only a wakeup; always check the original bound.
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => {
                    self.strand();
                    return Err(RelayResolverError::Failed);
                }
            }
        }
    }

    /// Never let a late caller overwrite a newer generation's reservation.
    fn complete(&self) {
        if let Ok(mut state) = self.worker_state.try_lock() {
            state.complete(self.generation);
        }
    }

    /// The timeout path must not block on even the short worker-state lock.
    fn strand(&self) {
        if let Ok(mut state) = self.worker_state.try_lock() {
            state.strand(self.generation);
        }
    }
}

/// The fixed-size, owned pool every clone of a resolver handle shares.
struct LookupPool {
    workers: Vec<WorkerSlot>,
    spawn: Box<dyn Fn() -> Option<WorkerSlot> + Send>,
    generation: u64,
    spawned: u64,
}

impl LookupPool {
    /// Reserve and dispatch one lookup, leaving its deadline wait to the caller.
    fn reserve(&mut self, host: &str, port: u16) -> Result<LookupReservation, RelayResolverError> {
        self.reap();
        let generation = self
            .generation
            .checked_add(1)
            .ok_or(RelayResolverError::Failed)?;
        self.generation = generation;
        let index = self
            .reserve_worker(generation)
            .ok_or(RelayResolverError::Failed)?;
        let (reply, replies) = mpsc::sync_channel(1);
        let request = LookupRequest {
            generation,
            host: host.to_owned(),
            port,
            reply,
        };
        let worker_state = Arc::clone(&self.workers[index].state);
        match self.workers[index].requests.try_send(request) {
            Ok(()) => Ok(LookupReservation {
                generation,
                replies,
                worker_state,
            }),
            Err(TrySendError::Disconnected(_)) => {
                // The worker exited between being chosen and being asked. Its
                // request receiver is gone, so joining cannot wait on DNS.
                self.retire(index);
                Err(RelayResolverError::Failed)
            }
            Err(TrySendError::Full(_)) => {
                // An idle worker cannot have a queued request. Preserve the
                // no-queue contract and quarantine this inconsistent slot.
                if let Ok(mut state) = worker_state.try_lock() {
                    state.strand(generation);
                }
                Err(RelayResolverError::Failed)
            }
        }
    }

    /// Remove workers whose request receiver can no longer make progress.
    ///
    /// A live worker returns itself from `Stranded` to `Idle` after its system
    /// lookup completes. Per-request reply channels need no stale-answer drain.
    fn reap(&mut self) {
        let dead: Vec<usize> = self
            .workers
            .iter()
            .enumerate()
            .filter_map(|(index, worker)| worker.handle.is_finished().then_some(index))
            .collect();
        for index in dead.into_iter().rev() {
            self.retire(index);
        }
    }

    /// Reserve an idle worker, spawning one only while under the pool ceiling.
    fn reserve_worker(&mut self, generation: u64) -> Option<usize> {
        for (index, worker) in self.workers.iter().enumerate() {
            if worker.reserve(generation) {
                return Some(index);
            }
        }
        if self.workers.len() >= MAX_LOOKUP_WORKER_THREADS {
            return None;
        }
        let worker = (self.spawn)()?;
        self.spawned = self.spawned.saturating_add(1);
        self.workers.push(worker);
        let index = self.workers.len() - 1;
        self.workers[index].reserve(generation).then_some(index)
    }

    /// Drop a worker whose thread is already on its way out, and join it.
    ///
    /// Only called after the handle reports completion or the request sender
    /// reports its receiver gone, so the join returns at once rather than
    /// waiting on a lookup.
    fn retire(&mut self, index: usize) {
        let WorkerSlot {
            requests,
            state,
            handle,
        } = self.workers.remove(index);
        drop(requests);
        drop(state);
        let _ = handle.join();
    }

    fn stranded(&self) -> usize {
        self.workers
            .iter()
            .filter(|worker| match worker.state.try_lock() {
                Ok(state) => matches!(state.status, WorkerStatus::Stranded(_)),
                // A contended transition is conservatively still unavailable;
                // a poisoned state can never safely be reserved again.
                Err(_) => true,
            })
            .count()
    }
}

impl Drop for LookupPool {
    fn drop(&mut self) {
        self.reap();
        for WorkerSlot {
            requests,
            state,
            handle,
        } in self.workers.drain(..)
        {
            let joinable = handle.is_finished()
                || match state.try_lock() {
                    Ok(state) => state.status == WorkerStatus::Idle,
                    Err(_) => false,
                };
            // Closing the bounded request channel wakes an idle worker. A busy
            // one exits after its uncancellable system call returns.
            drop(requests);
            drop(state);
            if !joinable {
                // Deliberately not joined. Joining would block this drop on an
                // uncancellable system call — the very thing this seam exists
                // to keep off the caller's path. No more than the fixed worker
                // ceiling can be detached this way.
                continue;
            }
            let _ = handle.join();
        }
    }
}

/// A [`DeadlineResolver`] for public hostnames over a shared, bounded pool.
///
/// Cheap to clone, and a clone is a second handle onto **one** pool rather than
/// a second pool — which is what makes the thread ceiling a property of the
/// process instead of a property of one connect attempt. See the module docs
/// for how each contract clause is discharged and for what the bound does not
/// claim.
pub struct BoundedDnsResolver {
    pool: Arc<Mutex<LookupPool>>,
}

impl Clone for BoundedDnsResolver {
    fn clone(&self) -> Self {
        Self {
            pool: Arc::clone(&self.pool),
        }
    }
}

impl Default for BoundedDnsResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for BoundedDnsResolver {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BoundedDnsResolver")
            .field("worker_threads", &self.worker_threads())
            .field("stranded_worker_threads", &self.stranded_worker_threads())
            .field("spawned_worker_threads", &self.spawned_worker_threads())
            .finish()
    }
}

impl BoundedDnsResolver {
    /// Join this resolver's workers during final root retirement. This may wait
    /// for an uncancellable OS lookup; call on a retirement thread only, after
    /// all request owners and resolver clones have been released.
    pub fn join_retirement(self) {
        while Arc::strong_count(&self.pool) > 1 {
            thread::sleep(std::time::Duration::from_millis(10));
        }
        let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        let workers = pool.workers.drain(..).collect::<Vec<_>>();
        drop(pool);
        for WorkerSlot {
            requests,
            state,
            handle,
        } in workers
        {
            drop(requests);
            drop(state);
            let _ = handle.join();
        }
    }

    /// Reserve a lookup without waiting on its completion. This uses the same
    /// fixed worker pool as synchronous callers; cancellation never frees an
    /// occupied OS lookup slot early.
    pub fn begin_lookup(
        &self,
        host: &str,
        port: u16,
        deadline: WireDeadline,
    ) -> Result<PendingDnsLookup, RelayResolverError> {
        if deadline.is_expired() {
            return Err(RelayResolverError::DeadlineExceeded);
        }
        if port == 0 {
            return Err(RelayResolverError::Unavailable);
        }
        if let Ok(address) = host.parse::<IpAddr>() {
            return Ok(PendingDnsLookup {
                reservation: None,
                immediate: Some(vec![SocketAddr::new(address, port)]),
                port,
                deadline,
            });
        }
        let absolute = absolute_name(host).ok_or(RelayResolverError::Unavailable)?;
        let reservation = self
            .pool
            .try_lock()
            .map_err(|_| RelayResolverError::Failed)?
            .reserve(&absolute, port)?;
        Ok(PendingDnsLookup {
            reservation: Some(reservation),
            immediate: None,
            port,
            deadline,
        })
    }

    /// A resolver over the operating system's own name resolution.
    #[must_use]
    pub fn new() -> Self {
        Self::with_lookup(SystemHostLookup)
    }

    /// A resolver over an injected [`HostLookup`].
    ///
    /// One `lookup` is cloned into each worker as that worker is spawned, so an
    /// implementation that shares state must share it behind its own handle.
    #[must_use]
    pub fn with_lookup<L: HostLookup + Clone>(lookup: L) -> Self {
        let spawn = Box::new(move || spawn_worker(lookup.clone()));
        Self {
            pool: Arc::new(Mutex::new(LookupPool {
                workers: Vec::new(),
                spawn,
                generation: 0,
                spawned: 0,
            })),
        }
    }

    /// Live worker threads this pool owns, or [`None`] during brief pool
    /// reservation or maintenance.
    #[must_use]
    pub fn worker_threads(&self) -> Option<usize> {
        self.pool.try_lock().ok().map(|pool| pool.workers.len())
    }

    /// Live workers whose abandoned lookup has not yet completed, or [`None`]
    /// during brief pool reservation or maintenance.
    #[must_use]
    pub fn stranded_worker_threads(&self) -> Option<usize> {
        self.pool.try_lock().ok().map(|pool| pool.stranded())
    }

    /// Cumulative worker-thread generations spawned by this pool, or [`None`]
    /// during brief pool reservation or maintenance.
    ///
    /// This is diagnostic history, not the live resource bound. It can exceed
    /// [`MAX_LOOKUP_WORKER_THREADS`] if an unexpectedly exited worker (for
    /// example, an injected [`HostLookup`] that panics) is reaped and replaced.
    /// [`Self::worker_threads`] is the live count that never exceeds the fixed
    /// ceiling.
    #[must_use]
    pub fn spawned_worker_threads(&self) -> Option<u64> {
        self.pool.try_lock().ok().map(|pool| pool.spawned)
    }

    /// Retire dead workers and report how many live workers still have an
    /// abandoned lookup in flight, or [`None`] during brief pool reservation
    /// or maintenance.
    ///
    /// Every [`resolve`](DeadlineResolver::resolve) does this first, so calling
    /// it is never required. Live workers return themselves to service as soon
    /// as an abandoned lookup finishes; this method exists for observation and
    /// for promptly joining a worker that died.
    #[must_use]
    pub fn reap_abandoned_lookups(&self) -> Option<usize> {
        let mut pool = self.pool.try_lock().ok()?;
        pool.reap();
        Some(pool.stranded())
    }

    /// The addresses to judge: a literal answered locally, or one pooled lookup.
    fn answer(
        &self,
        host: &str,
        port: u16,
        deadline: WireDeadline,
    ) -> Result<Vec<SocketAddr>, RelayResolverError> {
        if port == 0 {
            return Err(RelayResolverError::Unavailable);
        }
        if let Ok(address) = host.parse::<IpAddr>() {
            // A literal is not a name. Answering it here is both correct and
            // strictly more bounded than asking a resolver about it, and it
            // means one mint serves a loopback relay and a public one.
            return Ok(vec![SocketAddr::new(address, port)]);
        }
        let absolute = absolute_name(host).ok_or(RelayResolverError::Unavailable)?;
        let reservation = loop {
            if deadline.is_expired() {
                return Err(RelayResolverError::DeadlineExceeded);
            }
            match self.pool.try_lock() {
                Ok(mut pool) => break pool.reserve(&absolute, port),
                // Metadata reservations are short. Yielding here lets a
                // simultaneous clone finish reserving the other worker without
                // ever making this caller wait behind its DNS operation.
                Err(TryLockError::WouldBlock) => thread::yield_now(),
                Err(TryLockError::Poisoned(_)) => {
                    return Err(RelayResolverError::Failed);
                }
            }
        }?;
        reservation.wait(deadline)
    }
}

/// Nonblocking completion for a request in the fixed DNS pool. A reactor may
/// poll this handle under its existing absolute dial deadline.
pub struct PendingDnsLookup {
    reservation: Option<LookupReservation>,
    immediate: Option<Vec<SocketAddr>>,
    port: u16,
    deadline: WireDeadline,
}

impl PendingDnsLookup {
    /// `None` is still pending. A terminal answer consumes this request only.
    pub fn try_complete(&mut self) -> Result<Option<ResolvedRelayAddresses>, RelayResolverError> {
        if self.deadline.is_expired() {
            return Err(RelayResolverError::DeadlineExceeded);
        }
        if let Some(answer) = self.immediate.take() {
            return bounded_answer(&answer, self.port).map(Some);
        }
        let request = self
            .reservation
            .as_ref()
            .ok_or(RelayResolverError::Failed)?;
        match request.replies.try_recv() {
            Ok(answer) if answer.generation == request.generation => {
                if self.deadline.is_expired() {
                    request.strand();
                    return Err(RelayResolverError::DeadlineExceeded);
                }
                request.complete();
                self.reservation = None;
                bounded_answer(
                    &answer.addresses.ok_or(RelayResolverError::Failed)?,
                    self.port,
                )
                .map(Some)
            }
            Err(mpsc::TryRecvError::Empty) => Ok(None),
            _ => Err(RelayResolverError::Failed),
        }
    }
}

impl Drop for PendingDnsLookup {
    fn drop(&mut self) {
        if let Some(request) = &self.reservation {
            request.strand();
        }
    }
}

impl DeadlineResolver for BoundedDnsResolver {
    fn resolve(
        &mut self,
        host: &str,
        port: u16,
        deadline: WireDeadline,
    ) -> Result<ResolvedRelayAddresses, RelayResolverError> {
        // Clause: the deadline is checked before the resolve call — before a
        // request is generated, before a worker is spawned, before the pool is
        // even borrowed.
        if deadline.is_expired() {
            return Err(RelayResolverError::DeadlineExceeded);
        }
        let answer = self.answer(host, port, deadline)?;
        // And after it, on every path, including the local literal one.
        if deadline.is_expired() {
            return Err(RelayResolverError::DeadlineExceeded);
        }
        bounded_answer(&answer, port)
    }
}

/// Spawn one worker, or report that the thread could not be created.
fn spawn_worker<L: HostLookup>(mut lookup: L) -> Option<WorkerSlot> {
    // Capacity one is an implementation backstop, not a queue: synchronized
    // worker state permits exactly one request to be sent before completion,
    // and dispatch itself uses `try_send`.
    let (request_sender, request_receiver) = mpsc::sync_channel::<LookupRequest>(1);
    let state = Arc::new(Mutex::new(WorkerState {
        status: WorkerStatus::Idle,
    }));
    let worker_state = Arc::clone(&state);
    let handle = thread::Builder::new()
        .name(LOOKUP_WORKER_THREAD_NAME.to_owned())
        .spawn(move || {
            while let Ok(request) = request_receiver.recv() {
                let generation = request.generation;
                let addresses = lookup.lookup(&request.host, request.port);
                let answer = LookupAnswer {
                    generation,
                    addresses,
                };
                // A timed-out caller has dropped this request's receiver. No
                // other request can observe the late answer.
                let _ = request.reply.try_send(answer);
                let Ok(mut state) = worker_state.lock() else {
                    // A poisoned state can no longer be reserved safely. Exit
                    // so the pool can reap this worker rather than strand it.
                    break;
                };
                state.complete(generation);
            }
        })
        // The `io::Error` is dropped rather than reported, for the same reason
        // the lookup's is: nothing from outside this function may become text.
        .ok()?;
    Some(WorkerSlot {
        requests: request_sender,
        state,
        handle,
    })
}

/// The absolute form of a host inside the connector's own canonical profile.
///
/// [`None`] for anything outside it. The appended root label is what forbids
/// the system search list from choosing a different host than the roster named.
fn absolute_name(host: &str) -> Option<String> {
    if host.is_empty() || host.len() > MAX_LOOKUP_HOST_BYTES {
        return None;
    }
    if !host.split('.').all(is_canonical_label) {
        return None;
    }
    Some(format!("{host}."))
}

fn is_canonical_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_LOOKUP_LABEL_BYTES
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// Judge one answer whole, then bound it.
///
/// Every address must carry the roster port and be something a client could
/// dial. Only then is the answer deduplicated and truncated to
/// [`MAX_RESOLVED_RELAY_ADDRESSES`], preserving the order the resolver chose.
fn bounded_answer(
    addresses: &[SocketAddr],
    port: u16,
) -> Result<ResolvedRelayAddresses, RelayResolverError> {
    if addresses
        .iter()
        .any(|address| address.port() != port || !is_dialable(address.ip()))
    {
        return Err(RelayResolverError::Failed);
    }
    let mut bounded: Vec<SocketAddr> = Vec::with_capacity(MAX_RESOLVED_RELAY_ADDRESSES);
    for address in addresses {
        if bounded.contains(address) {
            continue;
        }
        bounded.push(*address);
        if bounded.len() == MAX_RESOLVED_RELAY_ADDRESSES {
            break;
        }
    }
    // Empty answers fall through to `from_slice`, which is the crate's own
    // one-to-eight rule and the only place the bound is expressed.
    ResolvedRelayAddresses::from_slice(&bounded)
}

/// Whether an address is one a client could dial at all.
///
/// Deliberately narrow: the unspecified and multicast forms are refused because
/// they are not destinations, and nothing else is. Private and loopback ranges
/// are *not* filtered — the roster chose this relay, a split-horizon or
/// operator-LAN deployment is legitimate, and for `wss://` the certificate must
/// still match the name whatever address answered.
fn is_dialable(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            !(address.is_unspecified() || address.is_multicast() || address.is_broadcast())
        }
        IpAddr::V6(address) => !(address.is_unspecified() || address.is_multicast()),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, Instant};

    use super::*;

    /// One documentation-range address, never actually dialed by these tests.
    fn address(last: u8, port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, last)), port)
    }

    /// A second documentation range, so "the fresh answer" is distinguishable
    /// from "the stale answer" by inspection.
    fn other_address(last: u8, port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, last)), port)
    }

    #[derive(Default)]
    struct ScriptState {
        calls: Vec<(String, u16)>,
        answers: VecDeque<Option<Vec<SocketAddr>>>,
        finished: usize,
        blocked: bool,
    }

    /// A scripted, blockable lookup, so every clause is provable with no
    /// network of any kind. It is a test double for the injected [`HostLookup`]
    /// only; the pool under test is the production one.
    #[derive(Clone, Default)]
    struct ScriptedLookup {
        state: Arc<Mutex<ScriptState>>,
        resume: Arc<Condvar>,
        panics: Arc<AtomicUsize>,
    }

    impl ScriptedLookup {
        fn locked(&self) -> std::sync::MutexGuard<'_, ScriptState> {
            self.state.lock().expect("scripted lookup state")
        }

        fn push_answer(&self, addresses: Vec<SocketAddr>) {
            self.locked().answers.push_back(Some(addresses));
        }

        fn push_failure(&self) {
            self.locked().answers.push_back(None);
        }

        fn block(&self) {
            self.locked().blocked = true;
        }

        fn panic_next(&self) {
            self.panics.fetch_add(1, Ordering::SeqCst);
        }

        fn release(&self) {
            self.locked().blocked = false;
            self.resume.notify_all();
        }

        fn calls(&self) -> Vec<(String, u16)> {
            self.locked().calls.clone()
        }

        fn finished(&self) -> usize {
            self.locked().finished
        }

        fn await_calls(&self, count: usize) {
            let limit = Instant::now() + Duration::from_secs(10);
            while self.calls().len() < count {
                assert!(Instant::now() < limit, "lookup was never dispatched");
                thread::sleep(Duration::from_millis(5));
            }
        }

        /// Wait for `count` lookups to have run to completion, so a test never
        /// races the worker it just released.
        fn await_finished(&self, count: usize) {
            let limit = Instant::now() + Duration::from_secs(10);
            while self.finished() < count {
                assert!(
                    Instant::now() < limit,
                    "a released lookup never finished: {} of {count}",
                    self.finished()
                );
                thread::sleep(Duration::from_millis(5));
            }
        }
    }

    impl HostLookup for ScriptedLookup {
        fn lookup(&mut self, host: &str, port: u16) -> Option<Vec<SocketAddr>> {
            let panic_generation = self
                .panics
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |remaining| {
                    remaining.checked_sub(1)
                })
                .unwrap_or(0);
            assert_eq!(panic_generation, 0, "synthetic lookup panic");
            let mut state = self.locked();
            state.calls.push((host.to_owned(), port));
            while state.blocked {
                state = self.resume.wait(state).expect("scripted lookup resume");
            }
            let answer = state.answers.pop_front().flatten();
            state.finished += 1;
            answer
        }
    }

    fn scripted() -> (BoundedDnsResolver, ScriptedLookup) {
        let lookup = ScriptedLookup::default();
        (BoundedDnsResolver::with_lookup(lookup.clone()), lookup)
    }

    fn deadline(millis: u64) -> WireDeadline {
        WireDeadline::after(Duration::from_millis(millis))
    }

    #[test]
    fn resolver_handles_are_send_and_sync_for_android_dispatch() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<BoundedDnsResolver>();
    }

    /// Wait until every abandoned answer has been collected, so an assertion
    /// about thread reuse is not racing the worker that was just released.
    fn await_reaped(resolver: &BoundedDnsResolver) {
        let limit = Instant::now() + Duration::from_secs(10);
        while resolver.reap_abandoned_lookups() != Some(0) {
            assert!(Instant::now() < limit, "a worker stayed stranded");
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn await_worker_count(resolver: &BoundedDnsResolver, expected: usize) {
        let limit = Instant::now() + Duration::from_secs(10);
        loop {
            let _ = resolver.reap_abandoned_lookups();
            if resolver.worker_threads() == Some(expected) {
                break;
            }
            assert!(
                Instant::now() < limit,
                "worker count never reached {expected}"
            );
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn a_deadline_already_in_the_past_refuses_without_attempting_any_work() {
        let (mut resolver, lookup) = scripted();
        lookup.push_answer(vec![address(7, 443)]);

        let expired = WireDeadline::after(Duration::ZERO);
        assert_eq!(
            resolver.resolve("relay.example", 443, expired),
            Err(RelayResolverError::DeadlineExceeded)
        );

        assert!(lookup.calls().is_empty(), "nothing may be looked up");
        assert_eq!(
            resolver.spawned_worker_threads(),
            Some(0),
            "no thread may be created for a lookup that will not happen"
        );
        assert_eq!(resolver.worker_threads(), Some(0));
    }

    #[test]
    fn an_expired_deadline_refuses_even_the_local_literal_path() {
        let (mut resolver, lookup) = scripted();

        assert_eq!(
            resolver.resolve("127.0.0.1", 8080, WireDeadline::after(Duration::ZERO)),
            Err(RelayResolverError::DeadlineExceeded)
        );
        assert!(lookup.calls().is_empty());
    }

    #[test]
    fn a_numeric_literal_is_answered_locally_without_a_lookup_or_a_thread() {
        let (mut resolver, lookup) = scripted();

        let resolved = resolver
            .resolve("127.0.0.1", 8080, deadline(2_000))
            .expect("a literal needs no resolver");

        assert_eq!(
            resolved.as_slice(),
            [SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080)]
        );
        assert!(lookup.calls().is_empty());
        assert_eq!(resolver.spawned_worker_threads(), Some(0));
    }

    #[test]
    fn the_lookup_is_asked_for_the_absolute_name_and_the_roster_port() {
        let (mut resolver, lookup) = scripted();
        lookup.push_answer(vec![address(7, 443)]);

        resolver
            .resolve("relay.example", 443, deadline(2_000))
            .expect("scripted answer");

        // The appended root label is clause 4's mechanism: no search list can
        // turn this into a different host.
        assert_eq!(lookup.calls(), vec![("relay.example.".to_owned(), 443)]);
    }

    #[test]
    fn a_host_outside_the_connector_profile_is_refused_without_a_lookup() {
        let (mut resolver, lookup) = scripted();
        let long = format!("{}.example", "a".repeat(250));

        for host in [
            "",
            "relay.example.",
            ".relay.example",
            "relay..example",
            "RELAY.example",
            "relay_example",
            "relay.example:443",
            "-relay.example",
            "relay-.example",
            "réseau.example",
            long.as_str(),
        ] {
            assert_eq!(
                resolver.resolve(host, 443, deadline(2_000)),
                Err(RelayResolverError::Unavailable),
                "{host:?} is outside the canonical profile"
            );
        }
        assert_eq!(
            resolver.resolve("relay.example", 0, deadline(2_000)),
            Err(RelayResolverError::Unavailable),
            "port zero is not a relay port"
        );

        assert!(lookup.calls().is_empty(), "nothing may be looked up");
        assert_eq!(resolver.spawned_worker_threads(), Some(0));
    }

    #[test]
    fn an_over_long_answer_is_truncated_to_the_bound_rather_than_passed_through() {
        let (mut resolver, lookup) = scripted();
        let answer: Vec<SocketAddr> = (1..=12).map(|last| address(last, 443)).collect();
        lookup.push_answer(answer.clone());

        let resolved = resolver
            .resolve("relay.example", 443, deadline(2_000))
            .expect("scripted answer");

        assert_eq!(resolved.as_slice().len(), MAX_RESOLVED_RELAY_ADDRESSES);
        assert_eq!(
            resolved.as_slice(),
            &answer[..MAX_RESOLVED_RELAY_ADDRESSES],
            "the resolver's own ordering is preserved through truncation"
        );
    }

    #[test]
    fn an_address_whose_port_is_not_the_roster_port_refuses_the_whole_answer() {
        let (mut resolver, lookup) = scripted();
        lookup.push_answer(vec![
            address(1, 443),
            address(2, 8443),
            address(3, 443),
            address(4, 443),
        ]);

        assert_eq!(
            resolver.resolve("relay.example", 443, deadline(2_000)),
            Err(RelayResolverError::Failed),
            "a resolver-supplied port must not be repaired into a partial answer"
        );
    }

    #[test]
    fn a_port_mismatch_past_the_bound_still_refuses_the_whole_answer() {
        let (mut resolver, lookup) = scripted();
        let mut answer: Vec<SocketAddr> = (1..=8).map(|last| address(last, 443)).collect();
        answer.push(address(9, 8443));
        lookup.push_answer(answer);

        // Judged whole, then truncated: an answer this code does not understand
        // is refused even where the offending entry would have been dropped.
        assert_eq!(
            resolver.resolve("relay.example", 443, deadline(2_000)),
            Err(RelayResolverError::Failed)
        );
    }

    #[test]
    fn an_address_that_is_not_a_destination_refuses_the_whole_answer() {
        for undialable in [
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 443),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)), 443),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), 443),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 443),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1)), 443),
        ] {
            let (mut resolver, lookup) = scripted();
            lookup.push_answer(vec![address(1, 443), undialable]);

            assert_eq!(
                resolver.resolve("relay.example", 443, deadline(2_000)),
                Err(RelayResolverError::Failed),
                "{undialable} is not a destination"
            );
        }
    }

    #[test]
    fn duplicate_addresses_are_collapsed_so_the_bound_carries_eight_distinct_dials() {
        let (mut resolver, lookup) = scripted();
        lookup.push_answer(vec![
            address(1, 443),
            address(1, 443),
            address(2, 443),
            address(1, 443),
        ]);

        let resolved = resolver
            .resolve("relay.example", 443, deadline(2_000))
            .expect("scripted answer");

        assert_eq!(resolved.as_slice(), [address(1, 443), address(2, 443)]);
    }

    #[test]
    fn an_empty_answer_and_a_refused_lookup_are_both_closed_enum_failures() {
        let (mut resolver, lookup) = scripted();
        lookup.push_answer(Vec::new());
        lookup.push_failure();

        for expected in [RelayResolverError::Failed, RelayResolverError::Failed] {
            assert_eq!(
                resolver.resolve("relay.example", 443, deadline(2_000)),
                Err(expected)
            );
        }
    }

    #[test]
    fn an_overrun_lookup_reports_the_deadline_and_cannot_answer_a_later_call() {
        let (mut resolver, lookup) = scripted();
        lookup.push_answer(vec![other_address(9, 443)]);
        lookup.push_answer(vec![address(1, 443)]);
        lookup.block();

        let overran = Instant::now();
        assert_eq!(
            resolver.resolve("relay.example", 443, deadline(150)),
            Err(RelayResolverError::DeadlineExceeded),
            "the caller must return at its deadline, not when DNS is done"
        );
        assert!(
            overran.elapsed() < Duration::from_secs(5),
            "the caller waited on the lookup rather than on its deadline"
        );
        assert_eq!(resolver.spawned_worker_threads(), Some(1));
        assert_eq!(resolver.stranded_worker_threads(), Some(1));

        // The abandoned lookup now completes. Its answer is addressed to a
        // generation nobody is waiting for.
        lookup.release();
        lookup.await_finished(1);
        await_reaped(&resolver);

        let resolved = resolver
            .resolve("relay.example", 443, deadline(2_000))
            .expect("the pool is serviceable again");
        assert_eq!(
            resolved.as_slice(),
            [address(1, 443)],
            "the abandoned answer must not surface as a later caller's answer"
        );
        assert_eq!(
            resolver.spawned_worker_threads(),
            Some(1),
            "the same worker is reused; a timeout must not cost a thread"
        );
    }

    #[test]
    fn repeated_overruns_never_grow_the_pool_past_its_ceiling() {
        let (mut resolver, lookup) = scripted();
        for _ in 0..MAX_LOOKUP_WORKER_THREADS {
            lookup.push_answer(vec![other_address(9, 443)]);
        }
        lookup.push_answer(vec![address(1, 443)]);
        lookup.block();

        for attempt in 1..=MAX_LOOKUP_WORKER_THREADS {
            assert_eq!(
                resolver.resolve("relay.example", 443, deadline(120)),
                Err(RelayResolverError::DeadlineExceeded)
            );
            assert_eq!(resolver.spawned_worker_threads(), Some(attempt as u64));
        }

        // Every worker is stranded and the ceiling is reached, so the next
        // attempt fails closed at once instead of spawning a third thread.
        let refused = Instant::now();
        assert_eq!(
            resolver.resolve("relay.example", 443, deadline(4_000)),
            Err(RelayResolverError::Failed)
        );
        assert!(
            refused.elapsed() < Duration::from_millis(500),
            "a pool at its ceiling must refuse immediately, not wait out the deadline"
        );
        assert_eq!(
            resolver.spawned_worker_threads(),
            Some(MAX_LOOKUP_WORKER_THREADS as u64),
            "no attempt may grow the pool past its ceiling"
        );
        assert_eq!(lookup.calls().len(), MAX_LOOKUP_WORKER_THREADS);

        lookup.release();
        lookup.await_finished(MAX_LOOKUP_WORKER_THREADS);
        await_reaped(&resolver);

        let resolved = resolver
            .resolve("relay.example", 443, deadline(2_000))
            .expect("the pool recovers once its workers report back");
        assert_eq!(resolved.as_slice(), [address(1, 443)]);
        assert_eq!(
            resolver.spawned_worker_threads(),
            Some(MAX_LOOKUP_WORKER_THREADS as u64),
            "recovery reuses the workers it already owns"
        );
    }

    #[test]
    fn clones_share_one_bounded_pool_so_a_fresh_connector_is_not_a_fresh_pool() {
        let (resolver, lookup) = scripted();
        lookup.push_answer(vec![address(1, 443)]);
        lookup.push_answer(vec![address(2, 443)]);
        lookup.block();

        // Each charged attempt takes its own clone, exactly as the mint does.
        for _ in 0..2 {
            let mut minted = resolver.clone();
            assert_eq!(
                minted.resolve("relay.example", 443, deadline(120)),
                Err(RelayResolverError::DeadlineExceeded)
            );
        }

        assert_eq!(
            resolver.spawned_worker_threads(),
            Some(2),
            "two attempts through two clones share one pool's ceiling"
        );
        assert_eq!(resolver.worker_threads(), Some(2));

        lookup.release();
        lookup.await_finished(2);
    }

    #[test]
    fn panic_replacements_increase_history_without_exceeding_the_live_ceiling() {
        let (resolver, lookup) = scripted();

        for generation in 1_u64..=3 {
            lookup.panic_next();
            let mut attempt = resolver.clone();
            assert_eq!(
                attempt.resolve("relay.example", 443, deadline(2_000)),
                Err(RelayResolverError::Failed)
            );
            await_worker_count(&resolver, 0);
            assert_eq!(resolver.spawned_worker_threads(), Some(generation));
        }
        assert!(
            resolver
                .spawned_worker_threads()
                .is_some_and(|spawned| spawned > MAX_LOOKUP_WORKER_THREADS as u64),
            "cumulative generation history is not the live ceiling"
        );

        lookup.push_answer(vec![address(1, 443)]);
        lookup.push_answer(vec![address(2, 443)]);
        lookup.block();
        let mut first = resolver.clone();
        let first_running =
            thread::spawn(move || first.resolve("relay.example", 443, deadline(2_000)));
        lookup.await_calls(1);
        let mut second = resolver.clone();
        let second_running =
            thread::spawn(move || second.resolve("relay.example", 443, deadline(2_000)));
        lookup.await_calls(2);
        assert_eq!(resolver.worker_threads(), Some(MAX_LOOKUP_WORKER_THREADS));
        assert_eq!(resolver.spawned_worker_threads(), Some(5));

        let mut refused = resolver.clone();
        assert_eq!(
            refused.resolve("relay.example", 443, deadline(2_000)),
            Err(RelayResolverError::Failed),
            "replacement history must never raise the live-worker ceiling"
        );
        assert_eq!(resolver.worker_threads(), Some(MAX_LOOKUP_WORKER_THREADS));

        lookup.release();
        assert!(first_running
            .join()
            .expect("first replacement caller")
            .is_ok());
        assert!(second_running
            .join()
            .expect("second replacement caller")
            .is_ok());
    }

    #[test]
    fn two_concurrent_clones_use_two_workers_and_both_succeed() {
        let (resolver, lookup) = scripted();
        lookup.push_answer(vec![address(1, 443)]);
        lookup.push_answer(vec![address(2, 443)]);
        lookup.block();

        let mut first = resolver.clone();
        let first_running =
            thread::spawn(move || first.resolve("relay.example", 443, deadline(2_000)));
        lookup.await_calls(1);

        let mut second = resolver.clone();
        let second_running =
            thread::spawn(move || second.resolve("relay.example", 443, deadline(2_000)));
        lookup.await_calls(2);
        assert_eq!(resolver.worker_threads(), Some(2));
        assert_eq!(resolver.spawned_worker_threads(), Some(2));

        lookup.release();
        let first_answer = first_running
            .join()
            .expect("first resolver thread")
            .expect("first concurrent lookup");
        let second_answer = second_running
            .join()
            .expect("second resolver thread")
            .expect("second concurrent lookup");
        let mut answers = vec![first_answer.as_slice()[0], second_answer.as_slice()[0]];
        answers.sort_unstable();
        assert_eq!(answers, [address(1, 443), address(2, 443)]);
    }

    #[test]
    fn a_third_clone_fails_fast_when_both_workers_are_busy() {
        let (resolver, lookup) = scripted();
        lookup.push_answer(vec![address(1, 443)]);
        lookup.push_answer(vec![address(2, 443)]);
        lookup.block();

        let mut first = resolver.clone();
        let first_running =
            thread::spawn(move || first.resolve("relay.example", 443, deadline(2_000)));
        lookup.await_calls(1);
        let mut second = resolver.clone();
        let second_running =
            thread::spawn(move || second.resolve("relay.example", 443, deadline(2_000)));
        lookup.await_calls(2);

        let mut third = resolver.clone();
        let refused_at = Instant::now();
        assert_eq!(
            third.resolve("relay.example", 443, deadline(1_000)),
            Err(RelayResolverError::Failed)
        );
        assert!(
            refused_at.elapsed() < Duration::from_millis(500),
            "a caller at the worker ceiling queued behind a busy worker"
        );
        assert_eq!(resolver.worker_threads(), Some(2));
        assert_eq!(resolver.spawned_worker_threads(), Some(2));
        assert_eq!(lookup.calls().len(), 2, "the third request was not queued");

        lookup.release();
        assert!(first_running.join().expect("first resolver thread").is_ok());
        assert!(second_running
            .join()
            .expect("second resolver thread")
            .is_ok());
    }

    #[test]
    fn concurrent_timeouts_cannot_leak_stale_answers_and_both_workers_recover() {
        let (resolver, lookup) = scripted();
        lookup.push_answer(vec![other_address(1, 443)]);
        lookup.push_answer(vec![other_address(2, 443)]);
        lookup.push_answer(vec![address(3, 443)]);
        lookup.block();

        let mut first = resolver.clone();
        let first_running =
            thread::spawn(move || first.resolve("relay.example", 443, deadline(500)));
        lookup.await_calls(1);
        let mut second = resolver.clone();
        let second_running =
            thread::spawn(move || second.resolve("relay.example", 443, deadline(500)));
        lookup.await_calls(2);

        assert_eq!(
            first_running.join().expect("first resolver thread"),
            Err(RelayResolverError::DeadlineExceeded)
        );
        assert_eq!(
            second_running.join().expect("second resolver thread"),
            Err(RelayResolverError::DeadlineExceeded)
        );
        assert_eq!(resolver.stranded_worker_threads(), Some(2));

        let mut third = resolver.clone();
        let refused_at = Instant::now();
        assert_eq!(
            third.resolve("relay.example", 443, deadline(4_000)),
            Err(RelayResolverError::Failed)
        );
        assert!(
            refused_at.elapsed() < Duration::from_millis(500),
            "a caller queued behind two stranded workers"
        );

        lookup.release();
        lookup.await_finished(2);
        await_reaped(&resolver);

        let mut recovered = resolver.clone();
        let resolved = recovered
            .resolve("relay.example", 443, deadline(2_000))
            .expect("both stranded workers return to service");
        assert_eq!(
            resolved.as_slice(),
            [address(3, 443)],
            "neither timed-out request's private reply can reach this caller"
        );
        assert_eq!(resolver.spawned_worker_threads(), Some(2));
    }

    #[test]
    fn a_name_that_cannot_resolve_fails_closed_through_the_real_system_lookup() {
        // `.invalid` is reserved by RFC 6761 and guaranteed not to resolve, and
        // an offline machine fails closed here too — no test depends on the
        // public internet.
        let mut resolver = BoundedDnsResolver::new();

        let refused = resolver
            .resolve(
                "mdk-roundtable-v2-no-such-relay.invalid",
                443,
                deadline(5_000),
            )
            .expect_err("a reserved name must never resolve");

        assert!(
            matches!(
                refused,
                RelayResolverError::Failed | RelayResolverError::DeadlineExceeded
            ),
            "the system lookup was attempted and failed closed: {refused:?}"
        );
        assert!(resolver.worker_threads() <= Some(1));
        assert_eq!(resolver.spawned_worker_threads(), Some(1));
    }

    #[test]
    fn a_literal_needs_no_thread_even_from_the_real_system_resolver() {
        let mut resolver = BoundedDnsResolver::new();

        let resolved = resolver
            .resolve("::1", 8080, deadline(2_000))
            .expect("a literal is answered locally");

        assert_eq!(
            resolved.as_slice(),
            [SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8080)]
        );
        assert_eq!(resolver.spawned_worker_threads(), Some(0));
    }
}
