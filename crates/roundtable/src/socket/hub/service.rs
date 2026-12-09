//! Shared endpoint ownership and loss-aware raw protocol routing.

use super::rt::{self, Runtime};
use super::{
    application_probe::Probe as ApplicationProbe,
    control_probe::ControlProbe,
    memory::{Memory, Reservation},
    policy, Authority, EndpointKey, Envelope, HubError, KeepaliveProfile, LivenessSnapshot,
    ProbeStatus, WritePermit, WriteState,
};
use crate::clock::Instant;
use crate::elapsed::{Deadline as NativeDeadline, Instant as NativeInstant};
use crate::socket::{
    grammar::{self, RelayMessage, SubscriptionId},
    transport,
};
use futures_util::{future::BoxFuture, Sink, SinkExt, StreamExt};
use roundtable_core::runtime::lifecycle::RecoveryWake;
use std::collections::{BTreeMap, VecDeque};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    Arc, Mutex, Weak,
};
use std::time::Duration;
use tokio::sync::{mpsc, Notify, Semaphore};
use tungstenite::Message;

use crate::socket::seams::RequestPurpose;

type ScopeId = u64;
type Reply = std::sync::mpsc::SyncSender<Result<(), HubError>>;
type Writer = futures_util::stream::SplitSink<transport::Socket, Message>;
type WriteCompletion = (Writer, Option<Outgoing>, Result<(), HubError>);
type PendingWrite = BoxFuture<'static, WriteCompletion>;
type LateAcknowledgement = ([u8; 32], Weak<Owner>, Option<WritePermit>, Instant);

struct Inbox {
    sealed: bool,
    messages: VecDeque<Envelope>,
    bytes: usize,
    // Entries and bytes of `messages` that belong to a prepaid history page.
    // A page is admitted, and bounded, on its own allowance; every other
    // message (live events, end markers, receipts, closures, challenges) is
    // bounded by the owner allowance over the other entries only, so a page
    // waiting to be read cannot make the owner refuse its own live traffic.
    page_entries: usize,
    page_bytes: usize,
    gap: bool,
    // Clearing a reported gap cannot restore previously captured authority.
    // MAX permanently refuses new observations instead of wrapping this fence.
    loss_epoch: u64,
    closed: Option<HubError>,
    retired: VecDeque<(SubscriptionId, usize)>,
    observation_serial: u64,
    observations: Vec<ObservationPrefix>,
}
struct ObservationPrefix {
    token: u64,
    remaining: usize,
    failed: bool,
}
impl Inbox {
    fn mark_gap(&mut self) {
        if !self.gap {
            self.loss_epoch = self.loss_epoch.saturating_add(1);
        }
        self.gap = true;
        for prefix in &mut self.observations {
            // Loss after an already delivered cut cannot rewrite that history.
            if prefix.remaining > 0 {
                prefix.failed = true;
            }
        }
    }
}
struct Owner {
    id: ScopeId,
    observer: Option<Arc<dyn crate::socket::observation::RelayObserver>>,
    authority: Authority,
    execution: Authority,
    inbox: Mutex<Inbox>,
    outgoing_count: AtomicUsize,
    outgoing_bytes: AtomicUsize,
    wake: Arc<Notify>,
    bridge: super::wake::WakeBridge,
    terminal: AtomicBool,
    identity: Mutex<Option<[u8; 32]>>,
    page_reservation: Mutex<Weak<Reservation>>,
    parked: AtomicBool,
}
impl Owner {
    fn observer_scope(
        &self,
    ) -> Option<(String, &Arc<dyn crate::socket::observation::RelayObserver>)> {
        let observer = self.observer.as_ref()?;
        let key = observer
            .table_scope()
            .map(str::to_owned)
            .unwrap_or_else(|| format!("port:{}", self.id));
        Some((key, observer))
    }

    fn retire_subscription(&self, id: SubscriptionId) {
        if let Ok(mut inbox) = self.inbox.lock() {
            if !inbox.sealed && !inbox.retired.iter().any(|(old, _)| *old == id) {
                if inbox.retired.len() < policy::OWNER_ENTRIES {
                    let prefix = inbox.messages.len();
                    inbox.retired.push_back((id, prefix));
                } else {
                    inbox.mark_gap();
                }
            }
        }
        self.wake.notify_one();
        self.bridge.notify();
    }
    fn is_current(&self) -> bool {
        self.authority.is_current()
            && self.execution.is_current()
            && !self.terminal.load(Ordering::Acquire)
    }
    fn gap(&self) {
        if let Ok(mut inbox) = self.inbox.lock() {
            inbox.mark_gap();
        }
        self.wake.notify_one();
        self.bridge.notify();
    }
    fn close(&self, error: HubError) {
        self.terminal.store(true, Ordering::Release);
        if let Ok(mut inbox) = self.inbox.lock() {
            inbox.closed = Some(error);
        }
        self.wake.notify_one();
        self.bridge.notify();
    }
    /// A message on a prepaid history page (its reservation says so) is
    /// bounded by the page allowance; every other message by the owner
    /// allowance over the other entries.
    fn receive(&self, raw: &[u8], reservation: Arc<Reservation>) -> bool {
        let Ok(mut inbox) = self.inbox.lock() else {
            return false;
        };
        if inbox.sealed {
            return true;
        }
        let finite = reservation.is_page();
        let (max_count, max_bytes, entries, bytes) = if finite {
            (
                policy::PAGE_EVENTS + policy::OWNER_ENTRIES,
                policy::page_bytes(policy::PAGE_EVENTS).unwrap_or(0),
                inbox.page_entries,
                inbox.page_bytes,
            )
        } else {
            (
                policy::OWNER_ENTRIES,
                policy::OWNER_INBOX_BYTES,
                inbox.messages.len().saturating_sub(inbox.page_entries),
                inbox.bytes.saturating_sub(inbox.page_bytes),
            )
        };
        if entries >= max_count || bytes.saturating_add(raw.len()) > max_bytes {
            inbox.mark_gap();
            self.wake.notify_one();
            self.bridge.notify();
            return false;
        }
        inbox.bytes += raw.len();
        if finite {
            inbox.page_entries += 1;
            inbox.page_bytes += raw.len();
        }
        inbox.messages.push_back(Envelope::new(raw, reservation));
        self.wake.notify_one();
        self.bridge.notify();
        true
    }
}

struct QueueCharge(Arc<AtomicUsize>);
impl Drop for QueueCharge {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}
struct Charge {
    owner: Arc<Owner>,
    bytes: usize,
    _endpoint: QueueCharge,
}
impl Drop for Charge {
    fn drop(&mut self) {
        self.owner.outgoing_count.fetch_sub(1, Ordering::AcqRel);
        self.owner
            .outgoing_bytes
            .fetch_sub(self.bytes, Ordering::AcqRel);
    }
}
#[derive(Default)]
struct WriteTimes {
    started: Option<NativeInstant>,
    flushed: Option<NativeInstant>,
}
struct Outgoing {
    evidence: Option<crate::socket::seams::evidence::SendTicket>,
    times: Arc<Mutex<WriteTimes>>,
    purpose: Option<RequestPurpose>,
    // Set only after page allocation was actually refused. Queued work or
    // rate limiting alone does not justify retiring a healthy history read.
    waiting_page_bytes: Option<usize>,
    owner: Arc<Owner>,
    bytes: Envelope,
    deadline: NativeDeadline,
    permit: Option<WritePermit>,
    reply: Reply,
    _charge: Charge,
    queued: Instant,
    retry_at: Instant,
    // A shared token refill must wake all rate waiters together. A per-item
    // retry timer lets a younger request repeatedly steal that token.
    request_rate_wait: bool,
    started: Arc<AtomicBool>,
    canceled: Authority,
}

impl Outgoing {
    fn priority(&self) -> bool {
        if let Some(permit) = &self.permit {
            return permit.class == super::WriteClass::DurableOriginal;
        }
        if matches!(
            self.purpose,
            Some(RequestPurpose::Interactive | RequestPurpose::Observation)
        ) {
            return true;
        }
        let prefix = self.bytes.as_bytes();
        prefix.starts_with(b"[\"AUTH\"") || prefix.starts_with(b"[\"CLOSE\"")
    }

    fn defer_request_rate(&mut self) {
        self.request_rate_wait = true;
    }

    /// Read-only diagnostics: keep admission, credit, and deadlines unchanged.
    fn trace_deferred(&self, _reason: &str, _now: Instant) {
        #[cfg(any(any(test, feature = "test-support"), debug_assertions))]
        if std::env::var_os("MDK_TALLY_TRACE").is_some() {
            let queued_ms = _now.saturating_duration_since(self.queued).as_millis();
            // Admission retries every 100ms; sample roughly once per second.
            if queued_ms < 1_000 || queued_ms % 1_000 >= 100 {
                return;
            }
            let id = serde_json::from_slice::<serde_json::Value>(self.bytes.as_bytes())
                .ok()
                .and_then(|value| value.get(1)?.as_str().map(str::to_owned));
            let page_refs = self
                .owner
                .page_reservation
                .lock()
                .ok()
                .map(|page| page.strong_count());
            let inbox_messages = self
                .owner
                .inbox
                .lock()
                .ok()
                .map(|inbox| inbox.messages.len());
            eprintln!("Tally request deferred id={id:?} owner={} purpose={:?} queued_ms={queued_ms} reason={_reason} page_refs={page_refs:?} inbox_messages={inbox_messages:?}",
                self.owner.id, self.purpose);
        }
    }
}

/// A request whose owner stopped reading (a page of its results expired
/// unread) stays held until that owner drains again, so meanwhile it cannot
/// use the wire. Keepalive does not wait for it.
fn held_until_read(item: &Outgoing) -> bool {
    item.owner.parked.load(Ordering::Acquire)
}

fn select_outgoing(
    pending: &VecDeque<Outgoing>,
    now: Instant,
    priority_run: u8,
    request_ready: bool,
) -> Option<usize> {
    pending
        .iter()
        .enumerate()
        .filter(|(_, item)| item.retry_at <= now && (!item.request_rate_wait || request_ready))
        .min_by_key(|(_, item)| {
            (
                if priority_run >= 2 {
                    item.priority()
                } else {
                    !item.priority()
                },
                item.queued,
            )
        })
        .map(|(index, _)| index)
}

impl Drop for Outgoing {
    fn drop(&mut self) {
        if let Some(permit) = &self.permit {
            match permit.state() {
                WriteState::Offered | WriteState::Submitted => {
                    permit.revoke_before_start();
                }
                WriteState::Started => permit.finish(WriteState::Unknown),
                _ => {}
            }
        }
    }
}

#[derive(Default)]
struct DialOutage {
    cause: Option<crate::socket::seams::LinkDiagnostic>,
    notified: std::collections::BTreeSet<String>,
}

struct Endpoint {
    outage: Mutex<DialOutage>,
    keepalive: KeepaliveProfile,
    heartbeat_idle: Duration,
    heartbeat_reply: Duration,
    liveness: Mutex<LivenessSnapshot>,
    url: String,
    owners: Mutex<BTreeMap<ScopeId, Weak<Owner>>>,
    commands: mpsc::Sender<Outgoing>,
    queued: Arc<AtomicUsize>,
    wake: Arc<Notify>,
    connection: AtomicU64,
    stopping: AtomicBool,
    network_epoch: AtomicU64,
    #[cfg(test)]
    retry_observation: Mutex<Option<(u32, Instant)>>,
    generation: Mutex<Authority>,
    offered: Mutex<Option<WritePermit>>,
    writer_available: AtomicBool,
    close_when_idle: AtomicBool,
    authentication: Mutex<super::authentication::Authentication>,
    subscriptions: Mutex<super::subscriptions::SubscriptionAdmission>,
}
impl Endpoint {
    fn report_dial(
        &self,
        failure: Option<crate::socket::seams::LinkDiagnostic>,
        connection: Option<u64>,
    ) {
        let Ok(mut episode) = self.outage.lock() else {
            return;
        };
        let owners = self.owners();
        let observers: BTreeMap<_, _> = owners
            .iter()
            .filter_map(|owner| owner.observer_scope())
            .collect();
        if failure.is_none() && episode.cause.is_none() {
            return;
        }
        let sinks: Vec<_> = if failure.is_some() {
            if episode.notified.len() >= policy::ENDPOINT_SCOPES {
                episode.notified.retain(|key| observers.contains_key(key));
            }
            observers
                .into_iter()
                .filter_map(|(key, sink)| episode.notified.insert(key).then_some(sink))
                .collect()
        } else {
            let notified = std::mem::take(&mut episode.notified);
            observers
                .into_iter()
                .filter_map(|(key, sink)| notified.contains(&key).then_some(sink))
                .collect()
        };
        episode.cause = failure;
        drop(episode);
        for sink in sinks {
            crate::socket::observation::emit_connection(sink, &self.url, connection, failure);
        }
    }
    fn notify_attached_owner(&self, owner: &Owner) {
        let Some((scope, observer)) = owner.observer_scope() else {
            return;
        };
        let Ok(mut episode) = self.outage.lock() else {
            return;
        };
        if let Some(cause) = episode.cause {
            if episode.notified.len() >= policy::ENDPOINT_SCOPES {
                let owners = self.owners();
                let scopes: std::collections::BTreeSet<_> = owners
                    .iter()
                    .filter_map(|o| o.observer_scope().map(|(key, _)| key))
                    .collect();
                episode.notified.retain(|key| scopes.contains(key));
            }
            if episode.notified.insert(scope) {
                drop(episode);
                crate::socket::observation::emit_connection(observer, &self.url, None, Some(cause));
            }
        }
    }

    fn materialized_owners(&self) -> usize {
        let Ok(mut owners) = self.owners.lock() else {
            return policy::ENDPOINT_SCOPES;
        };
        owners.retain(|_, owner| owner.strong_count() > 0);
        owners.len()
    }
    fn registered_owners(&self) -> Vec<Arc<Owner>> {
        let Ok(mut owners) = self.owners.lock() else {
            return Vec::new();
        };
        owners.retain(|_, owner| owner.strong_count() > 0);
        owners.values().filter_map(Weak::upgrade).collect()
    }
    fn owners(&self) -> Vec<Arc<Owner>> {
        self.registered_owners()
            .into_iter()
            .filter(|owner| owner.is_current())
            .collect()
    }
    fn execution_revoked(&self) -> bool {
        self.owners
            .lock()
            .map(|owners| {
                owners
                    .values()
                    .filter_map(Weak::upgrade)
                    .any(|owner| !owner.execution.is_current())
            })
            .unwrap_or(true)
    }
    fn broadcast_failure(&self, error: HubError) {
        for owner in self.owners() {
            owner.close(error);
        }
    }
}

/// One process transport service. Explicit isolated instances are available for
/// controlled fixtures; application constructors all use `process()`.
pub struct SharedRelayHub {
    keepalive: KeepaliveProfile,
    heartbeat_idle: Duration,
    heartbeat_reply: Duration,
    runtime: Runtime,
    endpoints: Mutex<BTreeMap<EndpointKey, Arc<Endpoint>>>,
    memory: Memory,
    bridge: super::wake::WakeBridge,
    active: Arc<Semaphore>,
    dials: Arc<Semaphore>,
    demanded: Arc<AtomicUsize>,
    resolver: transport::Resolver,
    next_scope: AtomicU64,
    stopping: AtomicBool,
    // Host route and sleep signals, counted for the whole transport. An
    // endpoint whose owners have all lost their socket retires and leaves the
    // registry, so its own counter cannot be relied on to hear a later signal.
    network_epoch: AtomicU64,
}
fn relay_runtime() -> Result<Runtime, HubError> {
    Runtime::new().map_err(|_| HubError::Io)
}

impl SharedRelayHub {
    pub(super) fn create() -> Result<Arc<Self>, HubError> {
        Self::create_profile(
            KeepaliveProfile::compiled(),
            policy::HEARTBEAT_IDLE,
            policy::HEARTBEAT_REPLY,
        )
    }
    fn create_profile(
        keepalive: KeepaliveProfile,
        heartbeat_idle: Duration,
        heartbeat_reply: Duration,
    ) -> Result<Arc<Self>, HubError> {
        let runtime = relay_runtime()?;
        Ok(Arc::new(Self {
            keepalive,
            heartbeat_idle,
            heartbeat_reply,
            runtime,
            endpoints: Mutex::new(BTreeMap::new()),
            memory: Memory::default(),
            bridge: super::wake::WakeBridge::new().map_err(|_| HubError::Io)?,
            active: Arc::new(Semaphore::new(policy::ACTIVE_ENDPOINTS)),
            dials: Arc::new(Semaphore::new(policy::DIALS)),
            demanded: Arc::new(AtomicUsize::new(0)),
            resolver: transport::Resolver::new(),
            next_scope: AtomicU64::new(1),
            stopping: AtomicBool::new(false),
            network_epoch: AtomicU64::new(0),
        }))
    }
    /// The sole app hub. Initialization failure is returned rather than causing
    /// a fallback to independent per-table sockets.
    pub fn process() -> Result<Arc<Self>, HubError> {
        super::registry::process(true)
    }
    /// Network/lifecycle callbacks must never construct a dormant runtime.
    pub fn existing_process() -> Result<Arc<Self>, HubError> {
        super::registry::process(false)
    }
    /// Deliver a host route or sleep signal to the process transport, if one is
    /// running. Never constructs one, and never drops the signal to contention.
    pub fn invalidate_process_network() {
        super::registry::invalidate_network();
    }
    /// Observe the process lifecycle without constructing transport.
    pub fn process_status() -> super::ProcessStatus {
        super::registry::status()
    }
    /// Fence the final process root and retire its workers off the caller.
    /// Call only after releasing every app owner; table close uses local revoke.
    pub fn request_process_stop() -> super::ProcessStatus {
        super::registry::stop()
    }
    #[cfg(test)]
    pub(super) fn test_network_epoch(&self) -> u64 {
        self.network_epoch.load(Ordering::Acquire)
    }
    /// Stop the actors and join the hub's helpers. An admitted page can outlive
    /// its ScopePort and the reactor; the caller waits until the returned
    /// budget is empty, so its last envelope/credit clone has released the old
    /// process allocation before the registry may construct a replacement with
    /// a fresh byte budget.
    pub(super) fn retire(self) -> Memory {
        let Self {
            runtime,
            endpoints,
            resolver,
            bridge,
            memory,
            ..
        } = self;
        drop(runtime);
        drop(endpoints);
        resolver.join_retirement();
        bridge.join_retirement();
        memory
    }
    /// An explicit fixture service, never selected by a production fallback.
    #[cfg(any(test, feature = "test-support"))]
    pub fn isolated() -> Result<Arc<Self>, HubError> {
        Self::create_profile(
            KeepaliveProfile::NativeControl,
            policy::HEARTBEAT_IDLE,
            policy::HEARTBEAT_REPLY,
        )
    }
    /// Explicit fixture profile; cannot replace a running application hub.
    #[cfg(any(test, feature = "test-support"))]
    pub fn isolated_with_keepalive(profile: KeepaliveProfile) -> Result<Arc<Self>, HubError> {
        Self::create_profile(profile, policy::HEARTBEAT_IDLE, policy::HEARTBEAT_REPLY)
    }
    #[cfg(test)]
    pub(super) fn application_fixture(
        idle: Duration,
        reply: Duration,
    ) -> Result<Arc<Self>, HubError> {
        Self::create_profile(KeepaliveProfile::ApplicationProbe, idle, reply)
    }
    #[cfg(test)]
    /// Immutable profile shared by every physical generation in this hub.
    pub fn keepalive_profile(&self) -> KeepaliveProfile {
        self.keepalive
    }

    /// Attach one route owner without dialing or waiting on network I/O. The
    /// original route remains with the owner; aliases share only this endpoint.
    pub fn attach(
        self: &Arc<Self>,
        url: &str,
        authority: Authority,
    ) -> Result<ScopePort, HubError> {
        if self.stopping.load(Ordering::Acquire) || !authority.is_current() {
            return Err(HubError::Revoked);
        }
        let key = EndpointKey::parse(url)?;
        let mut endpoints = self.endpoints.try_lock().map_err(|_| HubError::Deferred)?;
        // Shutdown fences under this same registry lock. An admission that
        // passed the optimistic check cannot create an owner after retirement.
        if self.stopping.load(Ordering::Acquire) || !authority.is_current() {
            return Err(HubError::Revoked);
        }
        endpoints.retain(|_, endpoint| !endpoint.stopping.load(Ordering::Acquire));
        let registered = endpoints
            .values()
            .map(|endpoint| endpoint.materialized_owners())
            .sum::<usize>();
        if registered >= policy::SCOPES {
            return Err(HubError::Deferred);
        }
        let endpoint = if let Some(endpoint) = endpoints.get(&key) {
            endpoint.clone()
        } else {
            if endpoints.len() >= policy::ENDPOINTS {
                return Err(HubError::Deferred);
            }
            let (commands, receiver) = mpsc::channel(policy::REQUESTS);
            let endpoint = Arc::new(Endpoint {
                outage: Mutex::default(),
                keepalive: self.keepalive,
                heartbeat_idle: self.heartbeat_idle,
                heartbeat_reply: self.heartbeat_reply,
                liveness: Mutex::new(LivenessSnapshot {
                    profile: self.keepalive,
                    last_activity: None,
                    probe: ProbeStatus::NeverProbed,
                }),
                url: url.to_owned(),
                owners: Mutex::new(BTreeMap::new()),
                commands,
                queued: Arc::new(AtomicUsize::new(0)),
                wake: Arc::new(Notify::new()),
                connection: AtomicU64::new(0),
                stopping: AtomicBool::new(false),
                network_epoch: AtomicU64::new(0),
                #[cfg(test)]
                retry_observation: Mutex::new(None),
                generation: Mutex::new(Authority::default()),
                offered: Mutex::new(None),
                writer_available: AtomicBool::new(false),
                close_when_idle: AtomicBool::new(false),
                authentication: Mutex::new(Default::default()),
                subscriptions: Mutex::new(Default::default()),
            });
            endpoints.insert(key, endpoint.clone());
            // Actors own only transport resources, never the Runtime owner.
            // The final hub cannot consequently be dropped on a reactor worker.
            let actor_endpoint = endpoint.clone();
            let active = self.active.clone();
            let dials = self.dials.clone();
            let memory = self.memory.clone();
            let resolver = self.resolver.clone();
            let demanded = self.demanded.clone();
            self.runtime.spawn(async move {
                run_endpoint(
                    actor_endpoint,
                    receiver,
                    active,
                    dials,
                    memory,
                    resolver,
                    demanded,
                )
                .await;
            });
            endpoint
        };
        let mut owners = endpoint.owners.lock().map_err(|_| HubError::Io)?;
        if owners.len() >= policy::ENDPOINT_SCOPES {
            return Err(HubError::Deferred);
        }
        let id = self.next_scope.fetch_add(1, Ordering::AcqRel);
        if id == u64::MAX {
            return Err(HubError::Capacity);
        }
        let owner = Arc::new(Owner {
            id,
            observer: crate::socket::observation::current_observer(),
            authority: Authority::adopted(),
            execution: authority,
            inbox: Mutex::new(Inbox {
                sealed: false,
                messages: VecDeque::new(),
                bytes: 0,
                page_entries: 0,
                page_bytes: 0,
                gap: false,
                loss_epoch: 0,
                closed: None,
                retired: VecDeque::new(),
                observation_serial: 0,
                observations: vec![],
            }),
            outgoing_count: AtomicUsize::new(0),
            outgoing_bytes: AtomicUsize::new(0),
            wake: Arc::new(Notify::new()),
            bridge: self.bridge.clone(),
            terminal: AtomicBool::new(false),
            identity: Mutex::new(None),
            page_reservation: Mutex::new(Weak::new()),
            parked: AtomicBool::new(false),
        });
        owners.insert(id, Arc::downgrade(&owner));
        endpoint.close_when_idle.store(false, Ordering::Release);
        drop(owners);
        drop(endpoints);
        endpoint.notify_attached_owner(&owner);
        endpoint.wake.notify_one();
        Ok(ScopePort {
            hub: self.clone(),
            endpoint,
            owner,
        })
    }
    #[cfg(test)]
    /// Apply an already validated NIP-11 subscription limit for this endpoint.
    /// Explicit zero disables REQ admission; None removes optional metadata.
    pub fn set_subscription_limit(&self, url: &str, limit: Option<usize>) -> Result<(), HubError> {
        let key = EndpointKey::parse(url)?;
        let endpoints = self.endpoints.try_lock().map_err(|_| HubError::Deferred)?;
        let endpoint = endpoints.get(&key).ok_or(HubError::Deferred)?;
        endpoint
            .subscriptions
            .lock()
            .map_err(|_| HubError::Io)?
            .advertised(limit);
        endpoint.wake.notify_one();
        Ok(())
    }
    /// Install a conflated process listener on a dedicated bounded bridge.
    /// Callbacks receive a monotonic revision and must only enqueue local work.
    pub fn set_wake_callback(
        &self,
        callback: Arc<dyn Fn(u64) + Send + Sync>,
    ) -> super::WakeRegistration {
        self.bridge.install(callback)
    }
    #[cfg(test)]
    /// Physical connection count includes admitted dialing/closing generations.
    pub fn physical_connections(&self) -> usize {
        policy::ACTIVE_ENDPOINTS - self.active.available_permits()
    }
    /// Bytes reserved for retained messages, including claimed page payloads.
    pub fn retained_bytes(&self) -> usize {
        self.memory.used().0
    }
    /// Fence existing sockets on a route/sleep transition. New owners may
    /// subsequently attach, but cannot revive any old scope or write permit.
    pub fn invalidate_network(&self) {
        // Count the signal first and for every owner, registered or not.
        self.network_epoch.fetch_add(1, Ordering::AcqRel);
        if let Ok(endpoints) = self.endpoints.lock() {
            for endpoint in endpoints.values() {
                endpoint.network_epoch.fetch_add(1, Ordering::AcqRel);
                if let Ok(generation) = endpoint.generation.lock() {
                    generation.revoke();
                }
                endpoint.broadcast_failure(HubError::Revoked);
                endpoint.wake.notify_one();
            }
        }
        // Count it again once every socket is fenced. An observation captured
        // while this ran holds the first count with a socket not yet revoked;
        // the revocation that follows would otherwise look like a relay fault.
        self.network_epoch.fetch_add(1, Ordering::AcqRel);
    }
    /// Revoke endpoint admission and signal actors before any caller joins work.
    pub fn revoke(&self) {
        self.stopping.store(true, Ordering::Release);
        if let Ok(endpoints) = self.endpoints.lock() {
            for endpoint in endpoints.values() {
                endpoint.stopping.store(true, Ordering::Release);
                for owner in endpoint.registered_owners() {
                    owner.authority.revoke();
                    // Final process retirement also fences the adopted relay
                    // generation retained by a stale Runtime connector.
                    owner.execution.revoke();
                    owner.close(HubError::Revoked);
                }
                endpoint.wake.notify_one();
            }
        }
    }
}

/// Nonblocking logical route handle. It owns neither a socket nor a signer.
pub struct ScopePort {
    hub: Arc<SharedRelayHub>,
    endpoint: Arc<Endpoint>,
    owner: Arc<Owner>,
}
struct Observation {
    owner: Weak<Owner>,
    hub: Weak<SharedRelayHub>,
    generation: Authority,
    loss_epoch: u64,
    network_epoch: u64,
}
impl crate::socket::seams::ObservationAuthority for Observation {
    fn is_current(&self) -> bool {
        let Some(owner) = self.owner.upgrade() else {
            return false;
        };
        owner.is_current()
            && self.generation.is_current()
            && owner.inbox.lock().is_ok_and(|inbox| {
                inbox.loss_epoch != u64::MAX
                    && inbox.loss_epoch == self.loss_epoch
                    && !inbox.gap
                    && !inbox.sealed
                    && inbox.closed.is_none()
            })
    }
    fn host_current(&self) -> bool {
        // The socket generation, the inbox and the owner's terminal mark are
        // deliberately absent: a lost socket sets all three. A host route or
        // sleep signal advances the transport's network epoch. The owner's own
        // end and an ingress seal revoke its authority, and the host withdraws
        // the execution it attached. A stopping transport is read from the
        // transport itself, because it can no longer reach an owner whose
        // endpoint has already retired.
        let (Some(owner), Some(hub)) = (self.owner.upgrade(), self.hub.upgrade()) else {
            return false;
        };
        owner.authority.is_current()
            && owner.execution.is_current()
            && !hub.stopping.load(Ordering::Acquire)
            && hub.network_epoch.load(Ordering::Acquire) == self.network_epoch
    }
}

impl ScopePort {
    /// Connectivity diagnostics. These observations confer no history coverage
    /// or permission to publish/sign and do not replace observation authority.
    pub fn liveness(&self) -> Result<LivenessSnapshot, HubError> {
        self.endpoint
            .liveness
            .lock()
            .map(|s| *s)
            .map_err(|_| HubError::Io)
    }

    pub(crate) fn observation_authority(
        &self,
    ) -> Option<Arc<dyn crate::socket::seams::ObservationAuthority>> {
        if !self.endpoint.writer_available.load(Ordering::Acquire) {
            return None;
        }
        // Read the network epoch before the generation. A host signal between
        // the two then leaves either a stale epoch or a revoked generation.
        let network_epoch = self.hub.network_epoch.load(Ordering::Acquire);
        let proof: Arc<dyn crate::socket::seams::ObservationAuthority> = Arc::new(Observation {
            owner: Arc::downgrade(&self.owner),
            hub: Arc::downgrade(&self.hub),
            generation: self.endpoint.generation.try_lock().ok()?.clone(),
            loss_epoch: self.owner.inbox.try_lock().ok()?.loss_epoch,
            network_epoch,
        });
        proof.is_current().then_some(proof)
    }

    /// Take one scheduler retirement after its captured admitted prefix drains.
    /// Call between drains; later unrelated arrivals cannot postpone the notice.
    pub fn retired_subscription(&self) -> Option<SubscriptionId> {
        let mut inbox = self.owner.inbox.try_lock().ok()?;
        // Deliver the admitted prefix first; retiring the reducer's ID before
        // its retained events would turn valid evidence into unknown traffic.
        if inbox.gap || inbox.retired.front().is_none_or(|(_, prefix)| *prefix != 0) {
            return None;
        }
        inbox.retired.pop_front().map(|(id, _)| id)
    }
    pub(crate) fn is_current(&self) -> bool {
        self.owner.is_current()
    }
    /// URL actually dialed, used solely for connection authentication tags.
    pub fn authentication_url(&self) -> &str {
        &self.endpoint.url
    }
    /// Physical generation, independent of this owner's route-slot identity.
    pub fn connection_id(&self) -> Option<u64> {
        match self.endpoint.connection.load(Ordering::Acquire) {
            0 => None,
            id => Some(id),
        }
    }
    /// Scope identity registration is metadata-only; signers stay in reducers.
    pub fn set_identity(&self, identity: [u8; 32]) -> Result<(), HubError> {
        let mut slot = self.owner.identity.lock().map_err(|_| HubError::Io)?;
        if slot.is_some_and(|old| old != identity) {
            return Err(HubError::Revoked);
        }
        *slot = Some(identity);
        Ok(())
    }
    /// Request a public-identity proof job without carrying a secret signer.
    pub fn authentication_request(&self, challenge: &str) -> Result<super::AuthRequest, HubError> {
        if !self.owner.is_current() {
            return Err(HubError::Revoked);
        }
        let identity = self
            .owner
            .identity
            .lock()
            .map_err(|_| HubError::Io)?
            .ok_or(HubError::Revoked)?;
        let live = self
            .endpoint
            .owners()
            .into_iter()
            .map(|owner| owner.id)
            .collect();
        use crate::websocket::ConnectorEntropy;
        let request = crate::websocket::OsConnectorEntropy
            .websocket_key_bytes()
            .ok_or(HubError::Io)?;
        let Ok(mut authentication) = self.endpoint.authentication.try_lock() else {
            return Ok(super::AuthRequest::Pending);
        };
        Ok(authentication.offer(
            identity,
            self.owner.id,
            challenge,
            &live,
            request,
            NativeInstant::now().map_err(|_| HubError::Io)?,
        ))
    }
    /// Invalidate only this identity after an attributable auth-required response.
    pub fn authentication_required(&self) {
        let identity = self
            .owner
            .identity
            .lock()
            .ok()
            .and_then(|identity| *identity);
        if let Some(identity) = identity {
            if let Ok(mut authentication) = self.endpoint.authentication.lock() {
                authentication.require(identity);
            }
        }
    }
    /// Offer only while a physical writer is ready. The five-second offer is
    /// bound to this exact physical generation and does not survive reconnect.
    pub fn offer_publication(
        &self,
        event: [u8; 32],
        identity: [u8; 32],
        carrier: Authority,
        class: super::WriteClass,
        expires: NativeDeadline,
    ) -> Option<WritePermit> {
        if !self.owner.is_current()
            || !carrier.is_current()
            || !self.endpoint.writer_available.load(Ordering::Acquire)
        {
            return None;
        }
        let generation = self.endpoint.generation.try_lock().ok()?.clone();
        if !generation.is_current() {
            return None;
        }
        let mut offered = self.endpoint.offered.try_lock().ok()?;
        if offered.as_ref().is_some_and(|old| {
            old.expires.remaining().is_ok()
                && matches!(old.state(), WriteState::Offered | WriteState::Submitted)
        }) {
            return None;
        }
        let permit = WritePermit::offer(
            self.owner.authority.clone(),
            carrier,
            identity,
            event,
            class,
            expires.intersect(NativeDeadline::after(policy::WRITE_OFFER).ok()?),
        )
        .bind_generation(generation);
        *offered = Some(permit.clone());
        Some(permit)
    }
    /// Submit a previously durably armed exact-event publication.
    pub fn publish(&self, event: &[u8], permit: WritePermit) -> Result<WriteTicket, HubError> {
        // Physical sharing does not merge logical route debt. Reject a
        // foreign scope before consuming its still-valid one-use offer.
        if !permit.owner.same_generation(&self.owner.authority) {
            return Err(HubError::Revoked);
        }
        if event.len() > grammar::MAX_EVENT_BYTES {
            return Err(HubError::Capacity);
        }
        let parsed: serde_json::Value =
            serde_json::from_slice(event).map_err(|_| HubError::Protocol)?;
        if parsed.get("id").and_then(|id| id.as_str())
            != Some(crate::socket::event::lower_hex(&permit.event).as_str())
        {
            return Err(HubError::Protocol);
        }
        if !permit.submit() {
            return Err(HubError::Revoked);
        }
        let result = self.submit(
            &grammar::build_event(event),
            permit.expires,
            Some(permit.clone()),
            None,
            None,
        );
        if result.is_err() {
            permit.revoke_before_start();
        }
        result
    }
    /// Submit one bounded REQ/AUTH/CLOSE control message. EVENT requires the
    /// separate durable publication path.
    pub fn control(
        &self,
        message: &[u8],
        deadline: NativeDeadline,
    ) -> Result<WriteTicket, HubError> {
        if message.len() > grammar::MAX_CONTROL_MESSAGE_BYTES {
            return Err(HubError::Capacity);
        }
        let value: serde_json::Value =
            serde_json::from_slice(message).map_err(|_| HubError::Protocol)?;
        if !matches!(
            value.get(0).and_then(|v| v.as_str()),
            Some("REQ" | "CLOSE" | "AUTH")
        ) {
            return Err(HubError::Protocol);
        }
        let array = value.as_array().ok_or(HubError::Protocol)?;
        match array[0].as_str() {
            Some("AUTH") if array.len() == 2 && array[1].is_object() => {}
            Some("REQ" | "CLOSE")
                if array
                    .get(1)
                    .and_then(|id| id.as_str())
                    .and_then(|id| SubscriptionId::from_wire(id.as_bytes()))
                    .is_some() => {}
            _ => return Err(HubError::Protocol),
        }
        self.submit(message, deadline, None, None, None)
    }
    /// Admit a REQ with its logical role retained independently of its filters.
    pub fn control_request(
        &self,
        message: &[u8],
        deadline: NativeDeadline,
        purpose: RequestPurpose,
    ) -> Result<WriteTicket, HubError> {
        if message.len() > grammar::MAX_CONTROL_MESSAGE_BYTES {
            return Err(HubError::Capacity);
        }
        let value: serde_json::Value =
            serde_json::from_slice(message).map_err(|_| HubError::Protocol)?;
        if value.get(0).and_then(|v| v.as_str()) != Some("REQ") {
            return Err(HubError::Protocol);
        }
        if value
            .get(1)
            .and_then(|id| id.as_str())
            .and_then(|id| SubscriptionId::from_wire(id.as_bytes()))
            .is_none()
        {
            return Err(HubError::Protocol);
        }
        self.submit(message, deadline, None, Some(purpose), None)
    }
    /// Exact original operation deadline and codec evidence for Tally reads/AUTH.
    pub(crate) fn control_tracked(
        &self,
        message: &[u8],
        deadline: NativeDeadline,
        purpose: Option<RequestPurpose>,
        ticket: crate::socket::seams::evidence::SendTicket,
    ) -> Result<WriteTicket, HubError> {
        if ticket.evidence_class() != crate::socket::seams::evidence::EvidenceClass::LocalFlushed {
            return Err(HubError::Configuration);
        }
        crate::socket::seams::validate_tracked_send(message, purpose, &ticket)
            .map_err(|_| HubError::Protocol)?;
        self.submit(message, deadline, None, purpose, Some(ticket))
    }
    fn submit(
        &self,
        raw: &[u8],
        deadline: NativeDeadline,
        permit: Option<WritePermit>,
        purpose: Option<RequestPurpose>,
        evidence: Option<crate::socket::seams::evidence::SendTicket>,
    ) -> Result<WriteTicket, HubError> {
        if !self.owner.is_current() || self.endpoint.stopping.load(Ordering::Acquire) {
            return Err(HubError::Revoked);
        }
        if raw.len() > policy::MESSAGE_BYTES {
            return Err(HubError::Capacity);
        }
        if deadline.remaining().is_err() {
            return Err(HubError::Timeout);
        }
        let control = raw.starts_with(b"[\"CLOSE\"") || raw.starts_with(b"[\"AUTH\"");
        let cap = if control {
            policy::REQUESTS
        } else {
            policy::REQUESTS - 16
        };
        let mut queued = self.endpoint.queued.load(Ordering::Acquire);
        loop {
            if queued >= cap {
                return Err(HubError::Deferred);
            }
            match self.endpoint.queued.compare_exchange_weak(
                queued,
                queued + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(next) => queued = next,
            }
        }
        let endpoint_charge = QueueCharge(self.endpoint.queued.clone());
        let mut count = self.owner.outgoing_count.load(Ordering::Acquire);
        loop {
            if count
                >= if control {
                    policy::OWNER_ENTRIES
                } else {
                    policy::OWNER_ENTRIES - 8
                }
            {
                return Err(HubError::Deferred);
            }
            match self.owner.outgoing_count.compare_exchange_weak(
                count,
                count + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(next) => count = next,
            }
        }
        let previous_bytes = self
            .owner
            .outgoing_bytes
            .fetch_add(raw.len(), Ordering::AcqRel);
        let charge = Charge {
            owner: self.owner.clone(),
            bytes: raw.len(),
            _endpoint: endpoint_charge,
        };
        if previous_bytes.saturating_add(raw.len()) > policy::OWNER_OUTBOX_BYTES {
            return Err(HubError::Deferred);
        }
        let reservation = self
            .hub
            .memory
            .reserve(raw.len() + policy::EVENT_METADATA_BYTES, false)
            .ok_or(HubError::Deferred)?;
        let (reply, receiver) = std::sync::mpsc::sync_channel(1);
        let started = Arc::new(AtomicBool::new(false));
        let times = Arc::new(Mutex::new(WriteTimes::default()));
        let canceled = Authority::adopted();
        let outgoing = Outgoing {
            evidence,
            times: times.clone(),
            purpose,
            waiting_page_bytes: None,
            queued: Instant::now(),
            retry_at: Instant::now(),
            request_rate_wait: false,
            started,
            canceled: canceled.clone(),
            owner: self.owner.clone(),
            bytes: Envelope::new(raw, reservation),
            deadline,
            permit: permit.clone(),
            reply,
            _charge: charge,
        };
        if self.endpoint.commands.try_send(outgoing).is_err() {
            if let Some(permit) = &permit {
                permit.revoke_before_start();
            }
            return Err(HubError::Deferred);
        }
        Ok(WriteTicket {
            receiver,
            permit,
            canceled,
            times,
        })
    }
    /// Linearize the acceptance barrier with receive admission. This keeps the
    /// captured prefix, stops later bytes and revokes only this logical owner.
    pub fn seal_ingress(&self) {
        if let Ok(mut inbox) = self.owner.inbox.lock() {
            inbox.sealed = true;
        }
        self.owner.authority.revoke();
        self.endpoint.wake.notify_one();
    }
    /// Local lock contention is pending reduction, never a completed barrier.
    pub fn ingress_drained(&self) -> bool {
        self.owner
            .inbox
            .try_lock()
            .map(|inbox| inbox.sealed && inbox.messages.is_empty() && !inbox.gap)
            .unwrap_or(false)
    }
    /// Read-only native-test precondition. Retains every original message and
    /// its credit; cannot manufacture an EOSE or consume an application receipt.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn test_queued_eose(&self, id: SubscriptionId) -> Option<bool> {
        let inbox = self.owner.inbox.try_lock().ok()?;
        if inbox.gap || inbox.sealed || inbox.closed.is_some() {
            return None;
        }
        let mut empty = true;
        for message in &inbox.messages {
            match grammar::parse(message.as_bytes()) {
                Ok(RelayMessage::Event { subscription, .. }) if subscription == id => empty = false,
                Ok(RelayMessage::Eose(end)) if end.subscription == id => return Some(empty),
                _ => {}
            }
        }
        None
    }
    /// Capture only the messages already admitted under this same inbox lock.
    /// Later receives remain enabled and cannot extend the captured prefix.
    pub fn capture_observation_prefix(&self) -> Option<u64> {
        let mut inbox = self.owner.inbox.try_lock().ok()?;
        // One marker belongs to the lane's EOSE boundary, one to the caller's
        // finite observation. There is never an unbounded marker registry.
        if inbox.gap || inbox.sealed || inbox.closed.is_some() || inbox.observations.len() >= 2 {
            return None;
        }
        let token = inbox.observation_serial.checked_add(1)?;
        inbox.observation_serial = token;
        let remaining = inbox.messages.len();
        inbox.observations.push(ObservationPrefix {
            token,
            remaining,
            failed: false,
        });
        Some(token)
    }
    /// Delivery of the captured input is separate from application acknowledgment.
    pub fn observation_prefix_drained(&self, token: u64) -> bool {
        self.owner.inbox.try_lock().ok().is_some_and(|inbox| {
            inbox
                .observations
                .iter()
                .any(|prefix| prefix.token == token && prefix.remaining == 0 && !prefix.failed)
        })
    }
    /// Remove only the caller's boundary; the other reducer may still own one.
    pub fn release_observation_prefix(&self, token: u64) {
        if let Ok(mut inbox) = self.owner.inbox.lock() {
            inbox.observations.retain(|prefix| prefix.token != token);
        }
    }
    /// The state an owner reaches when a page of its results expires unread
    /// (`policy::PAGE_READY_RETENTION`): its requests are held until it drains.
    #[cfg(test)]
    pub(crate) fn test_stop_reading(&self) {
        self.owner.parked.store(true, Ordering::Release);
    }
    /// Drain at most the bounded owner turn. A sticky gap is reported before
    /// data, so overflow cannot become a successful history completion.
    pub fn drain(&self, max: usize) -> Result<Vec<Envelope>, HubError> {
        self.owner.parked.store(false, Ordering::Release);
        self.endpoint.wake.notify_one();
        let mut inbox = self
            .owner
            .inbox
            .try_lock()
            .map_err(|_| HubError::Deferred)?;
        if inbox.gap {
            inbox.gap = false;
            inbox.retired.clear(); // The stronger owner-level gap supersedes them.
            return Err(HubError::Capacity);
        }
        let mut result = Vec::new();
        let mut bytes = 0;
        for _ in 0..max.min(8) {
            if inbox
                .retired
                .front()
                .is_some_and(|(_, prefix)| *prefix == 0)
            {
                break;
            }
            let Some(front) = inbox.messages.front() else {
                break;
            };
            if bytes + front.as_bytes().len() > 512 * 1024 {
                break;
            }
            let item = inbox.messages.pop_front().expect("front exists");
            item.claim();
            bytes += item.as_bytes().len();
            inbox.bytes -= item.as_bytes().len();
            if item.is_page() {
                inbox.page_entries -= 1;
                inbox.page_bytes -= item.as_bytes().len();
            }
            for (_, prefix) in &mut inbox.retired {
                *prefix = prefix.saturating_sub(1);
            }
            for prefix in &mut inbox.observations {
                prefix.remaining = prefix.remaining.saturating_sub(1);
            }
            result.push(item);
        }
        if result.is_empty() {
            if let Some(error) = inbox.closed.take() {
                return Err(error);
            }
        }
        Ok(result)
    }
    /// Close only this owner's work. Other owners keep their shared connection.
    pub fn revoke(&self) {
        self.owner.authority.revoke();
        self.endpoint.wake.notify_one();
    }
}
impl Drop for ScopePort {
    fn drop(&mut self) {
        if !self.owner.execution.is_current() {
            self.endpoint.close_when_idle.store(true, Ordering::Release);
        }
        self.owner.authority.revoke();
        if let Ok(mut owners) = self.endpoint.owners.lock() {
            owners.remove(&self.owner.id);
        }
        self.endpoint.wake.notify_one();
    }
}

/// A flush receipt, separate from relay ACK and protocol acceptance.
pub struct WriteTicket {
    times: Arc<Mutex<WriteTimes>>,
    receiver: std::sync::mpsc::Receiver<Result<(), HubError>>,
    permit: Option<WritePermit>,
    canceled: Authority,
}
impl WriteTicket {
    #[cfg(test)]
    pub(crate) fn controlled_test_ticket(
        started: bool,
    ) -> (
        Self,
        std::sync::mpsc::SyncSender<Result<(), HubError>>,
        Authority,
    ) {
        let (reply, receiver) = std::sync::mpsc::sync_channel(1);
        let canceled = Authority::adopted();
        (
            Self {
                times: Arc::new(Mutex::new(WriteTimes {
                    started: started.then(|| NativeInstant::now().unwrap()),
                    flushed: None,
                })),
                receiver,
                permit: None,
                canceled: canceled.clone(),
            },
            reply,
            canceled,
        )
    }
    #[cfg(test)]
    pub(crate) fn controlled_test_flush(&self) -> NativeInstant {
        let mut times = self.times.lock().unwrap();
        assert!(times.started.is_some());
        assert!(times.flushed.is_none());
        let at = NativeInstant::now().unwrap();
        times.flushed = Some(at);
        at
    }
    /// Actual codec handoff; a delayed receipt consumer cannot renew its age.
    pub fn first_started_at(&self) -> Option<NativeInstant> {
        self.times.lock().ok().and_then(|times| times.started)
    }
    /// Actual completed flush, independent of the owner's polling cadence.
    pub fn first_flushed_at(&self) -> Option<NativeInstant> {
        self.times.lock().ok().and_then(|times| times.flushed)
    }
    /// Poll without occupying a table worker while the relay is slow.
    pub fn try_complete(&self) -> Result<Option<()>, HubError> {
        match self.receiver.try_recv() {
            Ok(result) => result.map(Some),
            Err(std::sync::mpsc::TryRecvError::Empty) => Ok(None),
            Err(_) => Err(HubError::Closed),
        }
    }
    /// Revoke a queued offer; a started publication retains its ambiguity.
    pub fn cancel(&self) -> Option<WriteState> {
        self.canceled.revoke();
        self.permit.as_ref().map(WritePermit::revoke_before_start)
    }
}

struct Route {
    started: Arc<AtomicBool>,
    purpose: RequestPurpose,
    prepaid_bytes: usize,
    prepaid_frames: usize,
    written: Instant,
    observation_until: Option<NativeDeadline>,
    owner: Arc<Owner>,
    page: Option<Arc<Reservation>>,
    events: usize,
    limit: usize,
    ready: Option<Instant>,
    closing: bool,
}
impl Route {
    fn admitted_response(&self) -> bool {
        let admitted = self.started.load(Ordering::Acquire)
            && self
                .observation_until
                .is_none_or(|until| until.remaining().is_ok());
        if !admitted {
            self.owner.gap();
        }
        admitted
    }
}
struct Ack {
    owner: Arc<Owner>,
    _bytes: Envelope,
    permit: Option<WritePermit>,
    attributable: bool,
    started: Arc<AtomicBool>,
    expires: NativeDeadline,
}

async fn while_demanded<T>(
    endpoint: &Endpoint,
    future: impl std::future::Future<Output = T>,
) -> Option<T> {
    tokio::pin!(future);
    loop {
        if endpoint.stopping.load(Ordering::Acquire) || endpoint.owners().is_empty() {
            return None;
        }
        tokio::select! {
            result = &mut future => {
                // Ownership may end while the awaited capacity or dial becomes
                // ready. Revalidate before handing its result to admission.
                if endpoint.stopping.load(Ordering::Acquire) || endpoint.owners().is_empty() {
                    return None;
                }
                return Some(result);
            },
            _ = endpoint.wake.notified() => {},
            _ = rt::sleep(Duration::from_millis(100)) => {},
        }
    }
}

/// Retain the scheduled retry through owner gaps; ordinary wakeups cannot
/// shorten it. One coalesced recovery hint may admit an early retry without
/// clearing the actor's failure count or modifying any command deadline.
async fn wait_retry(
    endpoint: &Endpoint,
    until: Instant,
    recovery: &mut RecoveryWake,
    observed_epoch: &mut u64,
) -> bool {
    loop {
        if endpoint.stopping.load(Ordering::Acquire) || endpoint.owners().is_empty() {
            return false;
        }
        let epoch = endpoint.network_epoch.load(Ordering::Acquire);
        if epoch != *observed_epoch {
            *observed_epoch = epoch;
            recovery.hint();
        }
        if recovery.eligible(Instant::now() >= until) {
            return true;
        }
        tokio::select! {
            _ = endpoint.wake.notified() => {},
            _ = rt::sleep(until.saturating_duration_since(Instant::now())) => {},
            _ = rt::sleep(Duration::from_millis(100)) => {},
        }
    }
}

async fn run_endpoint(
    endpoint: Arc<Endpoint>,
    mut commands: mpsc::Receiver<Outgoing>,
    active: Arc<Semaphore>,
    dials: Arc<Semaphore>,
    memory: Memory,
    resolver: transport::Resolver,
    demanded: Arc<AtomicUsize>,
) {
    let mut failures = 0u32;
    let mut retry_at = None;
    let mut recovery = RecoveryWake::default();
    let mut observed_epoch = endpoint.network_epoch.load(Ordering::Acquire);
    loop {
        if endpoint.stopping.load(Ordering::Acquire) {
            break;
        }
        #[cfg(test)]
        {
            *endpoint.retry_observation.lock().unwrap() = retry_at.map(|until| (failures, until));
        }
        if endpoint.owners().is_empty() {
            tokio::select! { _ = endpoint.wake.notified() => {}, _ = rt::sleep(policy::IDLE_CLOSE) => { if endpoint.owners().is_empty() { endpoint.stopping.store(true, Ordering::Release); break; } } }
            continue;
        }
        if let Some(until) = retry_at {
            if !wait_retry(&endpoint, until, &mut recovery, &mut observed_epoch).await {
                continue;
            }
        }
        demanded.fetch_add(1, Ordering::AcqRel);
        let _demand = QueueCharge(demanded.clone());
        let physical = match while_demanded(&endpoint, active.clone().acquire_owned()).await {
            Some(Ok(permit)) => permit,
            _ => continue,
        };
        let dial = match while_demanded(&endpoint, dials.clone().acquire_owned()).await {
            Some(Ok(permit)) => permit,
            _ => continue,
        };
        let Some(_codec_credit) = memory.reserve(policy::CONNECTION_BYTES, false) else {
            drop(physical);
            let _ = while_demanded(&endpoint, rt::sleep(Duration::from_millis(100))).await;
            continue;
        };
        if let Some(until) = retry_at {
            // Only the actual dial reservation spends the endpoint credit.
            // Capacity or owner waits retain both the original bound and hint.
            if !recovery.admit(Instant::now() >= until) {
                continue;
            }
            // Retain the bound through this attempt. A local cancellation or
            // path change cannot turn a spent early credit into another dial.
            // A real subsequent failure replaces it with its normal backoff.
            #[cfg(test)]
            {
                *endpoint.retry_observation.lock().unwrap() = None;
            }
        }
        let dial_epoch = endpoint.network_epoch.load(Ordering::Acquire);
        // The new dial already uses this path; do not bank its earlier hint.
        observed_epoch = dial_epoch;
        let result = while_demanded(&endpoint, transport::connect(&endpoint.url, &resolver))
            .await
            .unwrap_or(Err(HubError::Deferred));
        drop(dial);
        if endpoint.network_epoch.load(Ordering::Acquire) != dial_epoch {
            drop(result);
            continue;
        }
        let mut local_retirement = false;
        match result {
            Ok(socket) => {
                let id = crate::socket::observation::next_connection_id();
                endpoint.connection.store(id, Ordering::Release);
                endpoint.report_dial(None, Some(id));
                for owner in endpoint.owners() {
                    owner.bridge.notify();
                }
                if let Ok(mut generation) = endpoint.generation.lock() {
                    *generation = Authority::adopted();
                }
                if let Ok(mut authentication) = endpoint.authentication.lock() {
                    *authentication = Default::default();
                }
                let started = Instant::now();
                let result = serve(&endpoint, &memory, socket, &mut commands, &demanded).await;
                endpoint.writer_available.store(false, Ordering::Release);
                if let Ok(mut status) = endpoint.liveness.lock() {
                    status.probe = ProbeStatus::Retired;
                }
                if let Ok(generation) = endpoint.generation.lock() {
                    generation.revoke();
                }
                endpoint.connection.store(0, Ordering::Release);
                local_retirement = result == Err(HubError::Deferred)
                    || endpoint.owners().is_empty()
                    || endpoint.network_epoch.load(Ordering::Acquire) != dial_epoch;
                if endpoint.network_epoch.load(Ordering::Acquire) == dial_epoch {
                    endpoint.broadcast_failure(result.err().unwrap_or(HubError::Closed));
                }
                if local_retirement {
                } else if started.elapsed() >= Duration::from_secs(60) {
                    failures = 0;
                } else {
                    failures = failures.saturating_add(1);
                }
            }
            Err(error) => {
                if error == HubError::Deferred {
                    local_retirement = true;
                    // Capacity/owner cancellation is local. Keep prior retry
                    // history and avoid a hot loop if the resolver is busy.
                    let _ = while_demanded(&endpoint, rt::sleep(Duration::from_millis(100))).await;
                } else {
                    use crate::socket::seams::{LinkDiagnostic, LinkFailureKind, LinkPhase};
                    let kind = match error {
                        HubError::Timeout => Some(LinkFailureKind::Timeout),
                        HubError::Closed => Some(LinkFailureKind::Closed),
                        HubError::Protocol => Some(LinkFailureKind::Protocol),
                        HubError::Io => Some(LinkFailureKind::Failed),
                        _ => None,
                    };
                    if let Some(kind) = kind {
                        endpoint.report_dial(
                            Some(LinkDiagnostic {
                                phase: LinkPhase::Unspecified,
                                kind,
                            }),
                            None,
                        );
                    }
                    endpoint.broadcast_failure(error);
                    failures = failures.saturating_add(1);
                }
            }
        }
        drop(physical); // Both codec halves are gone before another generation.
        if endpoint.stopping.load(Ordering::Acquire) {
            break;
        }
        if local_retirement {
            continue;
        }
        let ceiling = (2u64.saturating_mul(1u64 << failures.saturating_sub(1).min(8))).min(300);
        let mut entropy = crate::websocket::OsConnectorEntropy;
        let random = crate::websocket::ConnectorEntropy::websocket_key_bytes(&mut entropy)
            .unwrap_or([0; 16]);
        let jitter = u64::from_le_bytes(random[..8].try_into().unwrap()) % (ceiling * 500 + 1);
        // Keep this bound even if every owner leaves and another attaches.
        let until = Instant::now() + Duration::from_millis(ceiling * 500 + jitter);
        retry_at = Some(until);
        #[cfg(test)]
        {
            *endpoint.retry_observation.lock().unwrap() = Some((failures, until));
        }
    }
    endpoint.stopping.store(true, Ordering::Release);
    while let Ok(outgoing) = commands.try_recv() {
        let _ = outgoing.reply.try_send(Err(HubError::Revoked));
    }
}

async fn transmit(
    mut writer: Writer,
    message: Message,
    outgoing: Option<Outgoing>,
    probe_ticket: Option<(
        roundtable_core::runtime::nostr::SendTicket,
        NativeDeadline,
        Authority,
    )>,
    completion_deadline: NativeDeadline,
) -> (Writer, Option<Outgoing>, Result<(), HubError>) {
    let result = transport::within_deadline(completion_deadline, async {
        futures_util::future::poll_fn(|cx| std::pin::Pin::new(&mut writer).poll_ready(cx))
            .await
            .map_err(|_| HubError::Io)?;
        completion_deadline
            .remaining()
            .map_err(|_| HubError::Timeout)?;
        if let Some(outgoing) = &outgoing {
            if !outgoing.owner.is_current()
                || !outgoing.canceled.is_current()
                || outgoing.deadline.remaining().is_err()
            {
                return Err(HubError::Revoked);
            }
        }
        if let Some(outgoing) = &outgoing {
            let authorities = [
                &outgoing.owner.authority,
                &outgoing.owner.execution,
                &outgoing.canceled,
            ];
            let handoff = || {
                // Acquiring receipt metadata can wait too. Check after that
                // lock and again after evidence admission, before codec I/O.
                let mut times = outgoing.times.lock().map_err(|_| HubError::Io)?;
                completion_deadline
                    .remaining()
                    .map_err(|_| HubError::Timeout)?;
                if outgoing.deadline.remaining().is_err() {
                    return Err(HubError::Revoked);
                }
                if let Some(evidence) = &outgoing.evidence {
                    evidence.start().map_err(|_| HubError::Revoked)?;
                }
                let now = NativeInstant::now().map_err(|_| HubError::Io)?;
                completion_deadline
                    .remaining_at(now)
                    .map_err(|_| HubError::Timeout)?;
                outgoing
                    .deadline
                    .remaining_at(now)
                    .map_err(|_| HubError::Revoked)?;
                outgoing.started.store(true, Ordering::Release);
                times.started = Some(now);
                std::pin::Pin::new(&mut writer)
                    .start_send(message)
                    .map_err(|_| HubError::Io)
            };
            // Revocation and handoff share one linearization point, including
            // the carrier and physical generation bound into a publication.
            let result = if let Some(permit) = &outgoing.permit {
                permit.start_with(&authorities, handoff)
            } else {
                Authority::with_current(&authorities, handoff)
            };
            result.ok_or(HubError::Revoked)??;
        } else if let Some((ticket, expires, generation)) = &probe_ticket {
            Authority::with_current(&[generation], || {
                completion_deadline
                    .remaining()
                    .map_err(|_| HubError::Timeout)?;
                if expires.remaining().is_err() {
                    return Err(HubError::Timeout);
                }
                ticket.start().map_err(|_| HubError::Revoked)?;
                std::pin::Pin::new(&mut writer)
                    .start_send(message)
                    .map_err(|_| HubError::Io)
            })
            .ok_or(HubError::Revoked)??;
        } else {
            std::pin::Pin::new(&mut writer)
                .start_send(message)
                .map_err(|_| HubError::Io)?;
        }
        completion_deadline
            .remaining()
            .map_err(|_| HubError::Timeout)?;
        writer.flush().await.map_err(|_| HubError::Io)?;
        completion_deadline
            .remaining()
            .map_err(|_| HubError::Timeout)?;
        if let Some((ticket, _, _)) = &probe_ticket {
            ticket.local_flushed().map_err(|_| HubError::Protocol)?;
        }
        Ok(())
    })
    .await
    .and_then(|result| result);
    (writer, outgoing, result)
}

async fn serve(
    endpoint: &Endpoint,
    memory: &Memory,
    socket: transport::Socket,
    commands: &mut mpsc::Receiver<Outgoing>,
    demanded: &AtomicUsize,
) -> Result<(), HubError> {
    let epoch = endpoint.network_epoch.load(Ordering::Acquire);
    let residency = Instant::now();
    let mut rotated = false;
    let (writer, mut reader) = socket.split();
    let mut writer = Some(writer);
    let mut writing: Option<PendingWrite> = None;
    let mut writing_deadline: Option<NativeDeadline> = None;
    let mut writing_close = None;
    let mut writing_probe = false;
    let mut writing_app_close = false;
    let mut yield_app_slot = false;
    let mut app_probe: Option<ApplicationProbe> = None;
    let mut writing_ack = None;
    let mut writing_request = None;
    let mut active_permit: Option<WritePermit> = None;
    let mut pending: VecDeque<Outgoing> = VecDeque::new();
    let mut request_rate = policy::Bucket::new(6, 1, Instant::now());
    let mut event_rate = policy::Bucket::new(6, 2, Instant::now());
    let mut event_bytes = policy::Bucket::new(256 * 1024, 64 * 1024, Instant::now());
    let mut priority_run = 0u8;
    let mut turns = 0usize;
    let mut routes: BTreeMap<SubscriptionId, Route> = BTreeMap::new();
    // Wire capacity is released by CLOSE, but already captured controls still
    // belong to their original owner and can veto an uncommitted prefix.
    let mut retired_routes: VecDeque<(SubscriptionId, Weak<Owner>, Instant)> = VecDeque::new();
    let mut acknowledgements: BTreeMap<[u8; 32], Ack> = BTreeMap::new();
    let mut late_acks: VecDeque<LateAcknowledgement> = VecDeque::new();
    let mut ack_history = super::ack::AckHistory::default();
    let mut latest_challenge: Option<Envelope> = None;
    let mut observed_owners = std::collections::BTreeSet::new();
    let mut last_inbound = Instant::now();
    // Browser page code never observes WebSocket control Ping/Pong. Keep
    // application idleness separate so those frames cannot suppress the
    // application-profile probe on the native qualification host either.
    let mut last_application_inbound = last_inbound;
    if let Ok(mut status) = endpoint.liveness.lock() {
        status.last_activity = None;
        status.probe = ProbeStatus::NeverProbed;
    }
    let mut idle_since = None;
    let mut probe: Option<ControlProbe> = None;
    let mut incoming = policy::Bucket::new(64 * 1024 * 1024, 20 * 1024 * 1024, Instant::now());
    let mut incoming_frames = policy::Bucket::new(8192, 2048, Instant::now());
    let mut unknown_bytes = policy::Bucket::new(8 * 1024 * 1024, 1024 * 1024, Instant::now());
    let mut unknown_frames = policy::Bucket::new(512, 64, Instant::now());
    let mut turn_bytes = 0usize;
    let mut waiting_large: Option<(u64, Instant, usize)> = None;
    let mut protected_page: Option<SubscriptionId> = None;
    let mut protected_round = false;
    let mut round_waiting = std::collections::BTreeSet::new();
    let mut controls = policy::Bucket::new(16, 4, Instant::now());
    let mut ticks = rt::interval(Duration::from_millis(100));
    loop {
        if endpoint.stopping.load(Ordering::Acquire)
            || endpoint.network_epoch.load(Ordering::Acquire) != epoch
        {
            break;
        }
        if demanded.load(Ordering::Acquire) > policy::ACTIVE_ENDPOINTS
            && residency.elapsed() >= Duration::from_secs(60)
        {
            rotated = true;
            break;
        }
        endpoint
            .writer_available
            .store(writing.is_none(), Ordering::Release);
        turns += 1;
        if turns >= 32 || turn_bytes >= 256 * 1024 {
            turns = 0;
            turn_bytes = 0;
            rt::yield_now().await;
        }
        let now = Instant::now();
        while retired_routes.len() > 512
            || retired_routes.front().is_some_and(|entry| {
                now.saturating_duration_since(entry.2) >= policy::TOMBSTONE_RETENTION
            })
        {
            retired_routes.pop_front();
        }
        if writing_deadline.is_some_and(|deadline| deadline.remaining().is_err()) {
            if let Some(permit) = &active_permit {
                permit.finish(WriteState::Unknown);
            }
            return Err(HubError::Timeout);
        }
        if let Some(pending) = &mut app_probe {
            pending.check_deadline()?;
        }
        if probe
            .as_ref()
            .is_some_and(|probe| NativeInstant::now().map_or(true, |now| probe.expired(now)))
        {
            return Err(HubError::Timeout);
        }
        let expired: Vec<_> = acknowledgements
            .iter()
            .filter(|(_, ack)| ack.expires.remaining().is_err() || !ack.owner.is_current())
            .map(|(id, _)| *id)
            .collect();
        for id in expired {
            if let Some(ack) = acknowledgements.remove(&id) {
                if let Some(permit) = &ack.permit {
                    permit.finish(WriteState::Unknown);
                }
                if ack.started.load(Ordering::Acquire) {
                    late_acks.push_back((
                        id,
                        Arc::downgrade(&ack.owner),
                        ack.permit,
                        Instant::now(),
                    ));
                }
            }
        }
        while late_acks.len() > policy::TOMBSTONES
            || late_acks.front().is_some_and(|entry| {
                now.saturating_duration_since(entry.3) >= policy::TOMBSTONE_RETENTION
            })
        {
            late_acks.pop_front();
        }
        let owners = endpoint.owners();
        observed_owners.retain(|id| owners.iter().any(|owner| owner.id == *id));
        let identities = owners
            .iter()
            .filter_map(|owner| owner.identity.lock().ok().and_then(|identity| *identity))
            .collect();
        if let Ok(mut auth) = endpoint.authentication.lock() {
            auth.retain_identities(&identities);
        }
        if owners.is_empty() {
            if endpoint.execution_revoked() || endpoint.close_when_idle.load(Ordering::Acquire) {
                break;
            }
            let since = *idle_since.get_or_insert(now);
            if now.duration_since(since) >= policy::IDLE_CLOSE {
                break;
            }
        } else {
            idle_since = None;
        }
        for owner in &owners {
            let page = owner
                .page_reservation
                .lock()
                .ok()
                .and_then(|page| page.upgrade());
            if let Some(page) = page.filter(|page| page.ready_expired(now)) {
                page.retire();
                owner.parked.store(true, Ordering::Release);
                if let Ok(mut inbox) = owner.inbox.lock() {
                    inbox.mark_gap();
                    inbox.retired.clear();
                    inbox.messages.retain(|message| !message.belongs_to(&page));
                    inbox.bytes = inbox
                        .messages
                        .iter()
                        .map(|message| message.as_bytes().len())
                        .sum();
                    inbox.page_entries = inbox.messages.iter().filter(|m| m.is_page()).count();
                    inbox.page_bytes = inbox
                        .messages
                        .iter()
                        .filter(|m| m.is_page())
                        .map(|message| message.as_bytes().len())
                        .sum();
                }
                owner.gap();
            }
            if observed_owners.insert(owner.id) {
                if let Some(challenge) = &latest_challenge {
                    if let Some(credit) = memory.reserve(
                        challenge.as_bytes().len() + policy::EVENT_METADATA_BYTES,
                        false,
                    ) {
                        owner.receive(challenge.as_bytes(), credit);
                    }
                }
            }
        }
        if protected_page.is_some_and(|id| !routes.contains_key(&id)) {
            protected_page = None;
        }
        round_waiting.retain(|id| owners.iter().any(|owner| owner.id == *id));
        if protected_round && protected_page.is_none() && round_waiting.is_empty() {
            protected_round = false;
        }
        // A rate-limited or merely queued request is not resource pressure:
        // retiring another page cannot create tokens and may discard its EOSE.
        // Recheck actual capacity, since an earlier failed allocation may now fit.
        let cap = endpoint
            .subscriptions
            .lock()
            .map_err(|_| HubError::Io)?
            .cap();
        let used = memory.used();
        let contention = pending.iter().any(|request| {
            request.purpose.is_some()
                && request.owner.is_current()
                && request.canceled.is_current()
                && request.deadline.remaining().is_ok()
                && (routes.len() >= cap
                    || request.waiting_page_bytes.is_some_and(|bytes| {
                        used.0.saturating_add(bytes) > policy::PROCESS_BYTES
                            || used.1.saturating_add(bytes) > policy::PAGE_POOL_BYTES
                    }))
        });
        if contention && !protected_round {
            protected_page = routes
                .iter()
                .filter(|(_, route)| {
                    route.purpose.finite()
                        && route.ready.is_none()
                        && now.saturating_duration_since(route.written) >= Duration::from_secs(1)
                })
                .min_by_key(|(_, route)| route.written)
                .map(|(id, _)| *id);
            if let Some(id) = protected_page {
                protected_round = true;
                let protected_owner = routes.get(&id).map(|route| route.owner.id);
                round_waiting.extend(
                    pending
                        .iter()
                        .filter(|request| {
                            request.purpose.is_some() && Some(request.owner.id) != protected_owner
                        })
                        .map(|request| request.owner.id),
                );
            }
        }
        for (id, route) in &mut routes {
            if route.purpose != RequestPurpose::Live && route.ready.is_none() {
                let age = now.saturating_duration_since(route.written);
                let expired = route.observation_until.map_or_else(
                    || age >= Duration::from_secs(if route.purpose.finite() { 300 } else { 15 }),
                    |until| until.remaining().is_err(),
                );
                let preempt = contention
                    && route.purpose.finite()
                    && protected_page != Some(*id)
                    && age >= Duration::from_secs(1);
                if expired || preempt {
                    if let Some(page) = &route.page {
                        page.retire();
                    }
                    route.ready = Some(now);
                    // A finite read that runs out may have lost part of its
                    // history, so its owner is told its input is incomplete.
                    // An interactive request that the relay has not answered
                    // has lost nothing: it is retired, as a preempted one is,
                    // and its owner may ask again under its own deadline.
                    // Reporting it as lost input made its owner's observation
                    // stale, which ended a signing attempt that cannot be
                    // resumed whenever a relay was quiet for fifteen seconds.
                    // Frames that arrive later for this id are dropped either way.
                    if expired && route.purpose.finite() {
                        route.owner.gap();
                    } else {
                        route.owner.retire_subscription(*id);
                    }
                }
            }
        }
        if let Ok(mut admission) = endpoint.subscriptions.lock() {
            admission.maybe_probe(now, !pending.is_empty());
            // After an enforced refusal, finish credited pages but release
            // revocable listeners so the oldest request can be tried alone.
            let cap = admission.cap();
            let mut excess = routes.len().saturating_sub(cap);
            for (id, route) in routes
                .iter_mut()
                .filter(|(_, route)| route.page.is_none() && route.ready.is_none())
            {
                if excess == 0 {
                    break;
                }
                route.ready = Some(now);
                route.owner.retire_subscription(*id);
                excess -= 1;
            }
        }
        // Yield the probe's slot to newly queued application work instead of
        // preempting a protected read to make room for keepalive.
        if writing.is_none() {
            if let Some(probe) = &mut app_probe {
                let outcome = probe.progress()?;
                let yield_slot = routes.len() + 1 >= cap
                    && (yield_app_slot
                        || pending
                            .iter()
                            .any(|p| p.purpose.is_some() && !held_until_read(p)));
                if outcome != roundtable_core::runtime::nostr::probe::Outcome::Pending || yield_slot
                {
                    let status = match outcome {
                        roundtable_core::runtime::nostr::probe::Outcome::Matched => {
                            ProbeStatus::MatchedApplication
                        }
                        roundtable_core::runtime::nostr::probe::Outcome::Refused => {
                            ProbeStatus::Refused
                        }
                        roundtable_core::runtime::nostr::probe::Outcome::Pending => {
                            ProbeStatus::DeferredCapacity
                        }
                    };
                    endpoint.liveness.lock().map_err(|_| HubError::Io)?.probe = status;
                    writing_app_close = true;
                    writing_deadline = Some(probe.close_deadline());
                    let text =
                        String::from_utf8(grammar::build_close(probe.id)).expect("ASCII CLOSE");
                    writing = Some(Box::pin(transmit(
                        writer.take().expect("idle writer"),
                        Message::Text(text.into()),
                        None,
                        None,
                        writing_deadline.expect("selected original completion bound"),
                    )));
                }
            }
        }
        // A retired or completed subscription still occupies a server slot
        // until its CLOSE has actually flushed (or the generation ends).
        if writing.is_none() {
            if let Some(id) = routes
                .iter()
                .find(|(_, route)| {
                    !route.closing
                        && (!route.owner.is_current()
                            || route.owner.parked.load(Ordering::Acquire)
                            || route.ready.is_some())
                })
                .map(|(id, _)| *id)
            {
                routes.get_mut(&id).expect("route").closing = true;
                writing_close = Some(id);
                writing_deadline = Some(
                    NativeDeadline::after(policy::CONTROL_FLUSH).map_err(|_| HubError::Timeout)?,
                );
                let text = String::from_utf8(grammar::build_close(id)).expect("local ASCII CLOSE");
                writing = Some(Box::pin(transmit(
                    writer.take().expect("idle writer"),
                    Message::Text(text.into()),
                    None,
                    None,
                    writing_deadline.expect("selected original completion bound"),
                )));
            }
        }
        if endpoint.keepalive == KeepaliveProfile::NativeControl
            && writing.is_none()
            && now.duration_since(last_inbound) >= endpoint.heartbeat_idle
            && probe.is_none()
        {
            let pending = ControlProbe::new(NativeInstant::now().map_err(|_| HubError::Io)?)?;
            let token = pending.payload().to_vec();
            probe = Some(pending);
            writing_probe = true;
            endpoint.liveness.lock().map_err(|_| HubError::Io)?.probe = ProbeStatus::Awaiting;
            writing_deadline =
                Some(NativeDeadline::after(policy::CONTROL_FLUSH).map_err(|_| HubError::Timeout)?);
            writing = Some(Box::pin(transmit(
                writer.take().expect("idle writer"),
                Message::Ping(token.into()),
                None,
                None,
                writing_deadline.expect("selected original completion bound"),
            )));
        }
        if endpoint.keepalive == KeepaliveProfile::ApplicationProbe
            && writing.is_none()
            && app_probe.is_none()
            && now.duration_since(last_application_inbound) >= endpoint.heartbeat_idle
            && !owners.is_empty()
        {
            // No reserved-away slot, hidden 17th subscription, new task queue,
            // priority preemption or timeout for a locally deferred probe.
            // Only requests held until their owner reads again may wait
            // beside it: they cannot use the slot. Anything else pending, or
            // not yet taken from the command queue, holds the probe back.
            let available = routes.len() < cap
                && pending.iter().all(held_until_read)
                && endpoint.queued.load(Ordering::Acquire) == pending.len()
                && request_rate.can_charge(1, now);
            let credit = if available {
                memory.reserve(2 * crate::socket::event::MAX_EVENT_BYTES + 4096, false)
            } else {
                None
            };
            if let Some(credit) = credit {
                let (probe, bytes, ticket) =
                    ApplicationProbe::new(credit, endpoint.heartbeat_reply)?;
                if routes.contains_key(&probe.id)
                    || retired_routes.iter().any(|entry| entry.0 == probe.id)
                {
                    return Err(HubError::Protocol);
                }
                request_rate.charge(1, now);
                writing_deadline = Some(probe.close_deadline());
                let expires = probe.expires;
                app_probe = Some(probe);
                endpoint.liveness.lock().map_err(|_| HubError::Io)?.probe = ProbeStatus::Awaiting;
                let text = String::from_utf8(bytes).expect("ASCII REQ");
                writing = Some(Box::pin(transmit(
                    writer.take().expect("idle writer"),
                    Message::Text(text.into()),
                    None,
                    Some((
                        ticket,
                        expires,
                        endpoint
                            .generation
                            .lock()
                            .map_err(|_| HubError::Io)?
                            .clone(),
                    )),
                    writing_deadline.expect("selected original completion bound"),
                )));
            } else {
                endpoint.liveness.lock().map_err(|_| HubError::Io)?.probe =
                    ProbeStatus::DeferredCapacity;
            }
        }
        let selected = if writing.is_none() {
            // Polling this shared gate does not consume a token. The admitted
            // REQ still pays the original rate and response-memory budgets.
            select_outgoing(&pending, now, priority_run, request_rate.can_charge(1, now))
        } else {
            None
        };
        tokio::select! {
            result = async { writing.as_mut().expect("guarded write").await }, if writing.is_some() => {
                let (returned, outgoing, result) = result;
                writing = None; writing_deadline = None; active_permit = None; writer = Some(returned);
                if writing_app_close {
                    result?; app_probe=None;writing_app_close=false;yield_app_slot=false;
                    // Cleanup itself is not peer activity; avoid a tight new
                    // probe loop after a local capacity cancellation.
                    last_application_inbound=Instant::now();
                    for item in &mut pending { if item.purpose.is_some(){item.retry_at=Instant::now();} }
                }
                if let Some(id)=writing_request.take() {
                    if result.is_ok() { if let Some(route)=routes.get_mut(&id){route.written=Instant::now();round_waiting.remove(&route.owner.id);} }
                    else if outgoing.as_ref().is_some_and(|outgoing|!outgoing.started.load(Ordering::Acquire)) {
                        if let Some(route)=routes.remove(&id){incoming.refund(route.prepaid_bytes);incoming_frames.refund(route.prepaid_frames);}
                    }
                }
                if let Some(id) = writing_close.take() {
                    if result.is_ok() { if let Some(route)=routes.remove(&id) {incoming.refund(route.prepaid_bytes);incoming_frames.refund(route.prepaid_frames);retired_routes.push_back((id,Arc::downgrade(&route.owner),Instant::now()));} for item in &mut pending { if item.purpose.is_some() { item.retry_at = Instant::now(); } } }
                    else if let Some(route) = routes.get_mut(&id) { route.closing = false; }
                }
                if let Some(id) = writing_ack.take() {
                    if result.is_ok() { if let Some(ack) = acknowledgements.get_mut(&id) { ack.expires=NativeDeadline::after(Duration::from_secs(15)).map_err(|_|HubError::Timeout)?; } }
                    else if let Some(ack) = acknowledgements.remove(&id) {
                        if ack.started.load(Ordering::Acquire) { late_acks.push_back((id,Arc::downgrade(&ack.owner),ack.permit,Instant::now())); }
                    }
                }
                if let Some(outgoing) = outgoing {
                    if result.is_ok() { if let Some(evidence) = &outgoing.evidence { evidence.local_flushed().map_err(|_| HubError::Protocol)?; } }
                    if result.is_ok() {if let Ok(mut times)=outgoing.times.lock(){times.flushed=Some(NativeInstant::now().map_err(|_|HubError::Io)?);}}
                    if result.is_ok() { if outgoing.priority() {priority_run=priority_run.saturating_add(1);}else{priority_run=0;} }
                    if let Some(permit) = &outgoing.permit { permit.finish(if result.is_ok() { WriteState::Flushed } else { WriteState::Unknown }); }
                    let _ = outgoing.reply.try_send(result);
                    outgoing.owner.bridge.notify();
                }
                if writing_probe {
                    if result.is_ok() {
                        if let Some(pending) = &mut probe {
                            if pending.flushed(NativeInstant::now().map_err(|_|HubError::Io)?)? { probe = None; endpoint.liveness.lock().map_err(|_|HubError::Io)?.probe=ProbeStatus::MatchedTransport; }
                        }
                    }
                    writing_probe=false;
                }
                if result != Err(HubError::Revoked) { result?; }
            }
            message = reader.next() => {
                let message = message.ok_or(HubError::Closed)?.map_err(|_| HubError::Protocol)?;
                last_inbound = Instant::now();
                endpoint.liveness.lock().map_err(|_|HubError::Io)?.last_activity=Some(last_inbound);
                match message {
                    Message::Text(text) => {
                        last_application_inbound=last_inbound;
                        let raw = text.as_bytes();
                        turn_bytes=turn_bytes.saturating_add(raw.len());
                        let decoded=grammar::parse(raw);
                        #[cfg(any(any(test, feature = "test-support"), debug_assertions))]
                        if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                            if let Ok(RelayMessage::Eose(end)) = &decoded {
                                eprintln!("Tally wire EOSE id={:?} route={:?} elapsed_ms={}", end.subscription,
                                    routes.get(&end.subscription).map(|r| (r.owner.id, r.ready.is_some(), r.written.elapsed().as_millis())),
                                    residency.elapsed().as_millis());
                            }
                        }
                        if let (Some(probe),Ok(message))=(&mut app_probe,&decoded) {
                            if probe.receive(message)? {
                                if matches!(message,RelayMessage::Closed(_)|RelayMessage::ClosedAuthRequired(_)) && !controls.charge(1,Instant::now()){return Err(HubError::Capacity);}
                                if !incoming.charge(raw.len(),Instant::now())||!incoming_frames.charge(8,Instant::now()) {return Err(HubError::Capacity);}
                                continue;
                            }
                        }
                        let subscription=match &decoded {Ok(RelayMessage::Event{subscription,..}|RelayMessage::Eose(grammar::PageEnd{subscription,..})|RelayMessage::Closed(subscription)|RelayMessage::ClosedAuthRequired(subscription))=>Some(*subscription),_=>None};
                        let unowned=subscription.is_some_and(|id|routes.get(&id).is_none_or(|route|route.ready.is_some())) || decoded.is_err() || matches!(&decoded,Ok(RelayMessage::Ok{event_id,..}) if !acknowledgements.contains_key(event_id) && !late_acks.iter().any(|entry|&entry.0==event_id));
                        if unowned && (!unknown_bytes.charge(raw.len(),now)||!unknown_frames.charge(1,now)) {return Err(HubError::Capacity);}
                        let event=matches!(&decoded,Ok(RelayMessage::Event{..}));
                        if !event && !matches!(&decoded,Ok(RelayMessage::Eose(_))) && !controls.charge(1,now){return Err(HubError::Capacity);}
                        match decoded {
                            Ok(RelayMessage::Event { subscription, .. } | RelayMessage::Eose(grammar::PageEnd { subscription, .. })) => {
                                if let Some(route) = routes.get_mut(&subscription) {
                                    // Capture admission at receive routing, not at a later
                                    // reducer poll after a formerly queued send starts.
                                    if !route.admitted_response() { continue; }
                                    if route.ready.is_some() { continue; }
                                    if event && route.page.is_some() && route.events >= route.limit {
                                        // The reservation covers only the requested stored
                                        // page. Excess results become unowned traffic and
                                        // cannot borrow its prepaid budget indefinitely.
                                        if let Some(page) = &route.page { page.retire(); }
                                        route.ready = Some(now);
                                        route.owner.gap();
                                        if !unknown_bytes.charge(raw.len(), now) || !unknown_frames.charge(1, now) { return Err(HubError::Capacity); }
                                        continue;
                                    }
                                    if route.page.is_none() && (!incoming.charge(raw.len(),now)||!incoming_frames.charge(8,now)) {
                                        route.owner.gap();route.ready=Some(now);continue;
                                    }
                                    if route.page.is_some() {
                                        route.prepaid_bytes=route.prepaid_bytes.saturating_sub(raw.len()+8*14);
                                        route.prepaid_frames=route.prepaid_frames.saturating_sub(8);
                                    }
                                    if event { route.events += 1; }
                                    else if route.page.is_some() { route.ready = Some(Instant::now()); }
                                    let credit = route.page.clone().or_else(|| memory.reserve(raw.len()+policy::EVENT_METADATA_BYTES, false));
                                    let received = credit.is_some_and(|credit| route.owner.receive(raw, credit));
                                    if !received {
                                        if let Some(page) = &route.page { page.retire(); }
                                        route.ready = Some(now);
                                        route.owner.gap();
                                    }
                                    if !event {if let Some(page)=&route.page {page.finish_prefix(Instant::now());}}
                                    if let Ok(mut admission)=endpoint.subscriptions.lock(){admission.served(routes.len());}
                                }
                            }
                            Ok(message @ (RelayMessage::Closed(_) | RelayMessage::ClosedAuthRequired(_))) => {
                                let (subscription,auth)=match message {RelayMessage::Closed(id)=>(id,false),RelayMessage::ClosedAuthRequired(id)=>(id,true),_=>unreachable!()};
                                if !auth && routes.contains_key(&subscription) {endpoint.subscriptions.lock().map_err(|_|HubError::Io)?.refused(routes.len(),Instant::now());}
                                let owner=if let Some(route) = routes.remove(&subscription) {
                                    incoming.refund(route.prepaid_bytes);incoming_frames.refund(route.prepaid_frames);
                                    retired_routes.push_back((subscription,Arc::downgrade(&route.owner),Instant::now()));Some(route.owner)
                                }else{retired_routes.iter().rev().find(|entry|entry.0==subscription).and_then(|entry|entry.1.upgrade())};
                                if let Some(owner)=owner.filter(|owner|owner.is_current()) {if let Some(credit)=memory.reserve(raw.len()+policy::EVENT_METADATA_BYTES,false){owner.receive(raw, credit);}else{owner.gap();}}
                            }
                            Ok(RelayMessage::Ok { event_id, accepted, .. }) => {
                                let applicable = acknowledgements.get(&event_id).is_some_and(|ack| ack.started.load(Ordering::Acquire) && (accepted || ack.attributable));
                                if accepted {
                                    for (_, owner, permit, _) in late_acks.iter().filter(|entry|entry.0==event_id) {
                                        if let Some(permit) = permit { permit.finish(WriteState::Accepted); }
                                        if let Some(owner) = owner.upgrade().filter(|owner|owner.is_current()) {
                                            if let Some(credit) = memory.reserve(raw.len()+policy::EVENT_METADATA_BYTES,false) { owner.receive(raw, credit); } else { owner.gap(); }
                                        }
                                    }
                                    late_acks.retain(|entry|entry.0!=event_id);
                                }
                                if applicable {
                                    let ack = acknowledgements.remove(&event_id).expect("matched attempt");
                                    if let Ok(mut authentication)=endpoint.authentication.lock() {authentication.verdict(event_id,accepted);}
                                    if let Some(permit) = &ack.permit { permit.finish(if accepted { WriteState::Accepted } else { WriteState::Refused }); }
                                    if let Some(credit) = memory.reserve(raw.len()+policy::EVENT_METADATA_BYTES,false) { ack.owner.receive(raw, credit); } else { ack.owner.gap(); }
                                    if !accepted { late_acks.push_back((event_id,Arc::downgrade(&ack.owner),ack.permit,Instant::now())); }
                                }
                            }
                            Ok(RelayMessage::Auth(challenge)) => {
                                if let Ok(mut authentication)=endpoint.authentication.lock() {authentication.challenge(challenge);}
                                if let Some(credit) = memory.reserve(raw.len()+policy::EVENT_METADATA_BYTES, false) {
                                    let envelope = Envelope::new(raw, credit);
                                    latest_challenge = Some(envelope.clone());
                                    for owner in &owners { if let Some(credit) = memory.reserve(raw.len()+policy::EVENT_METADATA_BYTES, false) { owner.receive(raw, credit); } else { owner.gap(); } }
                                }
                            }
                            Ok(RelayMessage::Notice) => {}
                            Err(_) => { for owner in &owners { owner.gap(); } }
                        }
                    }
                    Message::Ping(_) => {
                        if !controls.charge(1,Instant::now()) { return Err(HubError::Capacity); }
                        writing_deadline = Some(writing_deadline.map_or(NativeDeadline::after(policy::CONTROL_FLUSH).map_err(|_|HubError::Timeout)?, |old| old.intersect(NativeDeadline::after(policy::CONTROL_FLUSH).unwrap_or_else(|_|NativeDeadline::expired()))));
                        // Tungstenite already queues the matching Pong, and a
                        // concurrent read may flush it before this branch runs.
                        // Flush that queue; explicitly sending another Pong
                        // would duplicate the codec's automatic reply.
                        if writing.is_none() {
                            let mut sink = writer.take().expect("idle writer");
                            writing = Some(Box::pin(async move {
                                let result = sink.flush().await.map_err(|_| HubError::Io);
                                (sink, None, result)
                            }));
                        }
                    }
                    Message::Pong(value) => {
                        if !controls.charge(1,Instant::now()) { return Err(HubError::Capacity); }
                        if let Some(pending) = &mut probe {
                            if pending.receive(value.as_ref(), NativeInstant::now().map_err(|_|HubError::Io)?)? { probe = None; endpoint.liveness.lock().map_err(|_|HubError::Io)?.probe=ProbeStatus::MatchedTransport; }
                        }
                    }
                    Message::Close(_) => break,
                    _ => return Err(HubError::Protocol),
                }
            }
            outgoing = commands.recv(), if pending.len()<policy::REQUESTS => {
                let Some(outgoing)=outgoing else {break;};
                pending.push_back(outgoing);
            }
            index = async { selected.expect("selected queue item") }, if selected.is_some() => {
                let mut outgoing = pending.remove(index).expect("selected queue item");
                if !outgoing.owner.is_current() || !outgoing.canceled.is_current() || outgoing.deadline.remaining().is_err() { let _=outgoing.reply.try_send(Err(HubError::Revoked)); continue; }
                if outgoing.owner.parked.load(Ordering::Acquire) {outgoing.trace_deferred("owner-parked",now);outgoing.retry_at=now+Duration::from_millis(100);pending.push_back(outgoing);continue;}
                let parsed: serde_json::Value = serde_json::from_slice(outgoing.bytes.as_bytes()).map_err(|_| HubError::Protocol)?;
                let name = parsed.get(0).and_then(|v|v.as_str()).ok_or(HubError::Protocol)?;
                if name == "REQ" {
                    let id = parsed.get(1).and_then(|v|v.as_str()).and_then(|id|SubscriptionId::from_wire(id.as_bytes())).ok_or(HubError::Protocol)?;
                    if routes.contains_key(&id) || app_probe.as_ref().is_some_and(|probe|probe.id==id) || retired_routes.iter().any(|entry|entry.0==id) { let _=outgoing.reply.try_send(Err(HubError::Capacity)); continue; }
                    let cap=endpoint.subscriptions.lock().map_err(|_|HubError::Io)?.cap();
                    let purpose=outgoing.purpose.unwrap_or(RequestPurpose::Live);
                    let reserved=if cap>=8 {
                        let interactive=usize::from(pending.iter().any(|request|request.purpose==Some(RequestPurpose::Interactive)))*2;
                        let finite=usize::from(pending.iter().any(|request|request.purpose.is_some_and(RequestPurpose::finite)))*2;
                        (interactive,finite)
                    }else{(0,0)};
                    let live_cap=cap.saturating_sub(reserved.0+reserved.1);
                    let blocked=routes.len()+usize::from(app_probe.is_some())>=cap || (purpose==RequestPurpose::Live && routes.values().filter(|route|route.purpose==RequestPurpose::Live).count()>=live_cap);
                    if blocked {
                        outgoing.trace_deferred("subscription-capacity",now);
                        // An application probe yields its own slot first. Do
                        // not retire an existing owner just because keepalive
                        // consumed the capacity needed by this new request.
                        if app_probe.is_some() && routes.len()+1>=cap {yield_app_slot=true;}
                        else if let Some((id,route))=routes.iter_mut().filter(|(_,route)|route.page.is_none()&&!route.closing&&route.ready.is_none()&&now.saturating_duration_since(route.written)>=Duration::from_secs(1)).min_by_key(|(_,route)|route.written) {route.ready=Some(now);route.owner.retire_subscription(*id);}
                        outgoing.retry_at=now+Duration::from_millis(100);pending.push_back(outgoing);continue;
                    }
                    let limit = parsed.as_array().into_iter().flatten().skip(2).try_fold(0usize, |total, filter| {
                        let limit = filter.get("limit")?.as_u64()? as usize; total.checked_add(limit)
                    });
                    if let Some((owner,queued,_))=waiting_large {
                        if !(pending.iter().any(|item|item.owner.id==owner && item.queued==queued) || outgoing.owner.id==owner && outgoing.queued==queued){waiting_large=None;}
                    }
                    if limit.is_some_and(|limit|limit>1) && waiting_large.is_some_and(|(_,queued,bytes)|queued<outgoing.queued && memory.used().1.saturating_add(bytes)>policy::PAGE_POOL_BYTES) {
                        outgoing.trace_deferred("older-large-page",now);
                        outgoing.retry_at=now+Duration::from_millis(100);pending.push_back(outgoing);continue;
                    }
                    let purpose=outgoing.purpose.unwrap_or_else(||if limit.is_some_and(|limit|limit<=1){RequestPurpose::Live}else{RequestPurpose::Finite});
                    let page = match (purpose,limit) {
                        (RequestPurpose::Live|RequestPurpose::Interactive,Some(0)|Some(1)) => None,
                        (_,Some(limit)) => { if outgoing.owner.page_reservation.lock().map(|page|page.strong_count()>0).unwrap_or(true) { outgoing.trace_deferred("owner-page-credit",now);outgoing.retry_at=now+Duration::from_millis(100);pending.push_back(outgoing);continue; } let Some(bytes)=policy::page_bytes(limit) else { let _=outgoing.reply.try_send(Err(HubError::Capacity)); continue; }; let Some(credit)=memory.reserve(bytes,true) else { outgoing.trace_deferred("page-memory",now);outgoing.waiting_page_bytes=Some(bytes); if limit>=64 && waiting_large.is_none_or(|(_,queued,_)|outgoing.queued<queued) {waiting_large=Some((outgoing.owner.id,outgoing.queued,bytes));} outgoing.retry_at=now+Duration::from_millis(100);pending.push_back(outgoing);continue; }; outgoing.waiting_page_bytes=None; credit.bind_page(outgoing.owner.id); if let Ok(mut page)=outgoing.owner.page_reservation.lock() { *page=Arc::downgrade(&credit); } Some(credit) },
                        (_,None) => { let _=outgoing.reply.try_send(Err(HubError::Capacity)); continue; }
                    };
                    let prepaid_bytes=if page.is_some(){limit.unwrap_or(0).saturating_mul(policy::MESSAGE_BYTES+8*14)+grammar::MAX_CONTROL_MESSAGE_BYTES}else{0};
                    let prepaid_frames=if page.is_some(){limit.unwrap_or(0).saturating_mul(8)+8}else{0};
                    if !incoming.can_charge(prepaid_bytes,now)||!incoming_frames.can_charge(prepaid_frames,now){outgoing.trace_deferred("incoming-rate",now);outgoing.retry_at=now+Duration::from_millis(100);pending.push_back(outgoing);continue;}
                    if !request_rate.charge(1,now) {outgoing.trace_deferred("request-rate",now);outgoing.defer_request_rate();pending.push_back(outgoing);continue;}
                    incoming.charge(prepaid_bytes,now);incoming_frames.charge(prepaid_frames,now);
                    if waiting_large.is_some_and(|(owner,queued,_)|owner==outgoing.owner.id&&queued==outgoing.queued){waiting_large=None;}
                    #[cfg(any(any(test, feature = "test-support"), debug_assertions))]
                    if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                        eprintln!("Tally wire REQ id={id:?} owner={} purpose={purpose:?} queued_ms={} elapsed_ms={}",
                            outgoing.owner.id, outgoing.queued.elapsed().as_millis(), residency.elapsed().as_millis());
                    }
                    writing_request=Some(id);
                    routes.insert(id, Route { started: outgoing.started.clone(), purpose, prepaid_bytes, prepaid_frames, written: Instant::now(), observation_until: (purpose==RequestPurpose::Observation).then_some(outgoing.deadline), owner: outgoing.owner.clone(), page, events: 0, limit: limit.unwrap_or(0), ready: None, closing: false });
                } else if name == "CLOSE" {
                    let id = parsed.get(1).and_then(|v|v.as_str()).and_then(|id|SubscriptionId::from_wire(id.as_bytes())).ok_or(HubError::Protocol)?;
                    if routes.get(&id).is_some_and(|route|route.owner.id != outgoing.owner.id) { let _=outgoing.reply.try_send(Err(HubError::Revoked)); continue; }
                    if let Some(route) = routes.get_mut(&id) { route.closing = true; }
                    writing_close = Some(id);
                } else if name == "AUTH" || name == "EVENT" {
                    if name=="EVENT" && (!event_rate.can_charge(1,now)||!event_bytes.can_charge(outgoing.bytes.as_bytes().len(),now)) {outgoing.retry_at=now+Duration::from_millis(100);pending.push_back(outgoing);continue;}
                    if name == "AUTH" {
                        let object=parsed.get(1).ok_or(HubError::Protocol)?;
                        let Ok(proof) = serde_json::from_value::<nostr::event::Event>(object.clone()) else {let _=outgoing.reply.try_send(Err(HubError::Protocol));continue;};
                        if proof.kind.as_u16()!=crate::socket::auth::AUTH_KIND || !proof.content.is_empty() || proof.verify().is_err() { let _=outgoing.reply.try_send(Err(HubError::Protocol));continue; }
                        let wall=crate::clock::SystemTime::now().duration_since(crate::clock::UNIX_EPOCH).unwrap_or_default().as_secs();
                        if wall.abs_diff(proof.created_at.as_secs())>60 {let _=outgoing.reply.try_send(Err(HubError::Protocol));continue;}
                        let tags=object.get("tags").and_then(|tags|tags.as_array()).ok_or(HubError::Protocol)?;
                        let tag=|name:&str| tags.iter().find(|tag|tag.get(0).and_then(|v|v.as_str())==Some(name)).and_then(|tag|tag.get(1)).and_then(|v|v.as_str());
                        if tags.len()!=3 || tag("relay")!=Some(endpoint.url.as_str()) {let _=outgoing.reply.try_send(Err(HubError::Protocol));continue;}
                        let valid=outgoing.owner.identity.lock().ok().and_then(|identity|*identity).is_some_and(|identity| identity==proof.pubkey.to_bytes() && endpoint.authentication.lock().map(|mut auth| NativeInstant::now().is_ok_and(|now| auth.submit(identity,outgoing.owner.id,tag("request").unwrap_or(""),tag("challenge").unwrap_or(""),proof.id.to_bytes(),now))).unwrap_or(false));
                        if !valid {let _=outgoing.reply.try_send(Err(HubError::Deferred));continue;}
                    }
                    let id = parsed.get(1).and_then(|v|v.get("id")).and_then(|v|v.as_str()).and_then(|id|super::super::hex::decode_32(id.as_bytes())).ok_or(HubError::Protocol)?;
                    if acknowledgements.len() >= policy::PENDING_EVENTS || acknowledgements.contains_key(&id) {outgoing.retry_at=now+Duration::from_millis(100);pending.push_back(outgoing);continue;}
                    if name=="EVENT" {event_rate.charge(1,now);event_bytes.charge(outgoing.bytes.as_bytes().len(),now);}
                    let Ok(attributable) = ack_history.admit(id,outgoing.bytes.as_bytes(),Instant::now()) else { let _=outgoing.reply.try_send(Err(HubError::Protocol)); continue; };
                    writing_ack = Some(id);
                    acknowledgements.insert(id, Ack { owner: outgoing.owner.clone(), _bytes: outgoing.bytes.clone(), permit: outgoing.permit.clone(), attributable, started: outgoing.started.clone(), expires: NativeDeadline::after(policy::APP_FLUSH + Duration::from_secs(15)).map_err(|_| HubError::Timeout)? });
                }
                // Admission expiry only prevents a new start. Once bytes are
                // admitted the flush owns its bounded completion deadline.
                writing_deadline = Some(NativeDeadline::after(if name=="EVENT" { policy::APP_FLUSH } else { policy::CONTROL_FLUSH }).map_err(|_|HubError::Timeout)?);
                active_permit = outgoing.permit.clone();
                let text = std::str::from_utf8(outgoing.bytes.as_bytes()).map_err(|_|HubError::Protocol)?.to_owned();
                writing = Some(Box::pin(transmit(writer.take().expect("idle writer"), Message::Text(text.into()), Some(outgoing), None, writing_deadline.expect("selected original completion bound"))));
            }
            _ = endpoint.wake.notified() => {},
            _ = ticks.tick() => {},
        }
    }
    if let Some(permit) = active_permit {
        permit.finish(WriteState::Unknown);
    }
    drop(writing);
    for outgoing in pending {
        if let Some(permit) = &outgoing.permit {
            permit.revoke_before_start();
        }
        let _ = outgoing.reply.try_send(Err(HubError::Revoked));
    }
    if let Some(mut writer) = writer {
        let _ = rt::timeout(policy::CLOSE, writer.close()).await;
    }
    if rotated {
        Err(HubError::Deferred)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_dial_outage_reports_each_table_once_and_recovers_across_reattach() {
        use crate::socket::observation::{
            observe_with, RelayAction, RelayObservation, RelayObserver,
        };
        use crate::socket::seams::{LinkDiagnostic, LinkFailureKind, LinkPhase};
        struct Sink(&'static str, Mutex<Vec<RelayAction>>);
        impl RelayObserver for Sink {
            fn table_scope(&self) -> Option<&str> {
                Some(self.0)
            }
            fn observe(&self, event: RelayObservation) {
                self.1.lock().unwrap().push(event.action);
            }
        }
        let hub = SharedRelayHub::isolated().unwrap();
        let _hold = hub
            .active
            .clone()
            .try_acquire_many_owned(policy::ACTIVE_ENDPOINTS as u32)
            .unwrap();
        let attach = |sink: Arc<Sink>| {
            let _scope = observe_with(sink);
            hub.attach("ws://127.0.0.1:9", Authority::adopted())
                .unwrap()
        };
        let first = Arc::new(Sink("first", Mutex::default()));
        let second = Arc::new(Sink("second", Mutex::default()));
        let a = attach(first.clone());
        let failure = Some(LinkDiagnostic {
            phase: LinkPhase::Unspecified,
            kind: LinkFailureKind::Failed,
        });
        a.endpoint.report_dial(failure, None);
        let duplicate = attach(first.clone());
        let b = attach(second.clone());
        a.endpoint.report_dial(failure, None);
        drop(a);
        b.endpoint.report_dial(None, Some(42));
        b.endpoint.report_dial(None, Some(42));
        for sink in [first, second] {
            assert_eq!(
                *sink.1.lock().unwrap(),
                [RelayAction::ConnectFailed, RelayAction::Connected]
            );
        }
        drop(duplicate);
        hub.revoke();
    }
    #[test]
    fn observation_authority_loss_cannot_revive_after_gap_report() {
        let hub = SharedRelayHub::isolated().unwrap();
        // Exercise the real inbox/capability path without a physical dial.
        let _no_dial = hub
            .active
            .clone()
            .try_acquire_many_owned(policy::ACTIVE_ENDPOINTS as u32)
            .unwrap();
        let port = hub
            .attach("ws://127.0.0.1:9", Authority::adopted())
            .unwrap();
        let other = hub
            .attach("ws://127.0.0.1:9", Authority::adopted())
            .unwrap();
        assert!(Arc::ptr_eq(&port.endpoint, &other.endpoint));
        *port.endpoint.generation.lock().unwrap() = Authority::adopted();
        port.endpoint
            .writer_available
            .store(true, Ordering::Release);
        let old = port.observation_authority().unwrap();
        let unrelated = other.observation_authority().unwrap();
        assert!(old.is_current());
        port.owner.gap();
        assert!(!old.is_current());
        assert!(port.observation_authority().is_none());
        assert!(matches!(port.drain(1), Err(HubError::Capacity)));
        assert!(
            !old.is_current(),
            "reporting a gap must not restore an earlier observation"
        );
        assert!(port.is_current(), "loss must not replace the logical owner");
        assert!(unrelated.is_current(), "another owner lost no input");
        let fresh = port.observation_authority().unwrap();
        assert!(fresh.is_current());
        port.owner.gap();
        assert!(matches!(port.drain(1), Err(HubError::Capacity)));
        assert!(!old.is_current());
        assert!(!fresh.is_current());
        assert!(unrelated.is_current());
        assert!(port.observation_authority().unwrap().is_current());
        hub.revoke();
    }
    // A relay closing its socket ends the observation but is not a host
    // signal. Each thing that is one still reaches an owner whose endpoint has
    // already retired and left the registry.
    #[test]
    fn observation_host_signal_is_separate_from_socket_loss() {
        for end in ["network", "stop", "owner", "execution", "seal"] {
            let hub = SharedRelayHub::isolated().unwrap();
            let _no_dial = hub
                .active
                .clone()
                .try_acquire_many_owned(policy::ACTIVE_ENDPOINTS as u32)
                .unwrap();
            let execution = Authority::adopted();
            let port = hub.attach("ws://127.0.0.1:9", execution.clone()).unwrap();
            *port.endpoint.generation.lock().unwrap() = Authority::adopted();
            port.endpoint
                .writer_available
                .store(true, Ordering::Release);
            let seen = port.observation_authority().unwrap();
            assert!(seen.is_current() && seen.host_current());

            // What the actor does when the relay closes the socket.
            port.endpoint.generation.lock().unwrap().revoke();
            port.endpoint.broadcast_failure(HubError::Closed);
            assert!(!seen.is_current());
            assert!(seen.host_current(), "a closed socket is not a host signal");
            assert!(port.observation_authority().is_none());
            port.owner.gap();
            assert!(seen.host_current(), "lost input is not a host signal");
            // With every owner closed the endpoint idles out and is forgotten.
            port.endpoint.stopping.store(true, Ordering::Release);
            hub.endpoints.lock().unwrap().clear();
            assert!(seen.host_current());

            match end {
                "network" => hub.invalidate_network(),
                "stop" => hub.revoke(),
                "owner" => port.revoke(),
                "execution" => execution.revoke(),
                _ => port.seal_ingress(),
            }
            assert!(!seen.host_current(), "{end}");
            hub.revoke();
        }
    }
    // The signal counts itself, then fences each socket. A connection captured
    // between the two has the new count and a socket that is still whole.
    #[test]
    fn observation_captured_during_a_host_signal_still_hears_it() {
        let hub = SharedRelayHub::isolated().unwrap();
        let _no_dial = hub
            .active
            .clone()
            .try_acquire_many_owned(policy::ACTIVE_ENDPOINTS as u32)
            .unwrap();
        let port = hub
            .attach("ws://127.0.0.1:9", Authority::adopted())
            .unwrap();
        *port.endpoint.generation.lock().unwrap() = Authority::adopted();
        port.endpoint
            .writer_available
            .store(true, Ordering::Release);
        // Hold the signal after its count and before it reaches any socket.
        let registry = hub.endpoints.lock().unwrap();
        let signal = {
            let hub = hub.clone();
            std::thread::spawn(move || hub.invalidate_network())
        };
        let until = Instant::now() + Duration::from_secs(5);
        while hub.network_epoch.load(Ordering::Acquire) == 0 {
            assert!(Instant::now() < until);
            std::thread::yield_now();
        }
        let seen = port
            .observation_authority()
            .expect("the socket is still whole");
        assert!(seen.is_current() && seen.host_current());
        drop(registry);
        signal.join().unwrap();
        assert!(!seen.is_current());
        assert!(
            !seen.host_current(),
            "the signal that fenced this socket was a host signal"
        );
        hub.revoke();
    }
    #[test]
    fn observation_authority_loss_epoch_exhaustion_stays_closed_after_reporting() {
        let hub = SharedRelayHub::isolated().unwrap();
        let _no_dial = hub
            .active
            .clone()
            .try_acquire_many_owned(policy::ACTIVE_ENDPOINTS as u32)
            .unwrap();
        let port = hub
            .attach("ws://127.0.0.1:9", Authority::adopted())
            .unwrap();
        *port.endpoint.generation.lock().unwrap() = Authority::adopted();
        port.endpoint
            .writer_available
            .store(true, Ordering::Release);
        port.owner.inbox.lock().unwrap().loss_epoch = u64::MAX - 1;
        let last = port.observation_authority().unwrap();
        assert!(last.is_current());
        for _ in 0..2 {
            port.owner.gap();
            assert!(matches!(port.drain(1), Err(HubError::Capacity)));
            assert!(!last.is_current());
            assert!(port.observation_authority().is_none());
            assert!(port.is_current());
        }
        hub.revoke();
    }
    #[test]
    fn nostr_pre_admission_receive_gap_survives_later_send_start() {
        let hub = SharedRelayHub::isolated().unwrap();
        // This fixture tests inbox ordering, not I/O. Hold every physical slot
        // so a refused localhost dial cannot race the directly injected input.
        let _no_dial = hub
            .active
            .clone()
            .try_acquire_many_owned(policy::ACTIVE_ENDPOINTS as u32)
            .unwrap();
        let port = hub
            .attach("ws://127.0.0.1:9", Authority::adopted())
            .unwrap();
        let started = Arc::new(AtomicBool::new(false));
        let route = Route {
            started: started.clone(),
            purpose: RequestPurpose::Interactive,
            prepaid_bytes: 0,
            prepaid_frames: 0,
            written: Instant::now(),
            observation_until: None,
            owner: port.owner.clone(),
            page: None,
            events: 0,
            limit: 1,
            ready: None,
            closing: false,
        };
        assert!(!route.admitted_response());
        started.store(true, Ordering::Release);
        assert!(route.admitted_response());
        assert!(port.owner.inbox.lock().unwrap().gap);
        assert!(port.observation_authority().is_none_or(|a| !a.is_current()));
        hub.revoke();
    }
    /// S21: a history page waiting to be read must not make its owner refuse
    /// its own live messages, end markers and receipts. Each kind of message is
    /// bounded only by its own allowance; a refusal still marks a gap.
    #[test]
    fn a_waiting_page_does_not_crowd_out_other_messages() {
        let hub = SharedRelayHub::isolated().unwrap();
        let _no_dial = hub
            .active
            .clone()
            .try_acquire_many_owned(policy::ACTIVE_ENDPOINTS as u32)
            .unwrap();
        let port = hub
            .attach("ws://127.0.0.1:9", Authority::adopted())
            .unwrap();
        let record = vec![b'x'; 14_138];
        let page = hub
            .memory
            .reserve(policy::page_bytes(128).unwrap(), true)
            .unwrap();
        for _ in 0..128 {
            assert!(port.owner.receive(&record, page.clone()));
        }
        assert!(port.owner.receive(b"[\"EOSE\",\"page\"]", page.clone()));
        let other = || {
            hub.memory
                .reserve(64 + policy::EVENT_METADATA_BYTES, false)
                .unwrap()
        };
        // Before the fix the first of these was refused: 129 page entries
        // already passed the 64-entry owner allowance.
        for _ in 0..policy::OWNER_ENTRIES {
            assert!(port.owner.receive(b"[\"EOSE\",\"live\"]", other()));
        }
        let epoch = {
            let inbox = port.owner.inbox.lock().unwrap();
            assert!(!inbox.gap);
            assert_eq!(inbox.page_entries, 129);
            assert_eq!(inbox.messages.len(), 129 + policy::OWNER_ENTRIES);
            inbox.loss_epoch
        };
        // The owner allowance itself is unchanged: one more is a gap.
        assert!(!port.owner.receive(b"[\"EOSE\",\"live\"]", other()));
        {
            let inbox = port.owner.inbox.lock().unwrap();
            assert!(inbox.gap);
            assert_eq!(inbox.loss_epoch, epoch + 1);
        }
        // Draining takes each message off its own count.
        assert!(matches!(port.drain(8), Err(HubError::Capacity)));
        let mut drained = 0;
        while drained < 129 + policy::OWNER_ENTRIES {
            let batch = port.drain(8).unwrap();
            assert!(!batch.is_empty());
            drained += batch.len();
            let inbox = port.owner.inbox.lock().unwrap();
            let pages = inbox.messages.iter().filter(|m| m.is_page()).count();
            assert_eq!(inbox.page_entries, pages);
            assert_eq!(
                inbox.page_bytes,
                inbox
                    .messages
                    .iter()
                    .filter(|m| m.is_page())
                    .map(|m| m.as_bytes().len())
                    .sum::<usize>()
            );
            assert_eq!(
                inbox.bytes,
                inbox
                    .messages
                    .iter()
                    .map(|m| m.as_bytes().len())
                    .sum::<usize>()
            );
        }
        assert_eq!(port.owner.inbox.lock().unwrap().page_entries, 0);
        hub.revoke();
    }
    /// Other messages keep their own 1 MiB byte bound beside a waiting page
    /// that alone holds more than 1 MiB, and a refusal still fails an
    /// observation captured before it.
    #[test]
    fn other_messages_keep_their_byte_bound_and_a_refusal_still_fails_a_capture() {
        let hub = SharedRelayHub::isolated().unwrap();
        let _no_dial = hub
            .active
            .clone()
            .try_acquire_many_owned(policy::ACTIVE_ENDPOINTS as u32)
            .unwrap();
        let port = hub
            .attach("ws://127.0.0.1:9", Authority::adopted())
            .unwrap();
        let page = hub
            .memory
            .reserve(policy::page_bytes(20).unwrap(), true)
            .unwrap();
        for _ in 0..20 {
            assert!(port.owner.receive(&vec![b'p'; 60_000], page.clone()));
        }
        let capture = port.capture_observation_prefix().unwrap();
        let credit = |bytes: usize| {
            hub.memory
                .reserve(bytes + policy::EVENT_METADATA_BYTES, false)
                .unwrap()
        };
        // Before the fix this was refused: the 1.2 MB page already passed
        // the owner's 1 MiB.
        let nearly = vec![b'o'; policy::OWNER_INBOX_BYTES - 16];
        assert!(port.owner.receive(&nearly, credit(nearly.len())));
        assert!(!port.owner.inbox.lock().unwrap().gap);
        assert!(!port.observation_prefix_drained(capture));
        let more = vec![b'o'; 17];
        assert!(
            !port.owner.receive(&more, credit(more.len())),
            "1 MiB bound over other messages"
        );
        assert!(port.owner.inbox.lock().unwrap().gap);
        let failed = port
            .owner
            .inbox
            .lock()
            .unwrap()
            .observations
            .iter()
            .any(|prefix| prefix.token == capture && prefix.failed);
        assert!(failed, "the captured prefix still had entries left");
        hub.revoke();
    }
    #[test]
    fn observation_prefix_finishes_while_later_input_continues() {
        let hub = SharedRelayHub::isolated().unwrap();
        // This fixture tests inbox ordering, not I/O. Hold every physical slot
        // so a refused localhost dial cannot race the directly injected input.
        let _no_dial = hub
            .active
            .clone()
            .try_acquire_many_owned(policy::ACTIVE_ENDPOINTS as u32)
            .unwrap();
        let port = hub
            .attach("ws://127.0.0.1:9", Authority::adopted())
            .unwrap();
        let append = || {
            assert!(port
                .owner
                .receive(b"retained", hub.memory.reserve(64, false).unwrap()))
        };
        append();
        append();
        let first = port.capture_observation_prefix().unwrap();
        append();
        let second = port.capture_observation_prefix().unwrap();
        assert!(
            port.capture_observation_prefix().is_none(),
            "marker storage must be bounded"
        );
        for _ in 0..2 {
            append();
            assert!(!port.observation_prefix_drained(first));
            assert_eq!(port.drain(1).unwrap().len(), 1);
        }
        assert!(port.observation_prefix_drained(first));
        assert!(!port.observation_prefix_drained(second));
        append();
        assert_eq!(port.drain(1).unwrap().len(), 1);
        assert!(port.observation_prefix_drained(second));
        assert_eq!(port.owner.inbox.lock().unwrap().messages.len(), 3);
        assert!(
            port.is_current(),
            "observation must not revoke its receive owner"
        );
        port.release_observation_prefix(first);
        let third = port.capture_observation_prefix().unwrap();
        assert_ne!(first, third);
        assert!(!port.observation_prefix_drained(first));
        port.release_observation_prefix(second);
        port.release_observation_prefix(third);
        hub.revoke();
    }
    #[test]
    fn observation_prefix_loss_is_sticky_but_does_not_rewrite_an_earlier_cut() {
        let hub = SharedRelayHub::isolated().unwrap();
        // This fixture tests inbox ordering, not I/O. Hold every physical slot
        // so a refused localhost dial cannot race the directly injected input.
        let _no_dial = hub
            .active
            .clone()
            .try_acquire_many_owned(policy::ACTIVE_ENDPOINTS as u32)
            .unwrap();
        let port = hub
            .attach("ws://127.0.0.1:9", Authority::adopted())
            .unwrap();
        let completed = port.capture_observation_prefix().unwrap();
        assert!(port
            .owner
            .receive(b"retained", hub.memory.reserve(64, false).unwrap()));
        let pending = port.capture_observation_prefix().unwrap();
        port.owner.gap();
        assert!(matches!(port.drain(1), Err(HubError::Capacity)));
        assert_eq!(port.drain(1).unwrap().len(), 1);
        assert!(
            !port.observation_prefix_drained(pending),
            "draining after loss must not certify the missing prefix"
        );
        assert!(port.observation_prefix_drained(completed));
        port.release_observation_prefix(pending);
        port.release_observation_prefix(completed);
        assert!(port.capture_observation_prefix().is_some());
        hub.revoke();
    }
    #[test]
    fn retirement_follows_its_fixed_prefix_while_unrelated_traffic_continues() {
        let hub = SharedRelayHub::isolated().unwrap();
        // This fixture tests inbox ordering, not I/O. Hold every physical slot
        // so a refused localhost dial cannot race the directly injected input.
        let _no_dial = hub
            .active
            .clone()
            .try_acquire_many_owned(policy::ACTIVE_ENDPOINTS as u32)
            .unwrap();
        let port = hub
            .attach("ws://127.0.0.1:9", Authority::adopted())
            .unwrap();
        let id = SubscriptionId::from_random([91; 16]);
        let append = || {
            assert!(port
                .owner
                .receive(b"retained", hub.memory.reserve(64, false).unwrap()))
        };
        for _ in 0..3 {
            append();
        }
        port.owner.retire_subscription(id);
        for _ in 0..3 {
            append();
            assert_eq!(port.retired_subscription(), None);
            assert_eq!(port.drain(1).unwrap().len(), 1);
        }
        assert_eq!(port.owner.inbox.lock().unwrap().messages.len(), 3);
        assert!(
            port.drain(8).unwrap().is_empty(),
            "later messages crossed the retirement marker"
        );
        assert_eq!(port.retired_subscription(), Some(id));
        assert_eq!(port.drain(8).unwrap().len(), 3);
        hub.revoke();
    }
    #[test]
    fn final_stop_revokes_registered_terminal_owner_authority() {
        let hub = SharedRelayHub::isolated().unwrap();
        let authority = Authority::adopted();
        let unrelated = Authority::adopted();
        let port = hub.attach("ws://127.0.0.1:9", authority.clone()).unwrap();
        port.owner.close(HubError::Closed);
        assert!(authority.is_current());
        hub.revoke();
        assert!(
            !authority.is_current(),
            "terminal registration escaped final stop"
        );
        assert!(unrelated.is_current(), "unattached capability was revoked");
    }

    fn wait_ticket(ticket: &WriteTicket) {
        let until = Instant::now() + Duration::from_secs(5);
        loop {
            match ticket.try_complete().unwrap() {
                Some(()) => return,
                None => assert!(crate::clock::Instant::now() < until),
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    fn read_one(port: &ScopePort) -> Vec<u8> {
        let until = Instant::now() + Duration::from_secs(5);
        loop {
            let messages = port.drain(8).unwrap();
            if let Some(first) = messages.first() {
                return first.as_bytes().to_vec();
            }
            assert!(crate::clock::Instant::now() < until);
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    #[test]
    fn independent_scopes_use_one_socket_and_detaching_one_does_not_revoke_another() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = accepted.clone();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            count.fetch_add(1, Ordering::SeqCst);
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut socket = tokio_tungstenite::tungstenite::accept(stream).unwrap();
            for _ in 0..3 {
                loop {
                    let message = socket.read().unwrap();
                    let Message::Text(raw) = message else {
                        continue;
                    };
                    let request: serde_json::Value = serde_json::from_str(&raw).unwrap();
                    if request[0] != "REQ" {
                        continue;
                    }
                    socket
                        .send(Message::Text(
                            format!("[\"EOSE\",{},[\"finish\"]]", request[1]).into(),
                        ))
                        .unwrap();
                    break;
                }
            }
            let _ = socket.close(None);
        });
        let hub = SharedRelayHub::isolated().unwrap();
        let execution = Authority::adopted();
        let first = hub
            .attach(&format!("ws://{address}"), execution.clone())
            .unwrap();
        let second = hub
            .attach(&format!("ws://{address}/"), execution.clone())
            .unwrap();
        let a = SubscriptionId::from_random([1; 16]);
        let b = SubscriptionId::from_random([2; 16]);
        wait_ticket(
            &first
                .control(
                    &grammar::build_req(a, "{\"limit\":2}"),
                    crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap(),
                )
                .unwrap(),
        );
        wait_ticket(
            &second
                .control(
                    &grammar::build_req(b, "{\"limit\":2}"),
                    crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap(),
                )
                .unwrap(),
        );
        assert!(
            matches!(grammar::parse(&read_one(&first)),Ok(RelayMessage::Eose(end)) if end.subscription==a && end.finish)
        );
        assert!(
            matches!(grammar::parse(&read_one(&second)),Ok(RelayMessage::Eose(end)) if end.subscription==b && end.finish)
        );
        assert_eq!(first.connection_id(), second.connection_id());
        assert_eq!(hub.physical_connections(), 1);
        drop(first);
        assert!(execution.is_current());
        let c = SubscriptionId::from_random([3; 16]);
        wait_ticket(
            &second
                .control(
                    &grammar::build_req(c, "{\"limit\":2}"),
                    crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap(),
                )
                .unwrap(),
        );
        assert!(
            matches!(grammar::parse(&read_one(&second)),Ok(RelayMessage::Eose(end)) if end.subscription==c)
        );
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
        hub.revoke();
        drop(second);
        server.join().unwrap();
    }
}

#[cfg(test)]
mod lifecycle_tests;

#[cfg(test)]
mod queue_tests;
