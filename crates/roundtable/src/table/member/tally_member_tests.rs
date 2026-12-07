//! Real Member supply/intake paths on the deterministic formed-wallet fixtures.
//! The relay transport is scripted; original events and crypto are production.
use super::*;
use crate::{
    socket::{
        grammar::{self, SubscriptionId},
        hub::{Authority, WritePermit, WriteState},
        seams::{
            Clock, ControlWrite, Deadline, LinkError, LinkStep, ObservationAuthority, RelayLink,
        },
    },
    table::{
        member::{Drive, DriveError},
        runtime::{Runtime, RuntimeLink},
        tally_chain::{self, Reader, Tip, View},
    },
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeSet, VecDeque},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
#[path = "tally_history_deferral_tests.rs"]
mod history_deferral;
#[path = "tally_history_trace_tests.rs"]
mod history_trace;
#[path = "tally_readiness_authorization_tests.rs"]
mod readiness_authorization;

#[derive(Default)]
struct History {
    events: BTreeMap<String, Value>,
    hidden: BTreeSet<String>,
    blocked: BTreeSet<String>,
    hide_checkpoints: bool,
    corrupt_owner: Option<String>,
    silent_owner: Option<String>,
    completion_hints: bool,
    synchronous: bool,
    ordinary_steps: usize,
    requests: usize,
    publications: usize,
    connections: usize,
    disconnect_on_step: bool,
    time: Arc<std::sync::atomic::AtomicU64>,
    read_trace: Option<history_trace::Trace>,
    /// Every relay socket of every member has closed. No host signal.
    sockets_lost: Arc<std::sync::atomic::AtomicBool>,
    /// The host has reported a network change or a sleep to the transport.
    host_signal: Arc<std::sync::atomic::AtomicBool>,
    /// How many times any connection has been asked whether its socket is
    /// whole, and the count at which every socket closes (zero: never). Lets a
    /// test close the sockets at each instant of an operation in turn.
    socket_checks: Arc<std::sync::atomic::AtomicUsize>,
    sockets_lost_at_check: Arc<std::sync::atomic::AtomicUsize>,
    /// While set, every relay answers each published event `OK false` with
    /// this message and keeps nothing, as a relay that rate-limits does.
    refusal: Option<String>,
}
/// The fixture's relay connections, with a lost socket kept apart from a host
/// signal as the shared hub keeps them.
struct RelayLiveness {
    link: Authority,
    sockets_lost: Arc<std::sync::atomic::AtomicBool>,
    host_signal: Arc<std::sync::atomic::AtomicBool>,
    socket_checks: Arc<std::sync::atomic::AtomicUsize>,
    sockets_lost_at_check: Arc<std::sync::atomic::AtomicUsize>,
}
impl ObservationAuthority for RelayLiveness {
    fn is_current(&self) -> bool {
        let check = self.socket_checks.fetch_add(1, Ordering::AcqRel) + 1;
        let at = self.sockets_lost_at_check.load(Ordering::Acquire);
        if at != 0 && check >= at {
            self.sockets_lost.store(true, Ordering::Release);
        }
        self.host_current() && !self.sockets_lost.load(Ordering::Acquire)
    }
    fn host_current(&self) -> bool {
        self.link.is_current() && !self.host_signal.load(Ordering::Acquire)
    }
}
struct Relay {
    evidence: BTreeMap<SubscriptionId, crate::socket::seams::evidence::SendTicket>,
    history: Arc<Mutex<History>>,
    incoming: VecDeque<LinkStep>,
    subscriptions: BTreeMap<String, Vec<Value>>,
    delivered: BTreeSet<(String, String)>,
    authority: Authority,
    url: String,
    prefix_serial: u64,
    prefixes: BTreeMap<u64, usize>,
}
fn matches(event: &Value, filter: &Value) -> bool {
    [("authors", "pubkey"), ("kinds", "kind"), ("ids", "id")]
        .iter()
        .all(|(key, field)| {
            filter
                .get(key)
                .and_then(Value::as_array)
                .is_none_or(|a| a.contains(&event[field]))
        })
        && filter.get("#c").and_then(Value::as_array).is_none_or(|a| {
            event["tags"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t[0] == "c" && a.contains(&t[1]))
        })
        && filter
            .get("since")
            .and_then(Value::as_u64)
            .is_none_or(|x| event["created_at"].as_u64().unwrap() >= x)
        && filter
            .get("until")
            .and_then(Value::as_u64)
            .is_none_or(|x| event["created_at"].as_u64().unwrap() <= x)
}
impl Relay {
    fn push(&mut self, v: Value) {
        self.incoming
            .push_back(LinkStep::Message(serde_json::to_vec(&v).unwrap()));
    }
    fn deliver(&mut self, sub: &str, filters: &[Value], historical: bool) -> bool {
        // Keep one history snapshot, but clone only events actually queued.
        // The scripted server runs on the client's thread; copying and sorting
        // an unchanged live history on every poll otherwise consumes its budget.
        let shared_history = self.history.clone();
        let history = shared_history.lock().unwrap();
        let mut events = history
            .events
            .values()
            .filter(|e| !history.hidden.contains(e["id"].as_str().unwrap()))
            .filter(|e| filters.iter().any(|f| matches(e, f)))
            .filter(|_| !history.hide_checkpoints || !filters.iter().any(|f| f.get("#c").is_some()))
            .collect::<Vec<_>>();
        let matched = events.len();
        let corrupt = history.corrupt_owner.as_ref();
        let tracing = historical && history.read_trace.is_some();
        let at = history.time.load(Ordering::Relaxed);
        let limit = filters
            .iter()
            .filter_map(|f| f.get("limit").and_then(Value::as_u64))
            .max()
            .unwrap_or(u64::MAX) as usize;
        let more = matched > limit;
        if !historical {
            events.retain(|e| {
                !self
                    .delivered
                    .contains(&(sub.to_owned(), e["id"].as_str().unwrap().to_owned()))
            });
        }
        events.sort_by(|a, b| {
            (
                std::cmp::Reverse(a["created_at"].as_u64().unwrap()),
                a["id"].as_str().unwrap(),
            )
                .cmp(&(
                    std::cmp::Reverse(b["created_at"].as_u64().unwrap()),
                    b["id"].as_str().unwrap(),
                ))
        });
        let queued_before = self.incoming.len();
        let mut returned = Vec::new();
        let mut returned_count = 0;
        let checkpoint_read = filters.iter().any(|f| f.get("#c").is_some());
        let mut queued = Vec::new();
        for (index, event) in events.into_iter().enumerate() {
            // Preserve the fixture's existing historical-cap bookkeeping,
            // including marking matching IDs beyond the returned page.
            if self
                .delivered
                .insert((sub.into(), event["id"].as_str().unwrap().into()))
                && (!historical || index < limit)
            {
                let mut event = event.clone();
                if checkpoint_read && corrupt.is_some_and(|key| event["pubkey"] == *key) {
                    event["sig"] = Value::String("00".repeat(64));
                }
                if tracing {
                    returned_count += 1;
                    if returned.len() < 128 {
                        returned.push(event["id"].as_str().unwrap().to_owned());
                    }
                }
                queued.push(event);
            }
        }
        drop(history);
        for event in queued {
            self.push(json!(["EVENT", sub, event]));
        }
        if tracing {
            let filter_bytes = serde_json::to_vec(filters).unwrap();
            let filters_complete = filter_bytes.len() <= 4096;
            let row = json!({
                "at": at, "subscription": sub,
                "filters": if filters_complete { Some(filters) } else { None },
                "filters_complete": filters_complete, "filter_bytes": filter_bytes.len(),
                "matched": matched, "limit": limit, "more": more,
                "queued_before": queued_before, "returned_count": returned_count,
                "returned_ids_complete": returned.len() == returned_count,
                "returned_ids": returned,
            });
            if let Some(trace) = &mut self.history.lock().unwrap().read_trace {
                trace.push(row);
            }
        }
        more
    }
}
impl RelayLink for Relay {
    fn request_tracked(
        &mut self,
        bytes: &[u8],
        purpose: crate::socket::seams::RequestPurpose,
        deadline: Deadline,
        ticket: crate::socket::seams::evidence::SendTicket,
    ) -> Result<(), LinkError> {
        crate::socket::seams::validate_tracked_send(bytes, Some(purpose), &ticket)?;
        let v: Value = serde_json::from_slice(bytes).unwrap();
        let id = SubscriptionId::from_wire(v[1].as_str().unwrap().as_bytes()).unwrap();
        ticket.start().map_err(|_| LinkError::Canceled)?;
        assert!(self.evidence.insert(id, ticket).is_none());
        self.request(bytes, purpose, deadline)
    }
    fn supports_observation_prefix(&self) -> bool {
        true
    }
    fn capture_observation_prefix(&mut self) -> Option<u64> {
        self.prefix_serial += 1;
        self.prefixes
            .insert(self.prefix_serial, self.incoming.len());
        Some(self.prefix_serial)
    }
    fn observation_prefix_drained(&self, token: u64) -> bool {
        self.prefixes.get(&token) == Some(&0)
    }
    fn release_observation_prefix(&mut self, token: u64) {
        self.prefixes.remove(&token);
    }

    fn authentication_url(&self) -> Option<&str> {
        Some(&self.url)
    }
    fn asynchronous(&self) -> bool {
        !self.history.lock().unwrap().synchronous
    }
    fn observation_authority(&self) -> Option<Arc<dyn ObservationAuthority>> {
        let history = self.history.lock().unwrap();
        Some(Arc::new(RelayLiveness {
            link: self.authority.clone(),
            sockets_lost: history.sockets_lost.clone(),
            host_signal: history.host_signal.clone(),
            socket_checks: history.socket_checks.clone(),
            sockets_lost_at_check: history.sockets_lost_at_check.clone(),
        }))
    }
    fn send(&mut self, bytes: &[u8], _: Deadline) -> Result<(), LinkError> {
        let v: Value = serde_json::from_slice(bytes).unwrap();
        match v[0].as_str().unwrap() {
            "REQ" => {
                self.history.lock().unwrap().requests += 1;
                let sub = v[1].as_str().unwrap();
                let filters = v.as_array().unwrap()[2..].to_vec();
                self.incoming.push_back(LinkStep::Written(
                    ControlWrite::Request(SubscriptionId::from_wire(sub.as_bytes()).unwrap()),
                    crate::elapsed::Instant::now().unwrap(),
                ));
                let silent = self.history.lock().unwrap().silent_owner.clone();
                if silent.as_ref().is_some_and(|owner| {
                    filters.iter().any(|filter| {
                        filter.get("#c").is_some()
                            && filter.get("authors").and_then(Value::as_array).is_some_and(
                                |authors| authors.contains(&Value::String(owner.clone())),
                            )
                    })
                }) {
                    // A connected but silent checkpoint reader supplies no evidence.
                    return Ok(());
                }
                let more = self.deliver(sub, &filters, true);
                let hints = self.history.lock().unwrap().completion_hints;
                self.push(if hints {
                    json!(["EOSE", sub, [if more { "more" } else { "finish" }]])
                } else {
                    json!(["EOSE", sub])
                });
                self.subscriptions.insert(sub.into(), filters);
            }
            "EVENT" => {
                self.history.lock().unwrap().publications += 1;
                let refusal = self.history.lock().unwrap().refusal.clone();
                if let Some(message) = refusal {
                    self.push(json!(["OK", v[1]["id"], false, message]));
                    return Ok(());
                }
                if self
                    .history
                    .lock()
                    .unwrap()
                    .blocked
                    .contains(v[1]["id"].as_str().unwrap())
                {
                    return Ok(());
                }
                self.history
                    .lock()
                    .unwrap()
                    .events
                    .insert(v[1]["id"].as_str().unwrap().into(), v[1].clone());
                self.push(json!(["OK", v[1]["id"], true, ""]));
            }
            "CLOSE" => {
                self.subscriptions.remove(v[1].as_str().unwrap());
            }
            other => panic!("unexpected {other}"),
        }
        Ok(())
    }
    fn publish_authorized(
        &mut self,
        event: &[u8],
        permit: WritePermit,
        deadline: Deadline,
    ) -> Result<(), LinkError> {
        assert!(permit.submit());
        if !permit.start() {
            return Err(LinkError::Canceled);
        }
        self.send(&grammar::build_event(event), deadline)?;
        permit.finish(WriteState::Flushed);
        Ok(())
    }
    fn step(&mut self, _: Deadline) -> Result<LinkStep, LinkError> {
        if self
            .subscriptions
            .values()
            .flatten()
            .any(|filter| filter.get("#c").is_none())
        {
            self.history.lock().unwrap().ordinary_steps += 1;
        }
        if self.history.lock().unwrap().disconnect_on_step {
            return Err(LinkError::Closed);
        }
        for (s, f) in self.subscriptions.clone() {
            self.deliver(&s, &f, false);
        }
        let next = self.incoming.pop_front();
        if let Some(LinkStep::Written(ControlWrite::Request(id), _)) = &next {
            if let Some(ticket) = self.evidence.remove(id) {
                ticket.local_flushed().unwrap();
            }
        }
        if next.is_some() {
            for remaining in self.prefixes.values_mut() {
                *remaining = remaining.saturating_sub(1);
            }
        }
        Ok(next.unwrap_or(LinkStep::Quiet))
    }
}
struct At;
impl Clock for At {
    fn now_unix(&self) -> u64 {
        NOW
    }
}
struct ChainReader(u32);
impl Reader for ChainReader {
    fn network(&self) -> crate::Network {
        crate::Network::Regtest
    }
    fn tip(&mut self) -> Result<Tip, tally_chain::Error> {
        Ok(Tip {
            height: self.0,
            hash: self.block_hash(self.0)?,
        })
    }
    fn block_hash(&mut self, height: u32) -> Result<bitcoin::BlockHash, tally_chain::Error> {
        let mut h = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest).header;
        if height > 0 {
            h.nonce = height;
        }
        Ok(h.block_hash())
    }
}
// Fixture steps that subsequently inspect the ledger must first deliver the
// original asynchronous receipt. Dedicated gated tests below call the real
// nonblocking methods directly and assert that Pending does not touch storage.
impl Member {
    fn prime_test_supply(&mut self, now: u64) -> Result<(), SpendError> {
        self.tally_prime_supply(now, None)?;
        drain_storage(self)
    }
    fn drive_test_complete(
        &mut self,
        wallet: &impl WalletView,
        clock: &impl Clock,
        now: u64,
    ) -> Result<Drive, DriveError> {
        self.drive_test_observed(wallet, clock, now, &mut |_, _| {})
    }
    fn drive_test_observed(
        &mut self,
        wallet: &impl WalletView,
        clock: &impl Clock,
        now: u64,
        observe: &mut impl FnMut(&'static str, u128),
    ) -> Result<Drive, DriveError> {
        let started = Instant::now();
        let result = self.drive_once(wallet, clock, now).inspect_err(|error| {
            eprintln!(
                "Fixture drive failure: seat={} phase=drive now={now} error={error:?}",
                self.identity.my_slot
            );
        })?;
        observe("drive", started.elapsed().as_micros());
        let started = Instant::now();
        let result = run_receive(self, wallet)
            .inspect_err(|error| {
                eprintln!(
                    "Fixture drive failure: seat={} phase=receive now={now} error={error:?}",
                    self.identity.my_slot
                );
            })?
            .unwrap_or(result);
        observe("receive", started.elapsed().as_micros());
        let started = Instant::now();
        drain_storage(self).map_err(|error| match error {
            SpendError::Store(error) => DriveError::Ledger(error),
            _ => DriveError::Ledger(LedgerError::ReopenRequired),
        })?;
        observe("drain-drive", started.elapsed().as_micros());
        Ok(result)
    }
}
fn sample(member: &mut Member, height: u32) {
    let heights = member.tally_chain_heights().unwrap().unwrap();
    let view = View::acquire(
        &mut ChainReader(height),
        &crate::Network::Regtest.negotiation_chain(),
        &heights,
        crate::elapsed::Deadline::after(Duration::from_secs(2)).unwrap(),
    )
    .unwrap();
    member.observe_tally_chain(view).unwrap();
}
struct RelayClock(Arc<std::sync::atomic::AtomicU64>);
impl Clock for RelayClock {
    fn now_unix(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}
fn attach(members: &mut [Member], history: &Arc<Mutex<History>>) {
    let clock = history.lock().unwrap().time.clone();
    clock.store(NOW, Ordering::Relaxed);
    let publishers = members
        .iter()
        .map(|m| m.publisher.public())
        .collect::<Vec<_>>();
    for m in members {
        m.publishers = publishers.clone();
        m.table_root = Some([6; 32]);
        m.courier = Member::courier_for(
            Plane::Table,
            &m.identity,
            m.table_root,
            m.publisher.public(),
            publishers.clone(),
            &m.relays,
            &m.ledger,
            NOW,
        )
        .unwrap()
        .1;
        let history = history.clone();
        m.runtime = Runtime::new(RelayClock(clock.clone()), OsEntropy, move |url, _| {
            history.lock().unwrap().connections += 1;
            Ok(RuntimeLink::new(Relay {
                evidence: BTreeMap::new(),
                history: history.clone(),
                incoming: VecDeque::new(),
                subscriptions: BTreeMap::new(),
                delivered: BTreeSet::new(),
                authority: Authority::adopted(),
                url: url.into(),
                prefix_serial: 0,
                prefixes: BTreeMap::new(),
            }))
        });
        m.set_transport_authority(Authority::adopted());
        m.enable_tally_preview(Some(600)).unwrap();
    }
}
fn setup_mode(musig: bool) -> (Vec<Member>, Vec<StoreLayout>, Wallet, Psbt) {
    let (mut members, layouts, mut wallet, mut psbt) = setup_quorum(2, if musig { 2 } else { 3 });
    if musig {
        let p = roundtable_core::spend_verification::script::musig2::RangedMusig2::new(
            bitcoin::Network::Regtest,
            members.iter().map(|m| m.account.cosigner()).collect(),
        )
        .unwrap();
        wallet.0.txout.script_pubkey = p.script_pubkey(Keychain::External, 0).unwrap();
        psbt.inputs[0].witness_utxo = Some(wallet.0.txout.clone());
        for m in &mut members {
            m.operating_policy = Some(OperatingPolicy::KeyPath(KeyPathPolicy::Musig2(p.clone())));
        }
    }
    (members, layouts, wallet, psbt)
}
#[test]
fn tally_member_supply_crosses_controller_checkpoint_and_real_table_intake() {
    for musig in [false, true] {
        let (mut members, _, wallet, _) = setup_mode(musig);
        let history = Arc::new(Mutex::new(History::default()));
        attach(&mut members, &history);
        assert_eq!(
            members[0].ledger.tally_policy().unwrap(),
            members[1].ledger.tally_policy().unwrap()
        );
        for tick in 0..90 {
            sample(&mut members[1], 150);
            let sent = members[1]
                .drive_test_complete(&wallet, &At, NOW + tick)
                .unwrap();
            let received = members[0]
                .drive_test_complete(&wallet, &At, NOW + tick)
                .unwrap();
            let policy = members[0].ledger.tally_policy().unwrap().unwrap();
            let view = View::acquire(
                &mut ChainReader(150),
                &crate::Network::Regtest.negotiation_chain(),
                &[150],
                crate::elapsed::Deadline::after(Duration::from_secs(2)).unwrap(),
            )
            .unwrap();
            let candidates = members[0]
                .ledger
                .tally_peer_candidates(&policy, &members[0].stream, 0, &view)
                .unwrap();
            if !candidates.is_empty() {
                assert!(members[1]
                    .ledger
                    .tally_supply()
                    .unwrap()
                    .windows
                    .values()
                    .any(|w| w.activated.is_some()));
                assert!(candidates.iter().all(|(seat, o, free)| *seat == 1
                    && o.header.expires_height == 726
                    && *free == u32::MAX));
                // Advice is neither a signature nor an original witness permission.
                assert!(members[0]
                    .ledger
                    .tally_checkpoint_slot((policy.id().unwrap(), policy.roster[1].0))
                    .unwrap()
                    .latest()
                    .unwrap()
                    .is_none());
                assert!(members[0].ledger.fixed_held_offers().unwrap().is_empty());
                break;
            }
            assert!(tick < 89, "supply did not reach proposer: sent={sent:?} received={received:?} active={} owed={} relay={} prime={:?}", members[1].ledger.tally_supply().unwrap().windows.len(), members[1].ledger.owed_nonce_windows().unwrap().len(), history.lock().unwrap().events.len(), members[1].ledger.tally_supply().unwrap().windows.values().map(|w| (w.activated.is_some(),w.retired)).collect::<Vec<_>>());
        }
    }
}
#[test]
fn tally_member_missing_readback_never_activates_or_falls_back() {
    let (mut members, _, _, _) = setup_mode(true);
    let history = Arc::new(Mutex::new(History {
        hide_checkpoints: true,
        ..Default::default()
    }));
    attach(&mut members, &history);
    for tick in 0..20 {
        sample(&mut members[1], 150);
        let _ = members[1].prime_test_supply(NOW + tick);
    }
    assert!(members[1]
        .ledger
        .tally_supply()
        .unwrap()
        .windows
        .values()
        .all(|w| w.activated.is_none()));
    assert!(members[1].ledger.owed_nonce_windows().unwrap().is_empty());
    assert!(matches!(
        members[1].fixed_publish_window(0, NOW),
        Err(SpendError::Signing)
    ));
}
#[test]
fn tally_member_reopened_journal_keeps_mode_domain_and_activated_supply() {
    let (mut members, layouts, _, _) = setup_mode(true);
    let history = Arc::new(Mutex::new(History::default()));
    attach(&mut members, &history);
    for tick in 0..40 {
        sample(&mut members[1], 150);
        members[1].prime_test_supply(NOW + tick).unwrap();
        if members[1]
            .ledger
            .tally_supply()
            .unwrap()
            .windows
            .values()
            .any(|w| {
                w.activated.is_some()
                    && members[1]
                        .ledger
                        .fixed_own_offer(w.allocation)
                        .unwrap()
                        .is_some()
            })
        {
            break;
        }
    }
    let old = members[1].ledger.tally_supply().unwrap();
    assert_eq!(old.windows.len(), 1);
    let id = *old.windows.keys().next().unwrap();
    let allocation = old.windows[&id].allocation;
    let original = members[1]
        .ledger
        .fixed_own_offer(allocation)
        .unwrap()
        .expect("activated public offer");
    let obligations = members[1].ledger.owed_nonce_windows().unwrap();
    let policy = members[1].ledger.tally_policy().unwrap().unwrap();
    let spare_dir = std::env::temp_dir().join(format!("tally-reopen-spare-{}", std::process::id()));
    std::fs::create_dir_all(&spare_dir).unwrap();
    let spare = Ledger::open(&StoreLayout::beside(&spare_dir, "spare"), &mut OsEntropy).unwrap();
    drop(std::mem::replace(&mut members[1].ledger, spare));
    members[1].ledger = Ledger::open(&layouts[1], &mut OsEntropy).unwrap();
    assert_eq!(
        members[1].ledger.fixed_own_offer(allocation).unwrap(),
        Some(original)
    );
    assert_eq!(members[1].ledger.owed_nonce_windows().unwrap(), obligations);
    members[1].tally = members[1]
        .ledger
        .tally_policy()
        .unwrap()
        .map(crate::table::member::tally::State::new);
    members[1].set_transport_authority(Authority::adopted());
    members[1].enable_tally_preview(Some(600)).unwrap();
    assert!(members[1].enable_tally_preview(Some(30)).is_err());
    assert_eq!(members[1].ledger.tally_policy().unwrap(), Some(policy));
    assert_eq!(
        members[1].ledger.tally_supply().unwrap().windows[&id],
        old.windows[&id]
    );
    for tick in 40..53 {
        sample(&mut members[1], 150);
        members[1].prime_test_supply(NOW + tick).unwrap();
    }
    assert!(!members[1].ledger.tally_supply().unwrap().windows[&id].retired);
    // Expiry stops sending without changing the immutable original header.
    sample(&mut members[1], 726);
    assert!(!members[1]
        .tally_offer_send_allowed(old.windows[&id].allocation)
        .unwrap());
}
#[test]
fn tally_member_refuses_selecting_preview_after_legacy_preprocessing() {
    let (mut members, _, _, _) = setup_mode(true);
    let pubs = members
        .iter()
        .map(|m| m.publisher.public())
        .collect::<Vec<_>>();
    for m in &mut members {
        m.publishers = pubs.clone();
    }
    members[1].fixed_publish_window(0, NOW).unwrap();
    assert!(members[1].enable_tally_preview(Some(600)).is_err());
    assert!(members[1].ledger.tally_policy().unwrap().is_none());
}

#[test]
fn tally_member_requires_chain_and_revokes_inflight_supply_with_transport_owner() {
    let (mut members, _, _, _) = setup_mode(true);
    let history = Arc::new(Mutex::new(History::default()));
    attach(&mut members, &history);
    assert!(matches!(
        members[1].prime_test_supply(NOW),
        Err(SpendError::StaleChain)
    ));
    assert!(
        !members[1]
            .ledger
            .nonce_windows()
            .unwrap()
            .allocation_initialized
    );
    let authority = Authority::adopted();
    members[1].set_transport_authority(authority.clone());
    for tick in 0..10 {
        sample(&mut members[1], 150);
        members[1].prime_test_supply(NOW + tick).unwrap();
        if !members[1].ledger.tally_supply().unwrap().windows.is_empty() {
            break;
        }
    }
    assert!(!members[1].ledger.tally_supply().unwrap().windows.is_empty());
    authority.revoke();
    sample(&mut members[1], 150);
    assert!(matches!(
        members[1].prime_test_supply(NOW + 11),
        Err(SpendError::Signing)
    ));
    assert!(members[1]
        .ledger
        .tally_supply()
        .unwrap()
        .windows
        .values()
        .all(|w| w.activated.is_none()));
    assert!(members[1].ledger.owed_nonce_windows().unwrap().is_empty());
}

#[test]
fn tally_member_empty_recovery_retires_old_pool_before_bootstrapping_new_supply() {
    let (mut members, _, _, _) = setup_mode(true);
    let history = Arc::new(Mutex::new(History::default()));
    attach(&mut members, &history);
    for tick in 0..20 {
        sample(&mut members[1], 150);
        members[1].prime_test_supply(NOW + tick).unwrap();
        if members[1]
            .ledger
            .tally_supply()
            .unwrap()
            .windows
            .values()
            .any(|w| w.activated.is_some())
        {
            break;
        }
    }
    let old = members[1].ledger.tally_supply().unwrap();
    assert_eq!(old.windows.len(), 1);
    let old_id = *old.windows.keys().next().unwrap();
    history.lock().unwrap().events.clear();
    members[1].set_transport_authority(Authority::adopted());
    let mut replaced = false;
    for tick in 20..55 {
        sample(&mut members[1], 150);
        members[1].prime_test_supply(NOW + tick).unwrap();
        let supply = members[1].ledger.tally_supply().unwrap();
        if supply
            .windows
            .iter()
            .any(|(id, w)| *id != old_id && w.activated.is_some())
        {
            assert!(supply.windows.get(&old_id).is_none_or(|w| w.retired));
            assert!(!members[1]
                .tally_offer_send_allowed(old.windows[&old_id].allocation)
                .unwrap());
            let policy = members[1].ledger.tally_policy().unwrap().unwrap();
            let slot = members[1]
                .ledger
                .tally_checkpoint_slot((policy.id().unwrap(), policy.roster[1].0))
                .unwrap();
            assert!(!slot
                .confirmed
                .unwrap()
                .checkpoint()
                .unwrap()
                .windows
                .iter()
                .any(|w| w.header == old_id));
            replaced = true;
            break;
        }
    }
    assert!(replaced);
}

#[track_caller]
fn tick(
    member: &mut Member,
    wallet: &impl WalletView,
    history: &Arc<Mutex<History>>,
    txid: Option<Txid>,
    now: u64,
) {
    tick_observed(member, wallet, history, txid, now, &mut |_, _| {});
}

// Diagnostic fixture boundaries only. Preserve the original call order and
// both storage drains; these timings are not one portable advance() turn.
#[track_caller]
fn tick_observed(
    member: &mut Member,
    wallet: &impl WalletView,
    history: &Arc<Mutex<History>>,
    txid: Option<Txid>,
    now: u64,
    observe: &mut impl FnMut(&'static str, u128),
) -> Drive {
    let started = Instant::now();
    drain_storage(member).unwrap();
    observe("drain-before", started.elapsed().as_micros());
    let started = Instant::now();
    history.lock().unwrap().time.store(now, Ordering::Relaxed);
    sample(member, 150);
    observe("chain-sample", started.elapsed().as_micros());
    let started = Instant::now();
    if let Some(txid) = txid {
        member.ledger.musig2_chain_checked(txid, true);
    }
    observe("chain-mark", started.elapsed().as_micros());
    let caller = std::panic::Location::caller();
    let outcome = member
        .drive_test_observed(wallet, &At, now, observe)
        .unwrap_or_else(|error| {
            panic!(
                "fixture tick failed: seat={} now={now} caller={caller} error={error:?}",
                member.identity.my_slot
            );
        });
    let started = Instant::now();
    drain_storage(member).unwrap();
    observe("drain-after", started.elapsed().as_micros());
    outcome
}
// A durable signature is not yet a delivered proposal. Wait for every
// original's queue accounting as well as acknowledgements before leaving.
fn proposer_delivered(member: &Member, txid: &Txid) -> bool {
    let Some(p) = member
        .ledger
        .fixed_proposer_for_payment(txid, member.identity.my_slot)
        .unwrap()
    else {
        return false;
    };
    let Some(reference) = p.originals.as_ref().filter(|_| p.released.is_some()) else {
        return false;
    };
    let originals = crate::table::fixed_proposing::decode_originals(
        &member.ledger.fixed_read(reference).unwrap(),
    )
    .unwrap();
    originals.iter().all(|seal| {
        let opened =
            crate::envelope::open::open_seal(&member.stream, &member.identity.wallet_id, seal)
                .unwrap();
        let artifact = crate::store::orderings::RetainedArtifact::from_opened(&opened).unwrap();
        member
            .ledger
            .fixed_proposer_artifact_projected(p.id, artifact.logical_id)
            .unwrap()
    }) && member
        .ledger
        .owed()
        .unwrap()
        .iter()
        .all(|r| r.txid != Some(*txid))
}
#[test]
fn tally_member_payment_uses_live_peer_reads_and_signs_on_independent_visits() {
    for variant in 0..3 {
        let (mut members, layouts, wallet, psbt) = if variant == 2 {
            setup_threshold(3)
        } else {
            setup_mode(variant == 1)
        };
        let history = Arc::new(Mutex::new(History::default()));
        attach(&mut members, &history);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let mut now = NOW;
        for _ in 0..60 {
            now += 1;
            for m in &mut members {
                tick(m, &wallet, &history, None, now);
            }
            let available = fixture_peer_candidates(&mut members[0]).unwrap();
            if available.iter().map(|v| v.0).collect::<BTreeSet<_>>().len() == members.len() - 1 {
                break;
            }
        }
        assert!(capture.entries().is_empty(), "preprocessing must not sign");
        let review = members[0]
            .review_payment_at(&wallet, &psbt.serialize(), "Tally separate visits", now)
            .unwrap();
        let txid = review.txid();
        assert_eq!(
            members[0].commit_approval(&wallet, &Chain, &review, now),
            Err(SpendError::SigningDataNotReady(
                crate::table::member::TallyProposalReadiness::Checking
            ))
        );
        assert!(members[0]
            .ledger
            .exact_authorization(&txid)
            .unwrap()
            .is_none());
        assert!(members[0].ledger.fixed_payment(&txid).unwrap().is_none());
        assert!(capture.entries().is_empty());
        assert!(
            members[0]
                .ledger
                .fixed_proposer_for_payment(&txid, 0)
                .unwrap()
                .is_none(),
            "cached supply alone is not a fresh peer read"
        );
        approve_ready_draft(&mut members[0], &wallet, &history, &review, &mut now);
        for _ in 0..100 {
            now += 1;
            tick(&mut members[0], &wallet, &history, Some(txid), now);
            if proposer_delivered(&members[0], &txid) {
                break;
            }
        }
        let proposal = members[0]
            .ledger
            .fixed_proposer_for_payment(&txid, 0)
            .unwrap()
            .expect("Tally proposer plan");
        assert!(proposal.manifest.is_some(), "Tally proposer output");
        assert!(
            proposer_delivered(&members[0], &txid),
            "every proposal fragment delivered"
        );
        assert!(
            members[0]
                .ledger
                .owed()
                .unwrap()
                .iter()
                .all(|r| r.txid != Some(txid)),
            "proposal handoff"
        );
        let immutable = members[0].ledger.fixed_read(&proposal.plan).unwrap();
        let template = crate::motion::sign_protocol::Manifest::decode(&immutable).unwrap();
        let cosigners = (1..members.len())
            .filter(|seat| template.groups[0].mask & (1u32 << seat) != 0)
            .collect::<Vec<_>>();
        assert_eq!(
            template.groups.len(),
            members[0]
                .fixed_profile(0, 1)
                .unwrap()
                .groups()
                .unwrap()
                .len(),
            "all healthy threshold alternatives should survive peer refresh"
        );
        // Neither the proposer nor earlier co-signers are driven again.
        for &co in &cosigners {
            for _ in 0..60 {
                now += 1;
                tick(&mut members[co], &wallet, &history, Some(txid), now);
                if members[co].ledger.motion(&txid).unwrap().is_some() {
                    break;
                }
            }
            let review = members[co].review_motion(&wallet, &txid).unwrap();
            members[co]
                .commit_approval(&wallet, &Chain, &review, now)
                .unwrap();
            for _ in 0..100 {
                now += 1;
                tick(&mut members[co], &wallet, &history, Some(txid), now);
                // Saving now yields before publication. Leaving on result alone
                // would strand the approval before its actual relay handoff.
                let released = members[co]
                    .ledger
                    .fixed_test_journal()
                    .fixed_acts
                    .acts
                    .values()
                    .any(|a| a.plan.author == co as u8 && a.released.is_some());
                let complete = members[co]
                    .ledger
                    .fixed_payment(&txid)
                    .unwrap()
                    .is_some_and(|p| p.completion.is_some());
                if (released || complete)
                    && members[co]
                        .ledger
                        .owed()
                        .unwrap()
                        .iter()
                        .all(|r| r.txid != Some(txid))
                {
                    break;
                }
            }
            assert!(
                members[co]
                    .ledger
                    .fixed_test_journal()
                    .fixed_acts
                    .acts
                    .values()
                    .any(|a| a.plan.author == co as u8 && a.result.is_some())
                    || members[co]
                        .ledger
                        .fixed_payment(&txid)
                        .unwrap()
                        .is_some_and(|p| p.completion.is_some()),
                "co-signer output missing: variant={variant} co={co}"
            );
            assert!(
                members[co]
                    .ledger
                    .owed()
                    .unwrap()
                    .iter()
                    .all(|r| r.txid != Some(txid)),
                "co-signer handoff missing: variant={variant} co={co} delivery={:?} owed={:?}",
                members[co].payment_delivery(&txid, now).unwrap(),
                members[co]
                    .ledger
                    .owed()
                    .unwrap()
                    .iter()
                    .filter(|r| r.txid == Some(txid))
                    .map(|r| (r.event_id, r.relay_ok_mask))
                    .collect::<Vec<_>>()
            );
        }
        let co = *cosigners.last().unwrap();
        assert!(
            members[co]
                .ledger
                .fixed_payment(&txid)
                .unwrap()
                .is_some_and(|p| p.completion.is_some()),
            "co-signers did not complete: variant={variant} co={co}"
        );
        let stored = members[co].ledger.motion(&txid).unwrap().unwrap();
        let checked = members[co]
            .fixed_held_session(&wallet, &txid)
            .unwrap()
            .unwrap();
        assert_eq!(checked.manifest().version().unwrap(), 2);
        let context = members[co].fixed_context(&wallet, &stored.psbt, 0).unwrap();
        context
            .verify_completion(&bitcoin::Psbt::deserialize(&stored.psbt).unwrap())
            .unwrap();
        let completed_status = members[co]
            .tally_payment_status(&wallet, &txid)
            .unwrap()
            .unwrap();
        assert!(completed_status.sessions.iter().any(|session|
            session.manifest == checked.id() && session.groups.iter().any(|group|
                group.members == template.groups[0].mask && group.verified == group.members)),
            "retiring private work must preserve the original session's verified public contributions: variant={variant} status={completed_status:?}");
        let entries = capture.entries();
        assert_retired_approval_attribution(&members, co, &wallet, &txid, &checked, now);
        // Opening the persisted history must recover public attribution too.
        let spare_layout =
            StoreLayout::beside(layouts[co].database.parent().unwrap(), "status-spare");
        let spare = Ledger::open(&spare_layout, &mut OsEntropy).unwrap();
        drop(std::mem::replace(&mut members[co].ledger, spare));
        members[co].ledger = Ledger::open(&layouts[co], &mut OsEntropy).unwrap();
        members[co].tally = members[co]
            .ledger
            .tally_policy()
            .unwrap()
            .map(crate::table::member::tally::State::new);
        assert_original_group_verified(
            &members[co],
            &wallet,
            &txid,
            checked.id(),
            template.groups[0].mask,
        );
        assert_eq!(
            capture.entries(),
            entries,
            "public assessment and reopen must not sign"
        );
        for &seat in &cosigners {
            assert!(entries.iter().any(|(s, _)| *s == seat as u8));
        }
        assert_eq!(
            entries.iter().copied().collect::<BTreeSet<_>>().len(),
            entries.len(),
            "a real nonce entered twice"
        );
        let review = members[co].review_motion(&wallet, &txid).unwrap();
        let _ = members[co].commit_approval(&wallet, &Chain, &review, now);
        assert_eq!(
            capture.entries(),
            entries,
            "retry must replay public output"
        );
        assert_eq!(
            members[0].ledger.fixed_read(&proposal.plan).unwrap(),
            immutable
        );
        // Public repair must not need secret nonce custody or unexpired nonces.
        let journal = members[co].ledger.fixed_test_journal();
        for domain in journal.nonce_domains.domains.values() {
            std::fs::remove_file(
                layouts[co]
                    .signing
                    .join("objects")
                    .join(crate::socket::event::lower_hex(&domain.sealed.digest)),
            )
            .unwrap();
        }
        members[co].set_transport_authority(Authority::adopted());
        sample(&mut members[co], 20_000); // beyond even the 11,520-block policy
        members[co].ledger.musig2_chain_checked(txid, true);
        members[co].fixed_repair_completed(&wallet, now).unwrap();
        assert_original_group_verified(
            &members[co],
            &wallet,
            &txid,
            checked.id(),
            template.groups[0].mask,
        );
        assert_eq!(
            capture.entries(),
            entries,
            "public repair entered a signing backend"
        );
    }
}

fn assert_original_group_verified(
    member: &Member,
    wallet: &Wallet,
    txid: &Txid,
    manifest: [u8; 32],
    mask: u32,
) {
    let status = member.tally_payment_status(wallet, txid).unwrap().unwrap();
    assert!(
        status
            .sessions
            .iter()
            .any(|session| session.manifest == manifest
                && session
                    .groups
                    .iter()
                    .any(|g| g.members == mask && g.verified == mask)),
        "{status:?}"
    );
}

/// Corrupt only disposable SQL projections. The protected journal and actual
/// signatures stay unchanged; attribution must reauthenticate the public seal.
fn assert_retired_approval_attribution(
    members: &[Member],
    co: usize,
    wallet: &Wallet,
    txid: &Txid,
    checked: &crate::motion::signing_context::Checked,
    now: u64,
) {
    use crate::motion::sign_protocol::Approval;
    let member = &members[co];
    let groups = checked
        .manifest()
        .groups
        .iter()
        .filter(|g| g.mask & (1 << co) != 0)
        .map(|g| g.mask)
        .collect::<Vec<_>>();
    let plan = checked.plan(co as u8, &groups).unwrap();
    assert!(member
        .ledger
        .fixed_act_lookup(plan.id().unwrap())
        .unwrap()
        .is_none());
    let payment = member.ledger.fixed_payment(txid).unwrap().unwrap();
    assert!(payment.private_work_retired && payment.released.is_some());
    let original = member
        .ledger
        .tally_retired_approval_original(txid, 0, &plan)
        .unwrap()
        .unwrap();
    let opened =
        crate::envelope::open::open_seal(&member.stream, &member.identity.wallet_id, &original)
            .unwrap();
    let Payload::FixedSigning { body, .. } = opened.payload else {
        panic!("approval payload")
    };
    let approval = Approval::decode(&body).unwrap();
    let db = member.ledger.connection();
    let journal_before = member.ledger.fixed_test_journal().journal_bytes();
    let absent = |case: &str| {
        let status = member.tally_payment_status(wallet, txid).unwrap().unwrap();
        assert!(status.completion_known, "completion stays known: {case}");
        let session = status
            .sessions
            .iter()
            .find(|s| s.manifest == checked.id())
            .unwrap();
        assert!(
            session.groups.iter().all(|g| g.verified & (1 << co) == 0),
            "unverified local author counted: {case}: {status:?}"
        );
    };
    let rollback = || {
        db.execute_batch("ROLLBACK TO attribution; RELEASE attribution;")
            .unwrap()
    };
    let seal = |signer: usize, wallet_id: [u8; 32], unsigned_txid: Txid, approval: &Approval| {
        crate::envelope::build::build_seal(
            &member.stream,
            &members[signer].seal,
            &Payload::FixedSigning {
                wallet_id,
                unsigned_txid,
                body: approval.encode().unwrap(),
            },
            &member.identity.wallet_id,
            now,
            &mut OsEntropy,
        )
        .unwrap()
    };
    let mut wrong_manifest = approval.clone();
    wrong_manifest.manifest[0] ^= 1;
    let mut bad_partial = approval.clone();
    bad_partial.contributions[0].partials[0][0] ^= 1;
    let mut damaged: Value = serde_json::from_slice(&original).unwrap();
    damaged["sig"] = Value::String("00".repeat(64));
    let candidates = [
        (
            "invalid seal signature",
            serde_json::to_vec(&damaged).unwrap(),
        ),
        (
            "authenticated wrong member",
            seal(0, member.identity.wallet_id, *txid, &approval),
        ),
        (
            "wrong manifest",
            seal(co, member.identity.wallet_id, *txid, &wrong_manifest),
        ),
        (
            "invalid partial",
            seal(co, member.identity.wallet_id, *txid, &bad_partial),
        ),
        (
            "wrong payment",
            seal(
                co,
                member.identity.wallet_id,
                Txid::from_byte_array([77; 32]),
                &approval,
            ),
        ),
        ("wrong wallet", seal(co, [88; 32], *txid, &approval)),
    ];
    for (case, bytes) in candidates {
        db.execute_batch("SAVEPOINT attribution;").unwrap();
        assert_eq!(
            db.execute(
                "UPDATE retained_artifacts SET seal_json=?1 WHERE seal_json=?2",
                rusqlite::params![bytes, original]
            )
            .unwrap(),
            1
        );
        absent(case);
        rollback();
    }
    // Hide the original scope. A final transaction cannot fill in its provenance.
    let scope = crate::store::fixed_capacity::owner(
        payment.wallet,
        payment.configuration,
        txid.to_byte_array(),
        co as u8,
        0,
    );
    db.execute_batch("SAVEPOINT attribution;").unwrap();
    assert!(
        db.execute(
            "DELETE FROM local_delivery_consumption WHERE scope=?1",
            [scope.as_slice()]
        )
        .unwrap()
            > 0
    );
    absent("missing original");
    rollback();
    // A different retained original in the same scope is ambiguous, even if SQL
    // metadata calls it an approval. No unbounded scan selects a convenient row.
    db.execute_batch("SAVEPOINT attribution;").unwrap();
    assert_eq!(
        db.execute(
            "INSERT INTO musig2_delivery(event,logical,accepted)
        SELECT ?1,logical_id,1 FROM retained_artifacts WHERE txid=?2 AND seal_json<>?3 LIMIT 1",
            rusqlite::params![
                [99u8; 32].as_slice(),
                txid.to_byte_array().as_slice(),
                original
            ]
        )
        .unwrap(),
        1
    );
    db.execute(
        "INSERT INTO local_delivery_consumption(scope,generation,event_id,txid,reserved_bytes)
        VALUES(?1,1,?2,?3,0)",
        rusqlite::params![
            scope.as_slice(),
            [99u8; 32].as_slice(),
            txid.to_byte_array().as_slice()
        ],
    )
    .unwrap();
    assert!(
        member.tally_payment_status(wallet, txid).is_err(),
        "ambiguous original must refuse"
    );
    rollback();
    let mut foreign = plan.clone();
    foreign.manifest[0] ^= 1;
    assert!(member
        .ledger
        .tally_retired_approval_original(txid, 0, &foreign)
        .unwrap()
        .is_none());
    assert!(member
        .ledger
        .tally_retired_approval_original(txid, co as u8, &plan)
        .unwrap()
        .is_none());
    assert_original_group_verified(member, wallet, txid, checked.id(), groups[0]);
    assert_eq!(
        member.ledger.fixed_test_journal().journal_bytes(),
        journal_before,
        "public assessment must not write protected history"
    );
}

struct ApprovalFixture<W = Wallet> {
    members: Vec<Member>,
    layouts: Vec<StoreLayout>,
    wallet: W,
    history: Arc<Mutex<History>>,
    txid: Txid,
    now: u64,
}
fn approval_fixture() -> ApprovalFixture {
    approval_fixture_with_corrupt_peer(None)
}
#[test]
fn interrupted_tally_consent_requires_exact_durable_history() {
    let mut f = approval_fixture();
    let member = &mut f.members[1];
    let review = member.review_motion(&f.wallet, &f.txid).unwrap();
    let token = member.review_authority_id(&review);
    sample(member, 150);
    assert_eq!(
        member
            .interrupted_tally_consent(&f.wallet, &f.txid, token, false)
            .unwrap(),
        None
    );
    assert_eq!(
        member
            .interrupted_tally_consent(&f.wallet, &f.txid, [0; 32], true)
            .unwrap(),
        None
    );
    assert_eq!(
        member
            .interrupted_tally_consent(&f.wallet, &f.txid, token, true)
            .unwrap(),
        Some(false)
    );
    member
        .commit_approval(&f.wallet, &Chain, &review, f.now)
        .unwrap();
    drain_storage(member).unwrap();
    assert_eq!(
        member
            .interrupted_tally_consent(&f.wallet, &f.txid, token, false)
            .unwrap(),
        Some(true)
    );
}

fn approval_fixture_with_corrupt_peer(corrupt: Option<usize>) -> ApprovalFixture {
    approval_fixture_mode(false, corrupt)
}
fn approval_fixture_mode(musig: bool, corrupt: Option<usize>) -> ApprovalFixture {
    let setup = if musig {
        setup_mode(true)
    } else {
        setup_threshold(3)
    };
    approval_fixture_from_setup(setup, corrupt)
}
fn approval_fixture_from_setup<W: WalletView>(
    setup: (Vec<Member>, Vec<StoreLayout>, W, Psbt),
    corrupt: Option<usize>,
) -> ApprovalFixture<W> {
    approval_fixture_from_setup_with_supply(setup, corrupt, 1)
}
fn fixture_peer_candidates(
    member: &mut Member,
) -> Result<Vec<(u8, crate::motion::tally_nonce::Offer, u32)>, LedgerError> {
    // Other members may have spent the original sample's freshness while the
    // fixture ticked them. This new advisory inspection needs a new observation.
    // No proposal/approval exists here; private-test samples stay untouched.
    sample(member, 150);
    let policy = member.ledger.tally_policy()?.unwrap();
    member.ledger.tally_peer_candidates(
        &policy,
        &member.stream,
        0,
        member.tally.as_ref().unwrap().view.as_ref().unwrap(),
    )
}

#[test]
fn tally_domain_read_fixture_supply_inspection_refreshes_expired_sample_both_schemes() {
    for musig in [false, true] {
        let (mut members, layouts, _, _) = setup_mode(musig);
        let history = Arc::new(Mutex::new(History::default()));
        attach(&mut members, &history);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let member = &mut members[0];
        sample(member, 150);
        let original_view = member.tally.as_ref().unwrap().view.clone().unwrap();
        let journal = member.ledger.fixed_test_journal().journal_bytes();
        let events = history.lock().unwrap().events.clone();
        // Setup may spend this time ticking other members before inspection.
        // The observation still expires at the unchanged production MAX_AGE.
        std::thread::sleep(tally_chain::MAX_AGE + Duration::from_millis(10));
        assert!(original_view.tip().is_err());
        fixture_peer_candidates(member).unwrap();
        assert_ne!(
            original_view.test_timing().0,
            member
                .tally
                .as_ref()
                .unwrap()
                .view
                .as_ref()
                .unwrap()
                .test_timing()
                .0
        );
        assert!(original_view.tip().is_err());
        assert_eq!(member.ledger.fixed_test_journal().journal_bytes(), journal);
        assert_eq!(history.lock().unwrap().events, events);
        assert!(capture.entries().is_empty());
        drop(members);
        for layout in layouts {
            std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
        }
    }
}

fn approval_fixture_from_setup_with_supply<W: WalletView>(
    setup: (Vec<Member>, Vec<StoreLayout>, W, Psbt),
    corrupt: Option<usize>,
    minimum_per_owner: u32,
) -> ApprovalFixture<W> {
    let supplying_members = setup.0.len();
    approval_fixture_with_suppliers(setup, corrupt, minimum_per_owner, supplying_members)
}

fn approval_fixture_with_suppliers<W: WalletView>(
    setup: (Vec<Member>, Vec<StoreLayout>, W, Psbt),
    corrupt: Option<usize>,
    minimum_per_owner: u32,
    supplying_members: usize,
) -> ApprovalFixture<W> {
    let (mut members, layouts, wallet, psbt) = setup;
    assert!((2..=members.len()).contains(&supplying_members));
    let history = Arc::new(Mutex::new(History::default()));
    attach(&mut members, &history);
    let mut now = NOW;
    // Each owner rotates its supply across the other proposers and relay
    // copies. Bound the preparatory run by those destinations and windows.
    // Once the required positions exist, the actual approval uses its own limits.
    let relay_count = members[0].relays.len() as u32;
    let destinations = members.len() as u32 - 1;
    let turn_limit = 60 * minimum_per_owner.div_ceil(32) * relay_count * destinations;
    let mut counts: Vec<u32> = Vec::new();
    for turn in 0..turn_limit {
        now += 1;
        for m in members.iter_mut().take(supplying_members) {
            tick(m, &wallet, &history, None, now);
        }
        let available = fixture_peer_candidates(&mut members[0]).unwrap();
        counts = (1..supplying_members as u8)
            .map(|owner| {
                available
                    .iter()
                    .filter(|(seat, _, _)| *seat == owner)
                    .map(|(_, _, mask)| mask.count_ones())
                    .sum::<u32>()
            })
            .collect();
        let supplied = counts.iter().all(|count| *count >= minimum_per_owner);
        if relay_count > 1 && ((turn + 1) % 60 == 0 || supplied) {
            eprintln!("Fixture preprocessing: turns={} relays={relay_count} required={minimum_per_owner} available={counts:?}", turn + 1);
        }
        if supplied {
            break;
        }
    }
    assert!(
        counts.len() == supplying_members - 1 && counts.iter().all(|count| *count >= minimum_per_owner),
        "needed {minimum_per_owner} positions per owner after {turn_limit} turns, saw {counts:?}"
    );
    approval_fixture_from_preprocessed((members, layouts, wallet, psbt), history, now, corrupt)
}

fn approval_fixture_from_preprocessed<W: WalletView>(
    setup: (Vec<Member>, Vec<StoreLayout>, W, Psbt),
    history: Arc<Mutex<History>>,
    mut now: u64,
    corrupt: Option<usize>,
) -> ApprovalFixture<W> {
    let (mut members, layouts, wallet, psbt) = setup;
    if let Some(seat) = corrupt {
        history.lock().unwrap().corrupt_owner = Some(crate::socket::event::lower_hex(
            &members[seat].publisher.public().serialize(),
        ));
    }
    let review = members[0]
        .review_payment_at(
            &wallet,
            &psbt.serialize(),
            "Tally interrupted approval",
            now,
        )
        .unwrap();
    let txid = review.txid();
    approve_ready_draft(&mut members[0], &wallet, &history, &review, &mut now);
    for _ in 0..100 {
        now += 1;
        tick(&mut members[0], &wallet, &history, Some(txid), now);
        if proposer_delivered(&members[0], &txid) {
            break;
        }
    }
    assert!(
        proposer_delivered(&members[0], &txid),
        "every proposal fragment delivered"
    );
    // Public manifest verification intentionally yields after each component.
    // Allow every maximum-vector component plus the existing transport margin;
    // this is a fixture turn count, not a renewed operation/chain deadline.
    let receive_turns = 60
        + psbt.inputs.len()
            * members[1]
                .fixed_profile(0, psbt.inputs.len())
                .unwrap()
                .groups()
                .unwrap()
                .len();
    for _ in 0..receive_turns {
        now += 1;
        tick(&mut members[1], &wallet, &history, Some(txid), now);
        if members[1].ledger.motion(&txid).unwrap().is_some() {
            break;
        }
    }
    assert!(members[1].ledger.motion(&txid).unwrap().is_some());
    ApprovalFixture {
        members,
        layouts,
        wallet,
        history,
        txid,
        now,
    }
}
/// A threshold quorum visits independently. Remaining members stay offline.
fn completed_threshold_payment<W: WalletView>(
    setup: (Vec<Member>, Vec<StoreLayout>, W, Psbt),
) -> (ApprovalFixture<W>, Psbt) {
    let positions = setup.3.inputs.len() as u32;
    let active = usize::from(setup.0[0].identity.threshold);
    let mut f = approval_fixture_with_suppliers(setup, None, positions, active);
    // Give the signer its own visit. The proposer returns after the signed
    // result has reached the relay, as it can in the browser.
    // A wide payment drives one private component and its storage receipts
    // per input, then verifies and publishes the resulting public proof.
    let max_turns = 96 + 20 * positions;
    for seat in 1..active {
        let signer = &mut f.members[seat];
        for _ in 0..max_turns {
            if signer.ledger.motion(&f.txid).unwrap().is_some() {
                break;
            }
            f.now += 1;
            tick(signer, &f.wallet, &f.history, Some(f.txid), f.now);
        }
        let review = signer.review_motion(&f.wallet, &f.txid).unwrap();
        sample(signer, 150);
        signer
            .commit_approval(&f.wallet, &Chain, &review, f.now)
            .unwrap();
        for turn in 0..max_turns {
            f.now += 1;
            tick(signer, &f.wallet, &f.history, Some(f.txid), f.now);
            let completion_released = signer
                .ledger
                .fixed_payment(&f.txid)
                .unwrap()
                .is_some_and(|payment| payment.released.is_some());
            let approval_released = signer
                .ledger
                .fixed_test_journal()
                .fixed_acts
                .acts
                .values()
                .any(|act| act.txid == f.txid.to_byte_array() && act.released.is_some());
            if (completion_released || approval_released)
                && signer
                    .ledger
                    .owed()
                    .unwrap()
                    .iter()
                    .all(|r| r.txid != Some(f.txid))
            {
                break;
            }
            assert!(turn + 1 < max_turns, "signer did not hand off the payment");
        }
    }
    for _ in 0..max_turns {
        f.now += 1;
        tick(
            &mut f.members[0],
            &f.wallet,
            &f.history,
            Some(f.txid),
            f.now,
        );
        let stored = f.members[0].ledger.motion(&f.txid).unwrap().unwrap();
        let complete = Psbt::deserialize(&stored.psbt).unwrap();
        if complete
            .inputs
            .iter()
            .all(|input| input.tap_key_sig.is_some())
        {
            for observer in &f.members[active..] {
                assert!(observer.ledger.motion(&f.txid).unwrap().is_none());
            }
            return (f, complete);
        }
    }
    panic!("proposer did not receive the completed payment");
}

#[test]
#[ignore = "explicit disposable Bitcoin Core regtest qualification"]
fn musig2_core_regtest_accepts_actual_multi_input_witnesses() {
    use bitcoincore_rpc::RpcApi;
    let node = roundtable_chain_fixture::CoreNode::start(
        &roundtable_chain_fixture::ChainBinaries::discover().unwrap(),
    )
    .unwrap();
    let miner = roundtable_chain_fixture::Miner::create_and_mature(&node).unwrap();
    for count in [2usize, 3, 5] {
        let (members, layouts, _, _) = setup_profile(count as u16, count, true);
        let policy = members[0].musig2_policy().unwrap();
        let mut coins = Vec::new();
        for (index, keychain) in [Keychain::External, Keychain::Internal]
            .into_iter()
            .enumerate()
        {
            let address = policy.address(keychain, 7 + index as u32).unwrap();
            let script = policy.script_pubkey(keychain, 7 + index as u32).unwrap();
            let funding = miner.fund(&address.to_string(), 100_000).unwrap();
            let (vout, value) = miner
                .output_paying(&funding, script.as_bytes())
                .unwrap()
                .unwrap();
            coins.push(ResolvedInput {
                outpoint: OutPoint {
                    txid: funding.parse().unwrap(),
                    vout,
                },
                txout: TxOut {
                    value: Amount::from_sat(value),
                    script_pubkey: script,
                },
                keychain,
                derivation_index: 7 + index as u32,
            });
        }
        miner.mine(1).unwrap();
        let wallet = CrashWallet(coins);
        let tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: wallet
                .0
                .iter()
                .map(|e| TxIn {
                    previous_output: e.outpoint,
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: Witness::new(),
                })
                .collect(),
            output: vec![TxOut {
                value: Amount::from_sat(198_000),
                script_pubkey: ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array(
                    [9; 20],
                )),
            }],
        };
        let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
        for (i, e) in wallet.0.iter().enumerate() {
            psbt.inputs[i].witness_utxo = Some(e.txout.clone());
        }
        let (fixture, complete) = completed_threshold_payment((members, layouts, wallet, psbt));
        let txid = fixture.txid;
        let held = fixture.members[0]
            .musig2_hold(&fixture.wallet, &complete.serialize(), &txid)
            .unwrap();
        let tx = Member::extract_musig2_tx(&held.psbt).unwrap();
        held.verify_final_transaction(&tx).unwrap();
        let mut inputs: Vec<_> = tx.input.iter().map(|i| i.previous_output).collect();
        inputs.sort_unstable();
        assert_eq!(inputs.len(), 2);
        for signer in &fixture.members {
            let consent = signer.ledger.exact_authorization(&txid).unwrap().unwrap();
            assert!(!consent.recovered);
            assert_eq!(consent.outpoints, inputs);
        }
        assert!(tx
            .input
            .iter()
            .all(|i| i.witness.len() == 1 && i.witness.iter().next().unwrap().len() == 64));
        let rpc = node.rpc().client().unwrap();
        assert!(rpc.test_mempool_accept(&[&tx]).unwrap()[0].allowed);
        let mut altered = tx.clone();
        altered.output[0].value = Amount::from_sat(197_999);
        assert!(held.verify_final_transaction(&altered).is_err());
        assert!(!rpc.test_mempool_accept(&[&altered]).unwrap()[0].allowed);
        assert_eq!(rpc.send_raw_transaction(&tx).unwrap(), txid);
        miner.mine(1).unwrap();
        assert_eq!(miner.confirmations(&txid.to_string()).unwrap(), 1);
        eprintln!("Tally MuSig2 {count}-of-{count} confirmed a two-input payment in Bitcoin Core");
    }
}

#[test]
fn the_largest_allowed_payment_still_fits_once_signed() {
    let (members, layouts, _, psbt) = setup();
    let (largest, wallet) = largest_payment(&members, &psbt);
    assert_eq!((largest.inputs.len(), largest.outputs.len()), (32, 32));
    let (f, complete) = completed_threshold_payment((members, layouts, wallet, largest));
    let bytes = complete.serialize();
    assert!(
        bytes.len() <= 16_384,
        "signed PSBT is {} bytes",
        bytes.len()
    );
    let held = f.members[0].frost_hold(&f.wallet, &bytes, &f.txid).unwrap();
    assert!(held.complete());
    held.verify_final_transaction(&Member::extract_musig2_tx(&held.psbt).unwrap())
        .unwrap();
}

#[test]
fn intake_admits_an_agreed_recipient_type() {
    let (mut f, complete) = completed_threshold_payment(setup());
    let turn = resend_to(&mut f.members, 0, 2, f.txid, &complete);
    assert_eq!(turn.refused.not_ours, 0);
    assert_eq!(turn.motions.len(), 1);
    assert!(f.members[2].ledger.motion(&f.txid).unwrap().is_some());
}

fn signed_change_payment() -> (Vec<Member>, Vec<StoreLayout>, Wallet, Psbt) {
    let (members, layouts, wallet, psbt) = setup();
    let proposed = with_change(&members, &psbt);
    let (fixture, _) = completed_threshold_payment((members, layouts, wallet, proposed.clone()));
    (fixture.members, fixture.layouts, fixture.wallet, proposed)
}

#[test]
fn a_copy_re_sent_with_other_metadata_leaves_the_review_unchanged() {
    // FR10: the pump kept whichever copy of a payment arrived last, and the
    // review hashed the whole PSBT. Any member could re-send the transaction
    // with different metadata and push every open review off the screen, or
    // strip the change hint so co-signers saw two outside recipients.
    let (mut members, _, wallet, proposed) = signed_change_payment();
    let txid = proposed.unsigned_tx.compute_txid();
    resend_to(&mut members, 0, 2, txid, &proposed);
    let open = members[2].review_motion(&wallet, &txid).unwrap();
    assert!(change_is_owned(&open));
    let stored = members[2].ledger.motion(&txid).unwrap().unwrap().psbt;

    let mut stripped = proposed.clone();
    stripped.outputs[1] = Default::default();
    let mut padded = proposed.clone();
    padded.unknown.insert(
        bitcoin::psbt::raw::Key {
            type_value: 0xf0,
            key: vec![1],
        },
        vec![0; 64],
    );
    padded.inputs[0].unknown.insert(
        bitcoin::psbt::raw::Key {
            type_value: 0xf1,
            key: vec![2],
        },
        vec![0; 64],
    );
    // A claim that the outside recipient is the wallet's own.
    padded.outputs[0].tap_internal_key = proposed.outputs[1].tap_internal_key;
    let mut misdirected = proposed.clone();
    let wrong = members[0]
        .frost_policy()
        .unwrap()
        .internal_key(Keychain::Internal, 7)
        .unwrap();
    misdirected.outputs[1].tap_key_origins = [(
        wrong,
        (
            vec![],
            (
                Default::default(),
                DerivationPath::from_str("m/1/7").unwrap(),
            ),
        ),
    )]
    .into();

    for (position, copy) in [stripped, padded, misdirected].into_iter().enumerate() {
        let receipts_before: u64 = members[2]
            .ledger
            .connection()
            .query_row("SELECT COUNT(*) FROM admission_receipts", [], |row| {
                row.get(0)
            })
            .unwrap();
        let turn = resend_to(&mut members, 1, 2, txid, &copy);
        assert_eq!(turn.refused.pending_capacity, 0);
        assert_eq!(
            turn.refused.not_ours, 0,
            "an honest transaction is never refused"
        );
        assert_eq!(
            members[2].ledger.motion(&txid).unwrap().unwrap().psbt,
            stored
        );
        let now = members[2].review_motion(&wallet, &txid).unwrap();
        assert!(now.same_immutable(&open), "the open review still stands");
        assert!(change_is_owned(&now));
        if position > 0 {
            let receipts_after: u64 = members[2]
                .ledger
                .connection()
                .query_row("SELECT COUNT(*) FROM admission_receipts", [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(
                receipts_after, receipts_before,
                "ignored metadata cannot create protected admission debt"
            );
        }
    }
}

#[test]
fn a_stripped_copy_first_is_repaired_by_the_proposers_copy_without_breaking_approval() {
    // The other order: the stripped copy reaches this device first, so change
    // looks foreign. The proposer's copy then proves the change output, which
    // shows once, and what an approval is bound to does not move.
    let (mut members, layouts, wallet, proposed) = signed_change_payment();
    let mut stripped = proposed.clone();
    stripped.outputs[1] = Default::default();
    let txid = proposed.unsigned_tx.compute_txid();
    resend_to(&mut members, 1, 2, txid, &stripped);
    let before = members[2].review_motion(&wallet, &txid).unwrap();
    assert!(!change_is_owned(&before));
    let witness = members[2]
        .ledger
        .fixed_payment(&txid)
        .unwrap()
        .unwrap()
        .completion;
    let windows = members[2].ledger.nonce_windows().unwrap();
    resend_to(&mut members, 0, 2, txid, &proposed);
    let after = members[2].review_motion(&wallet, &txid).unwrap();
    assert!(change_is_owned(&after));
    assert_eq!(after.baseline_commitment, before.baseline_commitment);
    assert_eq!(after.payment_commitment, before.payment_commitment);
    assert_eq!(
        members[2]
            .ledger
            .fixed_payment(&txid)
            .unwrap()
            .unwrap()
            .completion,
        witness
    );
    assert_eq!(members[2].ledger.nonce_windows().unwrap(), windows);
    assert!(members[2]
        .ledger
        .exact_authorization(&txid)
        .unwrap()
        .is_none());
    // A later stripped copy cannot take the proven output away again.
    resend_to(&mut members, 1, 2, txid, &stripped);
    assert!(members[2]
        .review_motion(&wallet, &txid)
        .unwrap()
        .same_immutable(&after));
    restart(&mut members[2], &layouts[2], "completion-output-hints");
    members[2].ledger.fixed_project_completion(&txid).unwrap();
    assert!(change_is_owned(
        &members[2].review_motion(&wallet, &txid).unwrap()
    ));

    // A cached hint is never ownership authority. Also corrupt the witness
    // and input amount: replay restores those solely from the protected copy.
    let original = members[2].ledger.motion(&txid).unwrap().unwrap().psbt;
    let mut corrupted = Psbt::deserialize(&original).unwrap();
    corrupted.outputs[0] = corrupted.outputs[1].clone();
    corrupted.inputs[0].tap_key_sig = None;
    corrupted.inputs[0].witness_utxo.as_mut().unwrap().value = Amount::from_sat(1);
    members[2]
        .ledger
        .connection()
        .execute(
            "UPDATE motions SET psbt=?2 WHERE txid=?1",
            rusqlite::params![txid.to_byte_array().as_slice(), corrupted.serialize()],
        )
        .unwrap();
    members[2].ledger.fixed_project_completion(&txid).unwrap();
    let repaired = members[2].review_motion(&wallet, &txid).unwrap();
    assert!(!repaired.payment().outputs()[0].ownership().is_owned());
    assert!(change_is_owned(&repaired));
    assert_eq!(repaired.payment_commitment, after.payment_commitment);
    let stored = members[2].ledger.motion(&txid).unwrap().unwrap().psbt;
    let held = members[2].frost_hold(&wallet, &stored, &txid).unwrap();
    assert!(held.complete());
    assert_eq!(
        held.psbt.serialize(),
        original,
        "all unproved metadata is discarded on read"
    );
    assert_eq!(
        members[2]
            .ledger
            .fixed_payment(&txid)
            .unwrap()
            .unwrap()
            .completion,
        witness
    );
}

#[test]
fn devices_that_first_see_different_copies_hold_the_same_payment() {
    // Merging alone keeps whatever the first copy carried. Seat 1 first sees
    // a copy padded with unknown fields and a false claim on the outside
    // recipient; seat 2 first sees the proposer's. Both keep one form, rebuilt
    // from what each proved, and review the same payment.
    let (mut members, _, wallet, proposed) = signed_change_payment();
    let txid = proposed.unsigned_tx.compute_txid();
    let review = members[0].review_motion(&wallet, &txid).unwrap();
    let mut padded = proposed.clone();
    padded.unknown.insert(
        bitcoin::psbt::raw::Key {
            type_value: 0xf0,
            key: vec![1],
        },
        vec![0; 64],
    );
    padded.outputs[0].tap_internal_key = proposed.outputs[1].tap_internal_key;
    // A second independent reader has not participated in producing the witness.
    let (mut fresh_readers, _, _, _) = setup();
    attach(&mut fresh_readers, &Arc::new(Mutex::new(History::default())));
    std::mem::swap(&mut members[1], &mut fresh_readers[1]);
    resend_to(&mut members, 0, 1, txid, &padded);
    resend_to(&mut members, 0, 2, txid, &proposed);
    let held = |m: &Member| m.ledger.motion(&txid).unwrap().unwrap().psbt;
    assert_eq!(held(&members[1]), held(&members[2]));
    let (one, two) = (
        members[1].review_motion(&wallet, &txid).unwrap(),
        members[2].review_motion(&wallet, &txid).unwrap(),
    );
    assert_eq!(one.payment(), two.payment());
    assert_eq!(one.payment(), review.payment());
    assert!(!one.payment().outputs()[0].ownership().is_owned());
    assert!(change_is_owned(&one));
}

#[test]
fn tally_member_approval_missing_readback_and_replaced_runtime_do_not_reenter() {
    for partial in [false, true] {
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let mut f = approval_fixture();
        let checked = f.members[1]
            .fixed_held_session(&f.wallet, &f.txid)
            .unwrap()
            .unwrap();
        let groups = checked
            .manifest()
            .groups
            .iter()
            .filter(|g| g.mask & 2 != 0)
            .map(|g| g.mask)
            .collect::<Vec<_>>();
        assert_eq!(groups.len(), 3);
        let id = checked.plan(1, &groups).unwrap().id().unwrap();
        let review = f.members[1].review_motion(&f.wallet, &f.txid).unwrap();
        f.members[1]
            .commit_approval(&f.wallet, &Chain, &review, f.now)
            .unwrap();
        let before = capture.entries();
        let mut reached = false;
        for _ in 0..40 {
            f.now += 1;
            tick(
                &mut f.members[1],
                &f.wallet,
                &f.history,
                Some(f.txid),
                f.now,
            );
            let Some(state) = f.members[1]
                .ledger
                .fixed_act_lookup(id)
                .unwrap()
                .and_then(|a| a.tally)
            else {
                continue;
            };
            if (!partial && state.confirmed.is_none()) || (partial && state.saved.len() == 1) {
                assert!(!state.complete());
                reached = true;
                break;
            }
        }
        assert!(reached, "requested interruption not reached");
        if partial {
            let act = f.members[1].ledger.fixed_act_lookup(id).unwrap().unwrap();
            for binding in &act.tally.as_ref().unwrap().bindings {
                assert!(f.members[1]
                    .ledger
                    .fixed_window_has_active_work(binding.allocation)
                    .unwrap());
            }
            f.members[1].set_transport_authority(Authority::adopted());
        } else {
            f.history.lock().unwrap().hide_checkpoints = true;
            for _ in 0..12 {
                f.now += 1;
                tick(
                    &mut f.members[1],
                    &f.wallet,
                    &f.history,
                    Some(f.txid),
                    f.now,
                );
            }
            assert_eq!(capture.entries(), before, "backend entry before readback");
            f.history.lock().unwrap().hide_checkpoints = false;
        }
        let frozen = capture.entries();
        f.members[1].ledger.musig2_chain_checked(f.txid, true);
        sample(&mut f.members[1], 150);
        assert!(matches!(
            f.members[1].fixed_commit_approval(&f.wallet, &review, &checked, f.now),
            Err(SpendError::SigningRouteBlocked)
        ));
        assert_eq!(
            capture.entries(),
            frozen,
            "old vector resumed without its original live permit"
        );
        assert!(f.members[1]
            .ledger
            .fixed_act_lookup(id)
            .unwrap()
            .is_none_or(|a| a.result.is_none()));
    }
}

#[test]
fn tally_member_corrupt_peer_read_excludes_only_that_owners_cached_supply() {
    let f = approval_fixture_with_corrupt_peer(Some(4));
    let proposal = f.members[0]
        .ledger
        .fixed_proposer_for_payment(&f.txid, 0)
        .unwrap()
        .unwrap();
    let manifest = crate::motion::sign_protocol::Manifest::decode(
        &f.members[0]
            .ledger
            .fixed_read(proposal.manifest.as_ref().unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        manifest.groups.len(),
        3,
        "healthy threshold alternatives should remain available"
    );
    assert!(manifest.groups.iter().all(|g| g.mask & (1 << 4) == 0));
    assert!(manifest.offers.iter().all(
        |o| matches!(o,crate::motion::sign_protocol::ManifestOffer::Tally(o) if o.header.owner!=4)
    ));
}

#[test]
fn tally_member_repeated_expiry_refill_keeps_supply_and_offer_storage_bounded() {
    let (mut members, _, wallet, _) = setup_mode(true);
    let history = Arc::new(Mutex::new(History::default()));
    attach(&mut members, &history);
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let mut now = NOW;
    let mut previous = BTreeSet::new();
    let mut all = BTreeSet::new();
    for epoch in 0..55 {
        let height = 150 + epoch * 576;
        let mut settled = false;
        for _ in 0..90 {
            now += 1;
            let before = members[1].ledger.tally_supply().unwrap().windows.len();
            history.lock().unwrap().time.store(now, Ordering::Relaxed);
            sample(&mut members[1], height);
            members[1].drive_test_complete(&wallet, &At, now).unwrap();
            let supply = members[1].ledger.tally_supply().unwrap();
            assert!(
                before.saturating_sub(supply.windows.len()) <= 1,
                "cleanup removed more than one window in a turn"
            );
            assert!(supply.windows.len() <= 6);
            let active = supply
                .windows
                .iter()
                .filter(|(_, w)| !w.retired && w.activated.is_some())
                .collect::<Vec<_>>();
            if active.len() == 3
                && supply.windows.len() == 3
                && active
                    .iter()
                    .all(|(_, w)| w.decoded().unwrap().header.created_height == height)
                && active.iter().all(|(_, w)| {
                    members[1]
                        .ledger
                        .fixed_own_offer(w.allocation)
                        .unwrap()
                        .is_some()
                })
                && members[1].ledger.owed_nonce_windows().unwrap().is_empty()
            {
                let current = active.iter().map(|(id, _)| **id).collect::<BTreeSet<_>>();
                assert!(current.is_disjoint(&previous));
                for id in &current {
                    assert!(all.insert(*id), "an old header returned after cleanup");
                }
                assert_eq!(members[1].ledger.nonce_windows().unwrap().windows.len(), 3);
                let rows: u32 = members[1]
                    .ledger
                    .connection()
                    .query_row("SELECT COUNT(*) FROM fixed_owned_offers", [], |r| r.get(0))
                    .unwrap();
                assert_eq!(rows, 3);
                let policy = members[1].ledger.tally_policy().unwrap().unwrap();
                let slot = members[1]
                    .ledger
                    .tally_checkpoint_slot((policy.id().unwrap(), policy.roster[1].0))
                    .unwrap();
                let cp = slot.confirmed.unwrap().checkpoint().unwrap();
                assert_eq!(
                    cp.windows.iter().map(|w| w.header).collect::<BTreeSet<_>>(),
                    current
                );
                previous = current;
                settled = true;
                break;
            }
        }
        assert!(settled, "refill failed to converge at epoch {epoch}");
        assert!(members[1].ledger.checkpoint_journal_for_test().unwrap());
    }
    assert!(capture.entries().is_empty());
    assert_eq!(all.len(), 165);
}

#[test]
fn tally_member_full_retired_pool_compacts_without_nonce_domain_custody() {
    use crate::motion::signing_context::Preprocessor;
    use crate::table::tally_supply::{CreationFacts, Owner, Supplier};
    let (mut members, layouts, _, _) = setup_mode(false);
    let history = Arc::new(Mutex::new(History::default()));
    attach(&mut members, &history);
    let member = &mut members[1];
    let policy = member.ledger.tally_policy().unwrap().unwrap();
    let frost = member.frost_policy().cloned().unwrap();
    let marker = crate::table::nonce_marker::installed().unwrap();
    let owner = Owner::new(&mut OsEntropy).unwrap();
    let mut old = BTreeSet::new();
    for generation in 1..=crate::store::tally_supply::MAX_WINDOWS * 2 {
        sample(member, 150);
        let source = Preprocessor::frost(
            &frost,
            1,
            &member.seal.secret,
            member.frost_share.as_deref().unwrap(),
        );
        let supplier = Supplier {
            policy: &policy,
            owner: 1,
            seal: &member.seal.secret,
            preprocessor: &source,
        };
        let created = owner
            .create(
                &mut member.ledger,
                marker.as_ref(),
                &supplier,
                CreationFacts {
                    proposer: 0,
                    count: 1,
                    anchor: (NOW + generation as u64) as u32,
                    view: member
                        .tally
                        .as_ref()
                        .unwrap()
                        .view
                        .as_ref()
                        .unwrap()
                        .clone(),
                },
                &mut OsEntropy,
            )
            .unwrap();
        let id = created.offer().header.id().unwrap();
        assert!(old.insert(id));
        drop(created);
        owner
            .retire(&mut member.ledger, marker.as_ref(), id)
            .unwrap();
    }
    drop(owner);
    let domain = member
        .ledger
        .fixed_test_journal()
        .nonce_domains
        .domains
        .values()
        .next()
        .unwrap()
        .sealed
        .digest;
    let path = layouts[1]
        .signing
        .join("objects")
        .join(crate::socket::event::lower_hex(&domain));
    let ciphertext = std::fs::read(&path).unwrap();
    let permissions = std::fs::metadata(&path).unwrap().permissions();
    std::fs::remove_file(&path).unwrap();
    let spending_share = member.frost_share.take().unwrap();
    let mut now = NOW + 200;
    let mut empty_confirmed = false;
    for _ in 0..200 {
        now += 1;
        history.lock().unwrap().time.store(now, Ordering::Relaxed);
        sample(member, 150);
        member.prime_test_supply(now).unwrap();
        let slot = member
            .ledger
            .tally_checkpoint_slot((policy.id().unwrap(), policy.roster[1].0))
            .unwrap();
        if let Some(head) = slot.confirmed {
            empty_confirmed |= head.checkpoint().unwrap().windows.is_empty();
        }
        if member.ledger.tally_supply().unwrap().windows.is_empty() {
            break;
        }
    }
    assert!(
        empty_confirmed,
        "capacity recovery needs a checkpoint without new resources"
    );
    assert!(member.ledger.tally_supply().unwrap().windows.is_empty());
    assert!(
        !path.exists(),
        "compaction must not recreate missing custody"
    );
    assert_eq!(
        member.ledger.nonce_windows().unwrap().last_generation,
        old.len() as u64
    );
    std::fs::write(&path, ciphertext).unwrap();
    std::fs::set_permissions(&path, permissions).unwrap();
    member.frost_share = Some(spending_share);
    for _ in 0..20 {
        now += 1;
        history.lock().unwrap().time.store(now, Ordering::Relaxed);
        sample(member, 150);
        member.prime_test_supply(now).unwrap();
        if member
            .ledger
            .tally_supply()
            .unwrap()
            .windows
            .values()
            .any(|w| w.activated.is_some())
        {
            break;
        }
    }
    let supply = member.ledger.tally_supply().unwrap();
    assert!(supply.windows.values().any(|w| w.activated.is_some()));
    assert!(supply
        .windows
        .iter()
        .all(|(id, w)| !old.contains(id)
            && w.decoded().unwrap().header.generation > old.len() as u64));
}

#[test]
fn tally_maintenance_async_retirement_keeps_open_claims_until_work_is_closed() {
    let mut f = approval_fixture();
    let review = f.members[1].review_motion(&f.wallet, &f.txid).unwrap();
    f.members[1]
        .commit_approval(&f.wallet, &Chain, &review, f.now)
        .unwrap();
    let mut binding = None;
    for _ in 0..40 {
        f.now += 1;
        tick(
            &mut f.members[1],
            &f.wallet,
            &f.history,
            Some(f.txid),
            f.now,
        );
        let index = f.members[1].ledger.fixed_test_journal();
        if let Some((id, a)) = index.fixed_acts.acts.iter().find(|(_, a)| {
            a.tally
                .as_ref()
                .is_some_and(|s| s.saved.len() == 1 && !s.complete())
        }) {
            binding = Some((*id, a.tally.as_ref().unwrap().bindings[0].clone()));
            break;
        }
    }
    let (act_id, binding) = binding.expect("partial vector");
    let member = &mut f.members[1];
    member.set_transport_authority(Authority::adopted());
    let marker = crate::table::nonce_marker::installed().unwrap();
    let owner = crate::table::tally_supply::Owner::new(&mut OsEntropy).unwrap();
    let crate::table::tally_supply::Step::Maintenance(work) = owner
        .prepare_retirement(&mut member.ledger, marker.as_ref(), binding.header)
        .unwrap()
    else {
        panic!("expected a new retirement");
    };
    let (lane, observed, release) = crate::store::orderings::journal_worker::Reservation::gated();
    let mut flight = work
        .dispatch(&mut member.ledger, marker.as_ref(), lane)
        .unwrap();
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(matches!(
        flight.poll(&mut member.ledger, Some(marker.as_ref())),
        std::task::Poll::Pending
    ));
    release.send(()).unwrap();
    let until = crate::elapsed::Deadline::after(Duration::from_secs(3)).unwrap();
    loop {
        match flight.poll(&mut member.ledger, Some(marker.as_ref())) {
            std::task::Poll::Ready(result) => {
                result.unwrap();
                break;
            }
            std::task::Poll::Pending => {
                assert!(until.remaining().is_ok());
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
    assert!(member.ledger.tally_supply().unwrap().windows[&binding.header].retired);
    assert!(member
        .ledger
        .nonce_windows()
        .unwrap()
        .windows
        .contains_key(&binding.allocation));
    assert!(member
        .ledger
        .fixed_claims_stand(&member.ledger.fixed_act(act_id).unwrap(), act_id)
        .unwrap());
    let offer = member.ledger.tally_supply().unwrap().windows[&binding.header]
        .decoded()
        .unwrap();
    assert_eq!(
        crate::table::nonce_windows::retire(
            &mut member.ledger,
            marker.as_ref(),
            binding.allocation,
            &crate::store::tally_supply::scope(&offer.header)
        ),
        Err(crate::table::nonce_windows::Error::Used)
    );
    let mut projected = member.ledger.fixed_test_journal();
    assert!(projected
        .absorb(crate::store::proposal_journal::Record::NonceWindow(
            crate::store::nonce_windows::Record::Cleaned {
                window: binding.allocation
            }
        ))
        .is_none());
    for _ in 0..15 {
        f.now += 1;
        f.history
            .lock()
            .unwrap()
            .time
            .store(f.now, Ordering::Relaxed);
        sample(member, 150);
        member.prime_test_supply(f.now).unwrap();
    }
    let policy = member.ledger.tally_policy().unwrap().unwrap();
    let slot = member
        .ledger
        .tally_checkpoint_slot((policy.id().unwrap(), policy.roster[1].0))
        .unwrap();
    assert!(!slot
        .confirmed
        .unwrap()
        .checkpoint()
        .unwrap()
        .windows
        .iter()
        .any(|w| w.header == binding.header));
    assert!(member.ledger.cleanup_tally_supply(binding.header).is_err());
    assert!(member
        .ledger
        .nonce_windows()
        .unwrap()
        .windows
        .contains_key(&binding.allocation));
    f.now = member
        .ledger
        .signing_delivery_episode(&f.txid)
        .unwrap()
        .map_or(f.now, |e| e.deadline())
        .max(f.now);
    member.stop_payment_work(&f.txid, f.now).unwrap();
    // Completion now crosses generation/activation receipts as well as relay
    // turns. Wait for cleanup itself without renewing any protocol deadline.
    let cleanup_until = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(
            Instant::now() < cleanup_until,
            "closed work did not release its retired supply"
        );
        f.now += 1;
        f.history
            .lock()
            .unwrap()
            .time
            .store(f.now, Ordering::Relaxed);
        sample(member, 150);
        member.prime_test_supply(f.now).unwrap();
        if !member
            .ledger
            .tally_supply()
            .unwrap()
            .windows
            .contains_key(&binding.header)
        {
            break;
        }
    }
    assert!(!member
        .ledger
        .tally_supply()
        .unwrap()
        .windows
        .contains_key(&binding.header));
    assert!(!member
        .ledger
        .nonce_windows()
        .unwrap()
        .windows
        .contains_key(&binding.allocation));
}

#[cfg(any(test, feature = "test-support"))]
#[test]
fn tally_maintenance_async_cleanup_crash_child() {
    let Ok(info) = std::env::var("TALLY_CLEANUP_INFO") else {
        return;
    };
    let cut = std::env::var("TALLY_CLEANUP_POINT").unwrap();
    let (mut members, layouts, _, _) = setup_mode(true);
    let marker = Arc::new(crate::table::nonce_marker::TestFileMarker::new(
        layouts[1].database.parent().unwrap().join("cleanup-host"),
    ));
    crate::table::nonce_marker::install_for_this_thread(marker.clone());
    let history = Arc::new(Mutex::new(History::default()));
    attach(&mut members, &history);
    let member = &mut members[1];
    let mut now = NOW;
    let mut target = None;
    for _ in 0..25 {
        now += 1;
        history.lock().unwrap().time.store(now, Ordering::Relaxed);
        sample(member, 150);
        member.prime_test_supply(now).unwrap();
        target = member
            .ledger
            .tally_supply()
            .unwrap()
            .windows
            .into_iter()
            .find(|(_, w)| {
                w.activated.is_some()
                    && member
                        .ledger
                        .fixed_own_offer(w.allocation)
                        .unwrap()
                        .is_some()
            });
        if target.is_some() {
            break;
        }
    }
    let (header, window) = target.unwrap();
    assert!(!member.ledger.owed_nonce_windows().unwrap().is_empty());
    let data = json!({"roots":layouts.iter().map(|l|l.database.parent().unwrap().to_str().unwrap()).collect::<Vec<_>>(),
        "header":header,"allocation":window.allocation,"generation":member.ledger.nonce_windows().unwrap().last_generation});
    std::fs::write(&info, serde_json::to_vec(&data).unwrap()).unwrap();
    std::fs::File::open(&info).unwrap().sync_all().unwrap();
    std::env::set_var(crate::table::cut::Cut::VARIABLE, cut);
    let owner = crate::table::tally_supply::Owner::new(&mut OsEntropy).unwrap();
    let crate::table::tally_supply::Step::Maintenance(work) = owner
        .prepare_retirement(&mut member.ledger, marker.as_ref(), header)
        .unwrap()
    else {
        panic!("expected a new retirement");
    };
    let mut flight = work
        .dispatch(
            &mut member.ledger,
            marker.as_ref(),
            crate::store::orderings::journal_worker::Reservation::new().unwrap(),
        )
        .unwrap();
    let until = crate::elapsed::Deadline::after(Duration::from_secs(3)).unwrap();
    loop {
        match flight.poll(&mut member.ledger, Some(marker.as_ref())) {
            std::task::Poll::Ready(result) => {
                result.unwrap();
                break;
            }
            std::task::Poll::Pending => {
                assert!(until.remaining().is_ok());
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
    for _ in 0..40 {
        now += 1;
        history.lock().unwrap().time.store(now, Ordering::Relaxed);
        sample(member, 150);
        member.prime_test_supply(now).unwrap();
    }
    panic!("cleanup cut was not reached");
}

#[cfg(any(test, feature = "test-support"))]
#[test]
fn tally_maintenance_async_cleanup_process_death_preserves_omission_and_generation() {
    use crate::table::cut::Cut;
    use std::{
        os::unix::process::ExitStatusExt,
        process::{Command, Stdio},
    };
    for cut in [
        Cut::TallySupplyRetired,
        Cut::FixedWindowMarkerRemoved,
        Cut::TallyCheckpointConfirmed,
        Cut::TallySupplySqlRemoved,
        Cut::TallySupplyCleaned,
    ] {
        let info = std::env::temp_dir().join(format!(
            "tally-cleanup-info-{}-{}",
            std::process::id(),
            cut.name()
        ));
        let status=Command::new(std::env::current_exe().unwrap()).args(["--exact",
            "table::member::frost_session::tests::tally_members::tally_maintenance_async_cleanup_crash_child","--nocapture"])
            .env("TALLY_CLEANUP_INFO",&info).env("TALLY_CLEANUP_POINT",cut.name()).stdout(Stdio::null()).stderr(Stdio::null()).status().unwrap();
        assert_eq!(
            status.signal(),
            Some(if cut == Cut::FixedWindowMarkerRemoved {
                6
            } else {
                9
            }),
            "cut {cut:?}"
        );
        let data: Value = serde_json::from_slice(&std::fs::read(&info).unwrap()).unwrap();
        let root = std::path::PathBuf::from(data["roots"][1].as_str().unwrap());
        let layout = StoreLayout::beside(&root, "member");
        let header: [u8; 32] = serde_json::from_value(data["header"].clone()).unwrap();
        let allocation: [u8; 16] = serde_json::from_value(data["allocation"].clone()).unwrap();
        let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
        let marker = crate::table::nonce_marker::TestFileMarker::new(root.join("cleanup-host"));
        let policy = ledger.tally_policy().unwrap().unwrap();
        let owner = crate::table::tally_supply::Owner::new(&mut OsEntropy).unwrap();
        if cut == Cut::TallySupplyRetired {
            assert!(ledger.tally_supply().unwrap().windows[&header].retired);
            let key = crate::table::nonce_marker::MarkerKey {
                history: crate::motion::nonce_window::digest(
                    b"consumption-marker",
                    &ledger.history_identity(),
                ),
                stream: allocation,
            };
            assert_eq!(
                crate::table::nonce_marker::NonceMarker::read(&marker, key).unwrap(),
                Some(0),
                "tombstone precedes marker changes"
            );
        }
        if ledger.tally_supply().unwrap().windows.contains_key(&header) {
            owner.retire(&mut ledger, &marker, header).unwrap();
        }
        let scope = (policy.id().unwrap(), policy.roster[1].0);
        let slot = ledger.tally_checkpoint_slot(scope).unwrap();
        if slot.confirmed.as_ref().is_none_or(|h| {
            h.checkpoint()
                .unwrap()
                .windows
                .iter()
                .any(|w| w.header == header)
        }) {
            // Storage-ordering fixture: provide a fresh authenticated confirmed
            // omission. The live network barrier is tested separately.
            let checkpoint = owner
                .next_checkpoint(
                    &ledger,
                    &policy,
                    1,
                    &[],
                    (NOW + 1000) as u32,
                    &mut OsEntropy,
                )
                .unwrap();
            let seal = crate::table::member::SealKey::from_secret(
                SecretKey::from_slice(&scalar(12)).unwrap(),
            );
            let publisher = crate::crypto::stream::PublisherKey::derive(
                &SecretKey::from_slice(&scalar(12)).unwrap(),
                &[5; 32],
                &policy.wallet,
            )
            .unwrap();
            let stream = StreamKey::derive(Plane::Table, &[6; 32], &policy.wallet).unwrap();
            let minted = crate::envelope::tally::build_original(
                &stream,
                &policy,
                1,
                &seal,
                &publisher,
                &checkpoint,
                &mut OsEntropy,
            )
            .unwrap();
            let original = crate::envelope::tally::open_original(
                &minted.event,
                &stream,
                &policy,
                1,
                publisher.public(),
                crate::socket::event::Window {
                    table_created: 1,
                    backdate_margin: 0,
                    now: NOW + 1000,
                },
            )
            .unwrap();
            ledger.prepare_tally_checkpoint(&original).unwrap();
            ledger
                .record_tally_confirmation(scope, original.id())
                .unwrap();
        }
        while owner
            .cleanup_retired(&mut ledger, &marker, &policy, 1)
            .unwrap()
            > 0
        {}
        assert!(!ledger.tally_supply().unwrap().windows.contains_key(&header));
        assert!(!ledger
            .nonce_windows()
            .unwrap()
            .windows
            .contains_key(&allocation));
        assert!(ledger.fixed_own_offer(allocation).unwrap().is_none());
        assert!(!ledger.fixed_offer_is_owed(allocation).unwrap());
        assert_eq!(
            ledger.nonce_windows().unwrap().last_generation,
            data["generation"].as_u64().unwrap()
        );
        assert!(!ledger
            .tally_checkpoint_slot(scope)
            .unwrap()
            .confirmed
            .unwrap()
            .checkpoint()
            .unwrap()
            .windows
            .iter()
            .any(|w| w.header == header));
        assert!(ledger.checkpoint_journal_for_test().unwrap());
        drop(ledger);
        let ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
        assert!(!ledger.tally_supply().unwrap().windows.contains_key(&header));
        drop(ledger);
        for root in data["roots"].as_array().unwrap() {
            std::fs::remove_dir_all(root.as_str().unwrap()).unwrap();
        }
        std::fs::remove_file(info).unwrap();
    }
}

#[test]
fn tally_member_frost_refill_overlaps_old_supply_without_losing_maximum_capacity() {
    let (mut members, _, wallet, _) = setup_threshold(3);
    let history = Arc::new(Mutex::new(History::default()));
    attach(&mut members, &history);
    let mut now = NOW;
    let mut old = BTreeSet::new();
    // Replenishment now visits every proposer before deeper reserves. Budget
    // the same bounded work per proposer; chain heights and all capacity/
    // old-window assertions below stay unchanged.
    let proposers = members.len() - 1;
    for _ in 0..65 * proposers {
        now += 1;
        history.lock().unwrap().time.store(now, Ordering::Relaxed);
        sample(&mut members[1], 150);
        members[1].drive_test_complete(&wallet, &At, now).unwrap();
        old = members[1]
            .ledger
            .tally_supply()
            .unwrap()
            .windows
            .into_iter()
            .filter(|(_, w)| {
                w.activated.is_some() && !w.retired && w.decoded().unwrap().header.proposer == 0
            })
            .map(|(id, _)| id)
            .collect();
        if old.len() == 3 {
            break;
        }
    }
    assert_eq!(old.len(), 3);
    let policy = members[0].ledger.tally_policy().unwrap().unwrap();
    let mut ready = false;
    for _ in 0..100 * proposers {
        now += 1;
        history.lock().unwrap().time.store(now, Ordering::Relaxed);
        sample(&mut members[1], 582);
        members[1].drive_test_complete(&wallet, &At, now).unwrap();
        sample(&mut members[0], 582);
        members[0].drive_test_complete(&wallet, &At, now).unwrap();
        // Refresh includes creation blocks learned during this intake turn.
        sample(&mut members[0], 582);
        let view = members[0].tally.as_ref().unwrap().view.as_ref().unwrap();
        let candidates = members[0]
            .ledger
            .tally_peer_candidates(&policy, &members[0].stream, 0, view)
            .unwrap();
        let fresh = candidates
            .iter()
            .filter(|(owner, o, _)| *owner == 1 && o.header.created_height == 582)
            .map(|(_, _, mask)| mask.count_ones())
            .sum::<u32>();
        if fresh >= 96 {
            ready = true;
            break;
        }
    }
    assert!(
        ready,
        "FROST replacement never reached its 96-pair target before old expiry"
    );
    let supply = members[1].ledger.tally_supply().unwrap();
    let marker = crate::table::nonce_marker::installed().unwrap();
    for id in old {
        let window = &supply.windows[&id];
        let offer = window.decoded().unwrap();
        assert!(!window.retired);
        assert_eq!(offer.header.expires_height, 726);
        assert_eq!(
            crate::table::nonce_windows::available_mask(
                &members[1].ledger,
                marker.as_ref(),
                window.allocation
            )
            .unwrap(),
            u32::MAX
        );
    }
}

#[test]
fn tally_member_dependency_handoff_survives_lost_proposal_and_requires_each_receipt() {
    dependency_handoff_without_nonce_domain(false);
}

#[test]
fn tally_member_dependency_handoff_survives_lost_proposal_and_requires_each_receipt_musig2() {
    dependency_handoff_without_nonce_domain(true);
}

fn dependency_handoff_without_nonce_domain(musig: bool) {
    use crate::store::signing_delivery::Phase;
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let mut f =
        approval_fixture_from_setup(setup_profile(3, if musig { 3 } else { 5 }, musig), None);
    let checked = f.members[1]
        .fixed_held_session(&f.wallet, &f.txid)
        .unwrap()
        .unwrap();
    let groups = checked
        .manifest()
        .groups
        .iter()
        .filter(|g| g.mask & 2 != 0)
        .map(|g| g.mask)
        .collect::<Vec<_>>();
    let act = checked.plan(1, &groups).unwrap().id().unwrap();
    let events = f
        .history
        .lock()
        .unwrap()
        .events
        .values()
        .cloned()
        .collect::<Vec<_>>();
    let mut hidden = Vec::new();
    for event in events {
        if !event["tags"].as_array().unwrap().is_empty() {
            continue;
        }
        let opened = crate::envelope::open::open_wrap(
            &f.members[1].stream,
            &f.members[1].identity.wallet_id,
            event["content"].as_str().unwrap(),
        )
        .unwrap();
        if let Payload::FixedSigning {
            unsigned_txid,
            body,
            ..
        } = opened.payload
        {
            if unsigned_txid == f.txid && body.starts_with(&[1, 2]) {
                hidden.push(event["id"].as_str().unwrap().to_owned());
            }
        }
    }
    assert!(!hidden.is_empty());
    f.history.lock().unwrap().hidden.extend(hidden);
    let review = f.members[1].review_motion(&f.wallet, &f.txid).unwrap();
    f.members[1]
        .commit_approval(&f.wallet, &Chain, &review, f.now)
        .unwrap();
    drain_storage(&mut f.members[1]).unwrap();
    drain_public_approval(&mut f.members[1], &review, &checked, &groups, f.now).unwrap();
    let bundle = f.members[1]
        .ledger
        .tally_dependencies(act)
        .unwrap()
        .unwrap();
    assert!(f.members[1].ledger.tally_dependency_ready(act).unwrap());
    f.history.lock().unwrap().blocked.extend(
        bundle
            .items()
            .iter()
            .map(|i| crate::socket::event::lower_hex(&i.id)),
    );
    for _ in 0..35 {
        f.now += 1;
        tick(
            &mut f.members[1],
            &f.wallet,
            &f.history,
            Some(f.txid),
            f.now,
        );
    }
    assert!(f.members[1]
        .ledger
        .fixed_act(act)
        .unwrap()
        .released
        .is_some());
    let sent = capture.entries();
    let delivery = f.members[1]
        .payment_delivery(&f.txid, f.now)
        .unwrap()
        .unwrap();
    assert_eq!(
        delivery.phase,
        crate::table::member::PaymentDeliveryPhase::Sharing
    );
    assert!(
        delivery.required_messages >= 2
            && delivery.handed_off_messages < delivery.required_messages
    );
    assert!(f.members[1].ledger.checkpoint_journal_for_test().unwrap());
    // Restart with only protected public dependencies, not optional peer intake
    // or the secret material that created this signer's nonce domain.
    let domains = f.members[1].ledger.fixed_test_journal().nonce_domains;
    for domain in domains.domains.values() {
        std::fs::remove_file(
            f.layouts[1]
                .signing
                .join("objects")
                .join(crate::socket::event::lower_hex(&domain.sealed.digest)),
        )
        .unwrap();
    }
    f.members[1].frost_share = None;
    f.members[1]
        .ledger
        .connection()
        .execute(
            "DELETE FROM fixed_inbox_slots WHERE txid=?1 AND kind IN (1,2)",
            [f.txid.to_byte_array().as_slice()],
        )
        .unwrap();
    for item in bundle.items() {
        let sql = f.members[1].ledger.connection();
        sql.execute("DELETE FROM outbox WHERE event_id=?1", [item.id.as_slice()])
            .unwrap();
        sql.execute(
            "DELETE FROM musig2_delivery WHERE event=?1",
            [item.id.as_slice()],
        )
        .unwrap();
        sql.execute(
            "DELETE FROM local_delivery_consumption WHERE event_id=?1",
            [item.id.as_slice()],
        )
        .unwrap();
        sql.execute(
            "DELETE FROM tally_delivery_receipts WHERE event=?1",
            [item.id.as_slice()],
        )
        .unwrap();
        for table in [
            "maintenance_relay_gates",
            "maintenance_generations",
            "proposal_comments",
        ] {
            sql.execute(
                &format!("DELETE FROM {table} WHERE logical_id=?1"),
                [item.logical.as_slice()],
            )
            .unwrap();
        }
        sql.execute(
            "DELETE FROM retained_artifacts WHERE logical_id=?1",
            [item.logical.as_slice()],
        )
        .unwrap();
    }
    restart(&mut f.members[1], &f.layouts[1], "tally-dependency-reopen");
    f.members[1].tally = f.members[1]
        .ledger
        .tally_policy()
        .unwrap()
        .map(crate::table::member::tally::State::new);
    f.members[1].set_transport_authority(Authority::adopted());
    let member = &mut f.members[1];
    member.courier = Member::courier_for(
        Plane::Table,
        &member.identity,
        member.table_root,
        member.publisher.public(),
        member.publishers.clone(),
        &member.relays,
        &member.ledger,
        f.now,
    )
    .unwrap()
    .1;
    assert!(f.members[1].ledger.tally_dependency_ready(act).unwrap());
    assert_eq!(
        f.members[1]
            .ledger
            .tally_dependencies(act)
            .unwrap()
            .unwrap()
            .encode()
            .unwrap(),
        bundle.encode().unwrap()
    );
    f.history.lock().unwrap().blocked.clear();
    let mut handed = false;
    let mut original_read = None;
    for _ in 0..90 {
        f.now += 1;
        tick(
            &mut f.members[1],
            &f.wallet,
            &f.history,
            Some(f.txid),
            f.now,
        );
        let episode = f.members[1]
            .ledger
            .signing_delivery_episode(&f.txid)
            .unwrap()
            .unwrap();
        if matches!(episode.phase, Phase::Reading { .. }) {
            if let Some(original) = &original_read {
                assert_eq!(
                    &episode, original,
                    "public recovery replaced its original read"
                );
            } else {
                original_read = Some(episode.clone());
            }
        }
        let d = f.members[1]
            .payment_delivery(&f.txid, f.now)
            .unwrap()
            .unwrap();
        if d.phase == crate::table::member::PaymentDeliveryPhase::Checked {
            let original = original_read
                .as_ref()
                .expect("actual original read before Checked");
            let Phase::Reading {
                observation,
                outbound,
                until,
                ..
            } = original.phase
            else {
                unreachable!()
            };
            assert_eq!(episode.generation, original.generation);
            assert_eq!(episode.started, original.started);
            assert_eq!(episode.expires, original.expires);
            assert!(f.now < until);
            assert!(
                matches!(episode.phase, Phase::Checked { observation: current, outbound: current_outbound, .. }
                if current == observation && current_outbound == outbound)
            );
            assert_eq!(d.required_messages, d.handed_off_messages);
            handed = true;
            break;
        }
    }
    assert!(
        handed,
        "complete dependency set was not handed off: delivery={:?}, owed={:?}, episode={:?}",
        f.members[1].payment_delivery(&f.txid, f.now).unwrap(),
        f.members[1]
            .ledger
            .owed()
            .unwrap()
            .iter()
            .filter(|r| r.txid == Some(f.txid))
            .map(|r| (r.event_id, r.relay_ok_mask))
            .collect::<Vec<_>>(),
        f.members[1]
            .ledger
            .signing_delivery_episode(&f.txid)
            .unwrap()
    );
    // The previous successful lookup cannot stand in for the current
    // protected dependency file, even when its reference and SQL receipts
    // are unchanged. Restoring the exact file recovers the public result.
    let reference = f.members[1]
        .ledger
        .fixed_act(act)
        .unwrap()
        .dependencies
        .unwrap();
    let path = f.layouts[1]
        .signing
        .join("objects")
        .join(crate::socket::event::lower_hex(&reference.digest));
    let held = f.layouts[1].database.with_extension("dependency-control");
    let before = f.members[1]
        .payment_delivery(&f.txid, f.now)
        .unwrap()
        .unwrap();
    let bytes = std::fs::read(&path).unwrap();
    let mut damaged = bytes.clone();
    *damaged.last_mut().unwrap() ^= 1;
    std::fs::write(&path, damaged).unwrap();
    let unavailable = || {
        let d = f.members[1]
            .payment_delivery(&f.txid, f.now)
            .unwrap()
            .unwrap();
        assert_eq!(
            d.phase,
            crate::table::member::PaymentDeliveryPhase::Unavailable
        );
        assert_eq!(
            (d.handed_off_messages, d.minimum_acknowledged_relays),
            (0, 0)
        );
    };
    unavailable();
    std::fs::rename(&path, &held).unwrap();
    unavailable();
    std::fs::rename(&held, &path).unwrap();
    std::fs::write(&path, bytes).unwrap();
    let restored = f.members[1]
        .payment_delivery(&f.txid, f.now)
        .unwrap()
        .unwrap();
    assert_eq!(restored, before);
    assert_eq!(capture.entries(), sent, "delivery repair reentered signing");
    // Public delivery priority ends with its original read. A later ordinary
    // turn must still surface the missing private object; never swallow that
    // storage error or silently create a replacement nonce domain.
    let mut refused_refill = false;
    for _ in 0..80 {
        f.now += 1;
        f.history
            .lock()
            .unwrap()
            .time
            .store(f.now, Ordering::Relaxed);
        sample(&mut f.members[1], 150);
        f.members[1].ledger.musig2_chain_checked(f.txid, true);
        match f.members[1].drive_test_complete(&f.wallet, &At, f.now) {
            Err(DriveError::Ledger(LedgerError::Io)) => {
                refused_refill = true;
                break;
            }
            Ok(_) => {}
            Err(error) => panic!("unexpected post-handoff refusal: {error:?}"),
        }
    }
    assert!(
        refused_refill,
        "missing nonce domain must still refuse later refill"
    );
    assert_eq!(
        capture.entries(),
        sent,
        "failed refill entered private signing"
    );
    // The proposer and first signer remain offline. The last signer receives
    // the proposal from the first signer's forward, retaining original author 0.
    for _ in 0..80 {
        f.now += 1;
        tick(
            &mut f.members[2],
            &f.wallet,
            &f.history,
            Some(f.txid),
            f.now,
        );
        if f.members[2].ledger.motion(&f.txid).unwrap().is_some() {
            let checked = f.members[2]
                .fixed_held_session(&f.wallet, &f.txid)
                .unwrap()
                .unwrap();
            if !f.members[2]
                .ledger
                .fixed_session_approvals(&f.txid, checked.id())
                .unwrap()
                .is_empty()
            {
                break;
            }
        }
    }
    let later = f.members[2].review_motion(&f.wallet, &f.txid).unwrap();
    f.members[2]
        .commit_approval(&f.wallet, &Chain, &later, f.now)
        .unwrap();
    drain_storage(&mut f.members[2]).unwrap();
    let later_checked = f.members[2]
        .fixed_held_session(&f.wallet, &f.txid)
        .unwrap()
        .unwrap();
    let later_groups = later_checked
        .manifest()
        .groups
        .iter()
        .filter(|g| g.mask & (1 << 2) != 0)
        .map(|g| g.mask)
        .collect::<Vec<_>>();
    drain_public_approval(
        &mut f.members[2],
        &later,
        &later_checked,
        &later_groups,
        f.now,
    )
    .unwrap();
    let journal = f.members[2].ledger.fixed_test_journal();
    let later_act = journal
        .fixed_acts
        .acts
        .values()
        .find(|a| a.plan.author == 2)
        .unwrap();
    let later_bundle = f.members[2]
        .ledger
        .tally_dependencies(later_act.plan.id().unwrap())
        .unwrap()
        .unwrap();
    assert!(
        later_bundle.items().iter().any(|item| {
            crate::envelope::open::open_seal(
                &f.members[2].stream,
                &f.members[2].identity.wallet_id,
                &item.seal,
            )
            .unwrap()
            .author
                == f.members[1].seal.public()
        }),
        "an earlier verified approval must be retained before this signer enters privately"
    );
    for _ in 0..100 {
        f.now += 1;
        tick(
            &mut f.members[2],
            &f.wallet,
            &f.history,
            Some(f.txid),
            f.now,
        );
        if f.members[2]
            .ledger
            .fixed_payment(&f.txid)
            .unwrap()
            .is_some_and(|p| p.completion.is_some())
        {
            break;
        }
    }
    assert!(f.members[2]
        .ledger
        .fixed_payment(&f.txid)
        .unwrap()
        .is_some_and(|p| p.completion.is_some()));
    let stored = f.members[2].ledger.motion(&f.txid).unwrap().unwrap();
    f.members[2]
        .fixed_context(&f.wallet, &stored.psbt, 0)
        .unwrap()
        .verify_completion(&bitcoin::Psbt::deserialize(&stored.psbt).unwrap())
        .unwrap();
    let calls = capture.entries();
    assert_eq!(
        calls.iter().copied().collect::<BTreeSet<_>>().len(),
        calls.len()
    );
}

#[test]
fn tally_member_dependency_capacity_refusal_precedes_nonce_reservation() {
    let mut f = approval_fixture();
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let checked = f.members[1]
        .fixed_held_session(&f.wallet, &f.txid)
        .unwrap()
        .unwrap();
    let groups = checked
        .manifest()
        .groups
        .iter()
        .filter(|g| g.mask & 2 != 0)
        .map(|g| g.mask)
        .collect::<Vec<_>>();
    let id = checked.plan(1, &groups).unwrap().id().unwrap();
    let before = f.members[1].ledger.nonce_windows().unwrap();
    f.members[1]
        .ledger
        .reserve_local_execution_sql(&f.txid, crate::table::tally_delivery::scope(id), 1)
        .unwrap();
    let review = f.members[1].review_motion(&f.wallet, &f.txid).unwrap();
    f.members[1]
        .commit_approval(&f.wallet, &Chain, &review, f.now)
        .unwrap();
    // Consent, prepared objects, and delivery reservation are distinct owned
    // stages. The capacity error is delivered by that original completion.
    let mut refused = false;
    // Public verification now yields; the capacity refusal still belongs to
    // the original delivery append, with no private reservation before it.
    for _ in 0..4096 {
        match drain_storage(&mut f.members[1]) {
            Err(SpendError::Store(LedgerError::Capacity)) => {
                refused = true;
                break;
            }
            result => result.unwrap(),
        }
        assert!(f.members[1]
            .tally_prepare_approval(&review, &checked, &groups, f.now)
            .unwrap()
            .is_none());
    }
    assert!(
        refused,
        "delivery budget refused before any nonce reservation"
    );
    assert!(f.members[1].ledger.fixed_act(id).unwrap().tally.is_none());
    assert_eq!(f.members[1].ledger.nonce_windows().unwrap(), before);
    assert!(capture.entries().is_empty());
    let bundle = f.members[1].ledger.tally_dependencies(id).unwrap().unwrap();
    let mut encoded = bundle.encode().unwrap();
    encoded[38] ^= 1; // exact event identity in the persisted closure
    let changed = crate::table::tally_delivery::Bundle::decode(&encoded).unwrap();
    assert!(changed
        .verify(
            &checked,
            1,
            &f.members[1].stream,
            f.members[1].publisher.public()
        )
        .is_err());
    assert!(f.members[1]
        .ledger
        .save_tally_dependencies(&changed)
        .is_err());
    assert!(capture.entries().is_empty());
}






#[test]
fn tally_required_agreement_without_selected_engine_cannot_prime_legacy_supply() {
    let (mut members, _, _, _) = setup_mode(true);
    let member = &mut members[1];
    // Project the agreed choice at the point before its local mode selection
    // becomes durable. Other fixture wallet facts are unchanged.
    member
        .formed_configuration
        .set(crate::table::negotiation::Configuration {
            setup: [9; 32],
            choice: crate::table::negotiation::Choice::Musig2Tally,
            members: vec![],
            limits: crate::table::negotiation::Limits::CEILINGS,
            recipients: vec![0, 1, 2, 3, 4],
            behaviors: vec![0],
        })
        .unwrap();
    assert!(member.tally.is_none());
    assert!(matches!(member.fixed_scheme(), Err(SpendError::Signing)));
    assert!(matches!(
        member.fixed_publish_window(0, NOW),
        Err(SpendError::Signing)
    ));
    assert!(
        !member
            .ledger
            .nonce_windows()
            .unwrap()
            .allocation_initialized
    );
    assert!(member.ledger.owed_nonce_windows().unwrap().is_empty());
}

#[test]
fn tally_selected_backend_does_not_depend_on_a_temporarily_borrowed_runtime() {
    let (mut members, _, _, _) = setup_mode(true);
    let history = Arc::new(Mutex::new(History::default()));
    attach(&mut members, &history);
    let member = &mut members[1];
    member
        .formed_configuration
        .set(crate::table::negotiation::Configuration {
            setup: [9; 32],
            choice: crate::table::negotiation::Choice::Musig2Tally,
            members: vec![],
            limits: crate::table::negotiation::Limits::CEILINGS,
            recipients: vec![0, 1, 2, 3, 4],
            behaviors: vec![0],
        })
        .unwrap();
    let state = member.tally.take();
    assert_eq!(
        member.fixed_scheme().unwrap(),
        crate::motion::nonce_window::Scheme::Musig2
    );
    assert!(matches!(
        member.fixed_publish_window(0, NOW),
        Err(SpendError::Signing)
    ));
    assert!(
        !member
            .ledger
            .nonce_windows()
            .unwrap()
            .allocation_initialized
    );
    member.tally = state;
}

#[test]
fn reopened_frost_supply_requeues_its_saved_original_without_spending_custody() {
    let marker = Arc::new(crate::table::nonce_marker::MemoryMarker::default());
    crate::table::nonce_marker::install_for_this_thread(marker.clone());
    let (mut members, layouts, wallet, _) = setup_quorum(2, 2);
    let history = Arc::new(Mutex::new(History::default()));
    attach(&mut members, &history);
    let sender = &mut members[1];
    let mut now = NOW;
    let mut originals = BTreeMap::new();
    for _ in 0..300 {
        now += 1;
        tick(sender, &wallet, &history, None, now);
        for window in sender.ledger.tally_supply().unwrap().windows.values() {
            if window.activated.is_none() || window.retired {
                continue;
            }
            if let Some(original) = sender.ledger.fixed_own_offer(window.allocation).unwrap() {
                if !sender
                    .ledger
                    .fixed_offer_is_owed(window.allocation)
                    .unwrap()
                {
                    originals.insert(window.allocation, original);
                }
            }
        }
        if originals.len() == 3 {
            break;
        }
    }
    // This policy maintains 96 positions per proposer. A missing signer must
    // never satisfy a new allocation; this visit only has saved offers to repeat.
    assert_eq!(originals.len(), 3);
    let windows = sender.ledger.nonce_windows().unwrap();
    restart(sender, &layouts[1], "retained-supply");
    sender.tally = sender
        .ledger
        .tally_policy()
        .unwrap()
        .map(crate::table::member::tally::State::new);
    sender.set_transport_authority(Authority::adopted());
    sender.frost_share = None;
    now += crate::table::republication::LIFETIME + 1;
    let mut requeued = None;
    for _ in 0..80 {
        history.lock().unwrap().time.store(now, Ordering::Relaxed);
        sample(sender, 150);
        sender.prime_test_supply(now).unwrap();
        requeued = originals
            .keys()
            .copied()
            .find(|id| sender.ledger.fixed_offer_is_owed(*id).unwrap());
        if requeued.is_some() {
            break;
        }
        now += 1;
    }
    let allocation = requeued.expect("a saved offer was queued again");
    assert_eq!(
        sender.ledger.fixed_own_offer(allocation).unwrap().as_ref(),
        originals.get(&allocation)
    );
    assert_eq!(sender.ledger.nonce_windows().unwrap(), windows);
    marker.set_unavailable(true);
    assert!(!sender.tally_offer_send_allowed(allocation).unwrap());
    assert_eq!(sender.ledger.nonce_windows().unwrap(), windows);
    crate::table::nonce_marker::clear_for_this_thread();
}

#[test]
fn first_supply_handoff_tracks_offer_and_checkpoint_independently() {
    use rusqlite::OptionalExtension;
    let routes = (1..=3)
        .map(|n| format!("ws://127.0.0.1:{n}/"))
        .collect::<Vec<_>>();
    for first_is_offer in [false, true] {
        let (mut members, _, wallet, _) =
            setup_profile_with_relays(2, 2, first_is_offer, routes.clone());
        let history = Arc::new(Mutex::new(History::default()));
        attach(&mut members, &history);
        let (peer, owner) = members.split_at_mut(1);
        let (peer, owner) = (&mut peer[0], &mut owner[0]);
        owner.activate_signing_delivery(NOW).unwrap();
        let mut now = NOW;
        let mut pair = None;
        for _ in 0..120 {
            now += 1;
            history.lock().unwrap().time.store(now, Ordering::Relaxed);
            sample(owner, 150);
            owner.prime_test_supply(now).unwrap();
            pair = owner.ledger.connection().query_row(
                "SELECT a.offer_event,o.event_json,a.head_event,h.event_json FROM tally_supply_announcements a
                 JOIN outbox o ON o.event_id=a.offer_event JOIN outbox h ON h.event_id=a.head_event",
                [], |row| Ok(((row.get::<_,[u8;32]>(0)?,row.get::<_,Vec<u8>>(1)?),
                              (row.get::<_,[u8;32]>(2)?,row.get::<_,Vec<u8>>(3)?))),
            ).optional().unwrap();
            if pair.is_some() {
                break;
            }
        }
        let (offer, head) = pair.expect("owner retained both signed wraps");
        assert_ne!(offer.0, head.0);
        let bodies = if first_is_offer {
            [offer, head]
        } else {
            [head, offer]
        };
        for (i, (id, bytes)) in bodies.iter().enumerate() {
            history.lock().unwrap().events.insert(
                crate::socket::event::lower_hex(id),
                serde_json::from_slice(bytes).unwrap(),
            );
            let mask = [0b011, 0b110][i];
            owner
                .ledger
                .commit_inbound(crate::store::orderings::CommitBatch {
                    acknowledged: &[(*id, mask)],
                    ..Default::default()
                })
                .unwrap();
            owner.progress_signing_activation(now).unwrap();
            for _ in 0..80 {
                now += 1;
                tick(peer, &wallet, &history, None, now);
                if peer.ledger.seen(id).unwrap() {
                    break;
                }
            }
            assert!(peer.ledger.seen(id).unwrap());
            let offered = fixture_peer_candidates(peer)
                .unwrap()
                .iter()
                .filter(|(seat, _, _)| *seat == 1)
                .map(|(_, _, available)| available.count_ones())
                .sum::<u32>();
            let closed = owner
                .ledger
                .signing_delivery_activation()
                .unwrap()
                .unwrap()
                .closed;
            eprintln!("Supply handoff: first_offer={first_is_offer} deliveries={} available={offered} closed={closed}",i+1);
            assert_eq!(closed, i == 1);
            assert_eq!(offered, if i == 1 { 32 } else { 0 });
        }
    }
}

#[test]
fn app_activation_hands_off_initial_tally_supply_to_every_proposer() {
    for (threshold, seats, musig) in [(2, 2, true), (2, 3, false), (3, 5, false)] {
        let (mut members, layouts, wallet, _) = setup_profile(threshold, seats, musig);
        let history = Arc::new(Mutex::new(History::default()));
        attach(&mut members, &history);
        let owner = 1;
        let sender = &mut members[owner];
        sender.activate_signing_delivery(NOW).unwrap();
        let activation = sender
            .ledger
            .signing_delivery_activation()
            .unwrap()
            .unwrap();
        let target = if seats == 5 { 96 } else { 32 };
        let mut now = NOW;
        for turn in 0..600 {
            now = NOW + turn / 4;
            tick(sender, &wallet, &history, None, now);
            if sender
                .ledger
                .signing_delivery_activation()
                .unwrap()
                .unwrap()
                .closed
            {
                break;
            }
        }
        assert!(now < activation.expires);
        assert!(
            sender
                .ledger
                .signing_delivery_activation()
                .unwrap()
                .unwrap()
                .closed
        );
        assert!(sender.signing_delivery_deadline(now).unwrap().is_none());
        let windows = sender.ledger.nonce_windows().unwrap();
        let mut shared = BTreeMap::new();
        let routes = crate::socket::outbox::route_mask(sender.relays.len());
        let handed_off = sender
            .ledger
            .handed_off_offer_windows(&sender.relay_list_hash, routes)
            .unwrap();
        for (id, window) in &windows.windows {
            assert_eq!(window.used(), 0);
            assert!(handed_off.contains(id));
            *shared.entry(window.descriptor.scope.proposer).or_insert(0) +=
                u32::from(window.descriptor.count);
        }
        assert_eq!(shared.len(), seats - 1);
        for (proposer, peer) in members
            .iter_mut()
            .enumerate()
            .filter(|(seat, _)| *seat != owner)
        {
            assert_eq!(shared.get(&(proposer as u8)), Some(&target));
            let mut available = 0;
            for turn in 0..140 {
                now += u64::from(turn % 4 == 0);
                tick(peer, &wallet, &history, None, now);
                sample(peer, 150);
                let policy = peer.ledger.tally_policy().unwrap().unwrap();
                let view = peer.tally.as_ref().unwrap().view.as_ref().unwrap();
                available = peer
                    .ledger
                    .tally_peer_candidates(&policy, &peer.stream, proposer as u8, view)
                    .unwrap()
                    .iter()
                    .filter(|(seat, _, _)| usize::from(*seat) == owner)
                    .map(|(_, _, mask)| mask.count_ones())
                    .sum::<u32>();
                if available == target {
                    break;
                }
            }
            assert_eq!(
                available, target,
                "seat {proposer} did not receive the original device's supply"
            );
        }
        drop(members);
        for layout in layouts {
            std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
        }
    }
}

#[test]
fn tally_frost_cold_supply_serves_each_proposer_before_topping_up_the_first() {
    let (mut members, layouts, wallet, _) = setup_threshold(3);
    let history = Arc::new(Mutex::new(History::default()));
    attach(&mut members, &history);
    let mut now = NOW;
    let owner = 2;
    let mut complete = false;
    for _ in 0..120 {
        now += 1;
        tick(&mut members[owner], &wallet, &history, None, now);
        let supply = members[owner].ledger.tally_supply().unwrap();
        let mut per_proposer = BTreeMap::new();
        for window in supply
            .windows
            .values()
            .filter(|w| w.activated.is_some() && !w.retired)
        {
            *per_proposer
                .entry(window.decoded().unwrap().header.proposer)
                .or_insert(0) += 1;
        }
        assert!(per_proposer.values().all(|n| *n == 1),
            "one proposer received a second window while other proposers had none: {per_proposer:?}");
        if per_proposer.len() == members.len() - 1 {
            complete = true;
            break;
        }
    }
    assert!(
        complete,
        "initial supply did not cover every other proposer"
    );
    drop(members);
    for layout in layouts {
        std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
    }
}

#[test]
fn tally_frost_threshold_plan_does_not_wait_for_an_unselected_silent_owner() {
    let (mut members, layouts, wallet, psbt) = setup_threshold(3);
    let history = Arc::new(Mutex::new(History::default()));
    attach(&mut members, &history);
    let mut now = NOW;
    let mut supplied = false;
    for _ in 0..100 {
        now += 1;
        for member in &mut members {
            tick(member, &wallet, &history, None, now);
        }
        sample(&mut members[0], 150);
        let p = members[0].ledger.tally_policy().unwrap().unwrap();
        let s = members[0].tally.as_ref().unwrap();
        let candidates = members[0]
            .ledger
            .tally_peer_candidates(&p, &members[0].stream, 0, s.view.as_ref().unwrap())
            .unwrap();
        if candidates
            .iter()
            .map(|v| v.0)
            .collect::<BTreeSet<_>>()
            .len()
            == 4
        {
            supplied = true;
            break;
        }
    }
    assert!(supplied);
    history.lock().unwrap().silent_owner = Some(crate::socket::event::lower_hex(
        &members[4].publisher.public().serialize(),
    ));
    let review = members[0]
        .review_payment_at(
            &wallet,
            &psbt.serialize(),
            "Threshold with silent unused member",
            now,
        )
        .unwrap();
    let txid = review.txid();
    assert_eq!(
        members[0].commit_approval(&wallet, &Chain, &review, now),
        Err(SpendError::SigningDataNotReady(
            crate::table::member::TallyProposalReadiness::Checking
        ))
    );
    assert!(members[0]
        .ledger
        .exact_authorization(&txid)
        .unwrap()
        .is_none());
    assert!(
        members[0]
            .ledger
            .fixed_proposer_for_payment(&txid, 0)
            .unwrap()
            .is_none(),
        "cached offers alone cannot create a plan"
    );
    // Exhaust only the overall discovery budget, not any reader's authority.
    // Individual proofs below are still obtained freshly through real exchanges.
    members[0].tally_test_expire_discovery(txid);
    approve_ready_draft(&mut members[0], &wallet, &history, &review, &mut now);
    for _ in 0..35 {
        now += 1;
        tick(&mut members[0], &wallet, &history, Some(txid), now);
        if members[0]
            .ledger
            .fixed_proposer_for_payment(&txid, 0)
            .unwrap()
            .is_some()
        {
            break;
        }
    }
    let plan = members[0]
        .ledger
        .fixed_proposer_for_payment(&txid, 0)
        .unwrap()
        .expect("fresh healthy threshold should not wait for another owner's read deadline");
    let manifest = crate::motion::sign_protocol::Manifest::decode(
        &members[0].ledger.fixed_read(&plan.plan).unwrap(),
    )
    .unwrap();
    assert!(
        manifest.offers.iter().all(|offer| match offer {
            crate::motion::sign_protocol::ManifestOffer::Tally(offer) => offer.header.owner != 4,
            _ => false,
        }),
        "unread cached supply must not enter the plan"
    );
    drop(members);
    for layout in layouts {
        std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
    }
}

/// Exercise the same observation -> explicit approval boundary as native UI.
fn approve_ready_draft(
    member: &mut Member,
    wallet: &impl WalletView,
    history: &Arc<Mutex<History>>,
    review: &crate::table::member::ReviewedPayment,
    now: &mut u64,
) {
    use crate::table::member::TallyProposalReadiness as R;
    let began = Instant::now();
    for turn in 0..100 {
        let readiness = member
            .tally_proposal_readiness(wallet, &review.txid())
            .unwrap();
        assert!(member
            .ledger
            .exact_authorization(&review.txid())
            .unwrap()
            .is_none());
        assert!(member
            .ledger
            .fixed_proposer_for_payment(&review.txid(), member.identity.my_slot)
            .unwrap()
            .is_none());
        if readiness == Some(R::Ready) {
            // Repeated display snapshots cannot consume current discovery and
            // force an extra round when the human actually approves.
            assert_eq!(
                member
                    .tally_proposal_readiness(wallet, &review.txid())
                    .unwrap(),
                Some(R::Ready)
            );
            // Native command acquisition supplies a new chain observation
            // after UI readiness. This is before any approval; existing peer
            // reads and already admitted work keep their original lifetimes.
            let peer_deadlines = (0..member.identity.members as u8)
                .map(|owner| member.tally_test_peer_refresh_state(owner).0)
                .collect::<Vec<_>>();
            sample(member, 150);
            assert_eq!(
                (0..member.identity.members as u8)
                    .map(|owner| member.tally_test_peer_refresh_state(owner).0)
                    .collect::<Vec<_>>(),
                peer_deadlines
            );
            member
                .commit_approval(wallet, &Chain, review, *now)
                .unwrap();
            assert!(member.storage_pending());
            assert!(member
                .ledger
                .exact_authorization(&review.txid())
                .unwrap()
                .is_none());
            drain_storage(member).unwrap();
            assert!(member
                .ledger
                .exact_authorization(&review.txid())
                .unwrap()
                .is_some());
            return;
        }
        *now += 1;
        tick(member, wallet, history, Some(review.txid()), *now);
        if member.identity.members > 5 && (turn + 1) % 20 == 0 {
            let remaining = (0..member.identity.members as u8)
                .filter(|owner| *owner != member.identity.my_slot)
                .map(|owner| {
                    (
                        owner,
                        member
                            .tally_test_peer_refresh_state(owner)
                            .0
                            .map(|deadline| deadline.remaining().unwrap_or_default().as_millis()),
                    )
                })
                .collect::<Vec<_>>();
            eprintln!("Readiness fixture: turns={} elapsed_ms={} readiness={readiness:?} discovery={:?} remaining_ms={remaining:?}",
                turn + 1, began.elapsed().as_millis(), member.tally_test_discovery_state());
            if readiness == Some(R::CapacityUnavailable) {
                eprintln!(
                    "Readiness capacity: {:?}",
                    member
                        .ledger
                        .measured_resource_usage(member.identity.members as u8)
                        .unwrap()
                );
            }
        }
    }
    panic!("draft did not become ready without saving premature consent");
}

#[test]
fn tally_readiness_unready_draft_never_saves_consent_or_allocates_private_work() {
    use crate::table::member::TallyProposalReadiness as R;
    let (mut members, layouts, wallet, psbt) = setup_mode(false);
    let history = Arc::new(Mutex::new(History::default()));
    attach(&mut members, &history);
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let mut now = NOW;
    let review = members[0]
        .review_payment_at(&wallet, &psbt.serialize(), "unready draft", now)
        .unwrap();
    let txid = review.txid();
    let reviewed_bytes = members[0].ledger.motion(&txid).unwrap().unwrap().psbt;
    let history_before = members[0].ledger.fixed_test_journal().journal_bytes();
    for _ in 0..3 {
        let projection = members[0]
            .tally_payment_status(&wallet, &txid)
            .unwrap()
            .unwrap();
        assert_eq!(projection.draft, Some(R::Checking));
        assert_eq!(
            projection.work,
            crate::table::member::TallyWorkState::Unbound
        );
        assert!(
            !projection.approved
                && !projection.can_approve
                && !projection.can_check_saved_signatures
        );
        assert_eq!(projection.signatures, 0);
    }
    assert_eq!(
        members[0].ledger.fixed_test_journal().journal_bytes(),
        history_before
    );
    assert_eq!(
        members[0].tally_approval_preflight(&wallet, &review),
        Err(SpendError::SigningDataNotReady(R::Checking))
    );

    assert_eq!(
        members[0].commit_approval(&wallet, &Chain, &review, now),
        Err(SpendError::SigningDataNotReady(R::Checking))
    );
    for _ in 0..30 {
        now += 1;
        // Other members never publish any supply. A fresh empty read is not
        // permission to save approval and quietly wait for a different plan.
        tick(&mut members[0], &wallet, &history, Some(txid), now);
        let state = members[0]
            .tally_proposal_readiness(&wallet, &txid)
            .unwrap()
            .unwrap();
        assert!(matches!(state, R::Checking | R::InsufficientSupply));
        assert!(matches!(
            members[0].commit_approval(&wallet, &Chain, &review, now),
            Err(SpendError::SigningDataNotReady(_))
        ));
    }
    assert!(members[0]
        .ledger
        .exact_authorization(&txid)
        .unwrap()
        .is_none());
    assert!(members[0].ledger.fixed_payment(&txid).unwrap().is_none());
    assert!(members[0]
        .ledger
        .fixed_proposer_for_payment(&txid, 0)
        .unwrap()
        .is_none());
    assert!(capture.entries().is_empty());
    restart(&mut members[0], &layouts[0], "tally-unapproved-readiness");
    members[0].tally = members[0]
        .ledger
        .tally_policy()
        .unwrap()
        .map(crate::table::member::tally::State::new);
    members[0].set_transport_authority(Authority::adopted());
    assert!(members[0]
        .ledger
        .exact_authorization(&txid)
        .unwrap()
        .is_none());
    assert!(members[0].ledger.fixed_payment(&txid).unwrap().is_none());
    assert!(matches!(
        members[0].commit_approval(&wallet, &Chain, &review, now),
        Err(SpendError::SigningDataNotReady(_))
    ));
    let stored = members[0].ledger.motion(&txid).unwrap().unwrap();
    assert_eq!(stored.psbt, reviewed_bytes);
    drop(members);
    for layout in layouts {
        std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
    }
}

#[test]
fn tally_readiness_ready_observation_is_not_permission_after_height_or_connection_changes() {
    use crate::table::member::TallyProposalReadiness as R;
    let (mut members, layouts, wallet, psbt) = setup_mode(true);
    let history = Arc::new(Mutex::new(History::default()));
    attach(&mut members, &history);
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let mut now = NOW;
    let review = members[0]
        .review_payment_at(&wallet, &psbt.serialize(), "ready race", now)
        .unwrap();
    let txid = review.txid();
    let mut ready = false;
    for _ in 0..80 {
        now += 1;
        for m in &mut members {
            tick(m, &wallet, &history, None, now);
        }
        if members[0].tally_proposal_readiness(&wallet, &txid).unwrap() == Some(R::Ready) {
            ready = true;
            break;
        }
    }
    assert!(ready);
    assert!(capture.entries().is_empty());
    members[0].tally.as_mut().unwrap().view = None;
    assert_eq!(
        members[0].commit_approval(&wallet, &Chain, &review, now),
        Err(SpendError::SigningDataNotReady(R::ChainUnavailable))
    );
    sample(&mut members[0], 726);
    assert_eq!(
        members[0].commit_approval(&wallet, &Chain, &review, now),
        Err(SpendError::SigningDataNotReady(R::InsufficientSupply))
    );
    members[0].set_transport_authority(Authority::adopted());
    assert!(matches!(
        members[0].commit_approval(&wallet, &Chain, &review, now),
        Err(SpendError::SigningDataNotReady(_))
    ));
    assert!(members[0]
        .ledger
        .exact_authorization(&txid)
        .unwrap()
        .is_none());
    assert!(members[0].ledger.fixed_payment(&txid).unwrap().is_none());
    assert!(capture.entries().is_empty());
    drop(members);
    for layout in layouts {
        std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
    }
}

#[test]
fn tally_session_evidence_tracks_retirement_in_another_members_admitted_proposal() {
    use crate::motion::{
        tally_readiness::{Reason, Resource},
        tally_witness,
    };
    let mut f = approval_fixture();
    let checked = f.members[1]
        .fixed_held_session(&f.wallet, &f.txid)
        .unwrap()
        .unwrap();
    assert_eq!(checked.profile().proposer, 0);
    let offer = checked
        .manifest()
        .offers
        .iter()
        .find_map(|o| match o {
            crate::motion::sign_protocol::ManifestOffer::Tally(o) if o.header.owner == 2 => {
                Some(o.clone())
            }
            _ => None,
        })
        .unwrap();
    let owner = 2;
    let policy = f.members[owner].ledger.tally_policy().unwrap().unwrap();
    let slot = f.members[owner]
        .ledger
        .tally_checkpoint_slot((policy.id().unwrap(), policy.roster[owner].0))
        .unwrap();
    let head = slot.latest().unwrap().unwrap();
    let active = crate::envelope::tally::open_original(
        &f.members[owner]
            .ledger
            .tally_checkpoint_event(head)
            .unwrap(),
        &f.members[owner].stream,
        &policy,
        owner as u8,
        f.members[owner].publisher.public(),
        crate::socket::event::Window {
            table_created: f.members[owner].identity.table_created,
            backdate_margin: 0,
            now: f.now,
        },
    )
    .unwrap();
    let mut c = active.checkpoint().clone();
    assert!(c
        .windows
        .iter()
        .any(|w| w.header == offer.header.id().unwrap()));
    c.previous = c.digest().unwrap();
    c.sequence += 1;
    c.timestamp = c.timestamp.max(f.now as u32) + 1;
    c.attempt = [67; 32];
    c.context = [0; 32];
    c.plan = [0; 32];
    c.delta.clear();
    c.windows.retain(|w| w.header != offer.header.id().unwrap());
    let built = crate::envelope::tally::build_original(
        &f.members[owner].stream,
        &policy,
        owner as u8,
        &f.members[owner].seal,
        &f.members[owner].publisher,
        &c,
        &mut OsEntropy,
    )
    .unwrap();
    let retired = crate::envelope::tally::open_original(
        &built.event,
        &f.members[owner].stream,
        &policy,
        owner as u8,
        f.members[owner].publisher.public(),
        crate::socket::event::Window {
            table_created: f.members[owner].identity.table_created,
            backdate_margin: 0,
            now: u64::from(c.timestamp),
        },
    )
    .unwrap();
    // Deliver owner-authenticated seals in reverse order through ordinary table
    // intake. The observer's proposer slot is 1; this manifest's proposer is 0.
    for original in [&retired, &active] {
        let opened =
            crate::envelope::open::open_seal(&f.members[1].stream, &policy.wallet, original.seal())
                .unwrap();
        let stream = f.members[1].stream.clone();
        f.members[1]
            .ledger
            .tally_table_intake(&stream, &opened, 1)
            .unwrap();
    }
    let (incomplete, heads) = f.members[1]
        .ledger
        .tally_session_heads(&policy, &f.members[1].stream, owner as u8)
        .unwrap();
    assert!(!incomplete);
    assert_eq!(
        tally_witness::resource(&policy, &offer.header, 1, checked.id(), [9; 32], &heads).unwrap(),
        Resource::Unavailable(Reason::Retired)
    );
    assert!(f.members[1]
        .ledger
        .exact_authorization(&f.txid)
        .unwrap()
        .is_none());
    drop(f.members);
    for layout in f.layouts {
        std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
    }
}

/// A member's new record met while reading history, with no room for it: the pump does not
/// record it as read, the store saves no mark, and the member's history answers as
/// incomplete meanwhile. On a later turn, with room again, the same record is read from the
/// relay once more and taken in, and the history is whole.
#[test]
fn tally_session_record_without_room_is_read_again_and_taken_in() {
    use rusqlite::OptionalExtension;
    let mut f = approval_fixture();
    let owner = 2usize;
    let policy = f.members[owner].ledger.tally_policy().unwrap().unwrap();
    let slot = f.members[owner]
        .ledger
        .tally_checkpoint_slot((policy.id().unwrap(), policy.roster[owner].0))
        .unwrap();
    let head = slot.latest().unwrap().unwrap();
    let active = crate::envelope::tally::open_original(
        &f.members[owner]
            .ledger
            .tally_checkpoint_event(head)
            .unwrap(),
        &f.members[owner].stream,
        &policy,
        owner as u8,
        f.members[owner].publisher.public(),
        crate::socket::event::Window {
            table_created: f.members[owner].identity.table_created,
            backdate_margin: 0,
            now: f.now,
        },
    )
    .unwrap();
    let mut c = active.checkpoint().clone();
    c.previous = c.digest().unwrap();
    c.sequence += 1;
    c.timestamp = c.timestamp.max(f.now as u32) + 1;
    c.attempt = [71; 32];
    c.context = [0; 32];
    c.plan = [0; 32];
    c.delta.clear();
    // Publish it as the member would: sealed, wrapped for the table, and put on the relay.
    let minted = {
        let member = &f.members[owner];
        let payload = crate::envelope::payload::Payload::FixedSigning {
            wallet_id: c.wallet,
            unsigned_txid: Txid::all_zeros(),
            body: crate::motion::sign_protocol::encode_checkpoint(&c).unwrap(),
        };
        let seal = crate::envelope::build::build_seal(
            &member.stream,
            &member.seal,
            &payload,
            &c.wallet,
            u64::from(c.timestamp),
            &mut OsEntropy,
        )
        .unwrap();
        let content =
            crate::envelope::build::encrypt(member.stream.conversation(), &seal, &mut OsEntropy)
                .unwrap();
        crate::socket::event::mint(
            &member.publisher,
            crate::ROUNDTABLE_KIND,
            "[]",
            &content,
            u64::from(c.timestamp),
        )
        .unwrap()
    };
    let saved_mark = |f: &ApprovalFixture| -> Option<bool> {
        f.members[1]
            .ledger
            .connection()
            .query_row(
                "SELECT incomplete FROM tally_session_evidence_scopes WHERE owner=2",
                [],
                |r| r.get(0),
            )
            .optional()
            .unwrap()
    };
    let newest = |f: &ApprovalFixture| {
        let m = &f.members[1];
        let (incomplete, heads) = m.ledger.tally_session_heads(&policy, &m.stream, 2).unwrap();
        (
            incomplete,
            heads.iter().map(|h| h.checkpoint().sequence).max(),
        )
    };
    let before = saved_mark(&f);
    assert_ne!(before, Some(true));
    f.members[1]
        .ledger
        .connection()
        .execute(
            "INSERT INTO peer_sql_charges(id,owner,bytes) VALUES(?1,2,?2)",
            rusqlite::params![[7u8; 32].as_slice(), 2 * 1024 * 1024],
        )
        .unwrap();
    f.history.lock().unwrap().events.insert(
        crate::socket::event::lower_hex(&minted.id),
        serde_json::from_slice(&minted.event).unwrap(),
    );
    let mut refused = 0;
    for step in 0..9 {
        f.now += if step % 3 == 0 { 31 } else { 1 };
        let drive = tick_observed(
            &mut f.members[1],
            &f.wallet,
            &f.history,
            Some(f.txid),
            f.now,
            &mut |_, _| {},
        );
        refused += drive.pending_capacity;
    }
    assert!(
        refused >= 2,
        "the record is offered again while it does not fit: {refused}"
    );
    let (incomplete, sequence) = newest(&f);
    assert!(incomplete);
    assert_ne!(sequence, Some(c.sequence));
    assert_eq!(
        saved_mark(&f),
        before,
        "nothing is saved while the record is held"
    );
    f.members[1]
        .ledger
        .connection()
        .execute(
            "DELETE FROM peer_sql_charges WHERE id=?1",
            [[7u8; 32].as_slice()],
        )
        .unwrap();
    for step in 0..9 {
        f.now += if step % 3 == 0 { 31 } else { 1 };
        tick(
            &mut f.members[1],
            &f.wallet,
            &f.history,
            Some(f.txid),
            f.now,
        );
    }
    assert_eq!(newest(&f), (false, Some(c.sequence)));
    assert_eq!(saved_mark(&f), Some(false));
    drop(f.members);
    for layout in f.layouts {
        std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
    }
}

#[path = "tally_notice_crash_tests.rs"]
mod notice_crash_tests;

#[test]
fn tally_notice_member_delivers_after_restart_without_refill_or_chain_view() {
    notice_crash_tests::delivery(false, false);
}

fn readiness_retirement_originals(
    f: &mut ApprovalFixture,
    owner: u8,
) -> Vec<crate::envelope::tally::Original> {
    let checked = f.members[1]
        .fixed_held_session(&f.wallet, &f.txid)
        .unwrap()
        .unwrap();
    let offer = checked
        .manifest()
        .offers
        .iter()
        .find_map(|o| match o {
            crate::motion::sign_protocol::ManifestOffer::Tally(o) if o.header.owner == owner => {
                Some(o.clone())
            }
            _ => None,
        })
        .unwrap();
    let id = offer.header.id().unwrap();
    let member = &mut f.members[owner as usize];
    let policy = member.ledger.tally_policy().unwrap().unwrap();
    let marker = crate::table::nonce_marker::installed().unwrap();
    let runtime = crate::table::tally_supply::Owner::new(&mut OsEntropy).unwrap();
    runtime
        .retire(&mut member.ledger, marker.as_ref(), id)
        .unwrap();
    f.now += 2;
    let cp = runtime
        .next_checkpoint(
            &member.ledger,
            &policy,
            owner,
            &[],
            f.now as u32,
            &mut OsEntropy,
        )
        .unwrap();
    let event = crate::envelope::tally::build_original(
        &member.stream,
        &policy,
        owner,
        &member.seal,
        &member.publisher,
        &cp,
        &mut OsEntropy,
    )
    .unwrap();
    let original = crate::envelope::tally::open_original(
        &event.event,
        &member.stream,
        &policy,
        owner,
        member.publisher.public(),
        crate::socket::event::Window {
            table_created: 1,
            backdate_margin: 0,
            now: f.now,
        },
    )
    .unwrap();
    member.ledger.prepare_tally_checkpoint(&original).unwrap();
    member
        .ledger
        .record_tally_confirmation(
            (policy.id().unwrap(), policy.roster[owner as usize].0),
            original.id(),
        )
        .unwrap();
    let notice = member.ledger.tally_supply().unwrap().notices[&id].clone();
    [&notice.retirement, &notice.activation]
        .iter()
        .map(|h| {
            crate::envelope::tally::open_original(
                &member.ledger.tally_checkpoint_event(h).unwrap(),
                &member.stream,
                &policy,
                owner,
                member.publisher.public(),
                crate::socket::event::Window {
                    table_created: 1,
                    backdate_margin: 0,
                    now: f.now,
                },
            )
            .unwrap()
        })
        .collect()
}

// Inject a projection only when no owned read is active. Tests that exercise
// arrival during private work must use the relay path below instead.
fn readiness_retire_peer(f: &mut ApprovalFixture, owner: u8) {
    let originals = readiness_retirement_originals(f, owner);
    let policy = f.members[1].ledger.tally_policy().unwrap().unwrap();
    let stream = f.members[1].stream.clone();
    for original in originals {
        let opened =
            crate::envelope::open::open_seal(&stream, &policy.wallet, original.seal()).unwrap();
        f.members[1]
            .ledger
            .tally_table_intake(&stream, &opened, 1)
            .unwrap();
    }
    sample(&mut f.members[1], 150);
}

fn readiness_publish_retirement(f: &mut ApprovalFixture, owner: u8) -> Vec<[u8; 32]> {
    let originals = readiness_retirement_originals(f, owner);
    let member = &f.members[usize::from(owner)];
    originals
        .into_iter()
        .map(|original| {
            let wrap = crate::envelope::build::wrap_retained_seal(
                &member.stream,
                &member.publisher,
                &member.identity.wallet_id,
                original.seal(),
                f.now,
                &mut OsEntropy,
            )
            .unwrap();
            f.history.lock().unwrap().events.insert(
                crate::socket::event::lower_hex(&wrap.id),
                serde_json::from_slice(&wrap.event).unwrap(),
            );
            wrap.id
        })
        .collect()
}

#[test]
fn tally_readiness_member_blocks_only_futile_new_work_and_late_signature_restores_original_route() {
    late_signature_repair(false, false);
}

#[test]
fn tally_late_signature_repair_reopens_receiver_musig2() {
    late_signature_repair(true, true);
}

#[test]
fn tally_late_signature_repair_reopens_receiver_frost() {
    late_signature_repair(false, true);
}

/// Reopen the actual store and replace the receiver's volatile protocol/read
/// state. Formation/keys are the deterministic fixture's immutable inputs;
/// this is not the native application constructor or a physical process kill.
fn reopen_late_signature_receiver(f: &mut ApprovalFixture) {
    let m = &mut f.members[1];
    drain_storage(m).unwrap();
    assert!(m.receive_job.is_none() && m.receive_receipts.is_none());
    m.set_transport_authority(Authority::default());
    restart(m, &f.layouts[1], "late-signature-repair");
    m.tally = Some(crate::table::member::tally::State::new(
        m.ledger.tally_policy().unwrap().unwrap(),
    ));
    m.fixed_inbox_check = None;
    m.fixed_manifest_cache = Default::default();
    m.spend_cache = Default::default();
    m.advisory_snapshot = Default::default();
    m.courier = Member::courier_for(
        Plane::Table,
        &m.identity,
        m.table_root,
        m.publisher.public(),
        m.publishers.clone(),
        &m.relays,
        &m.ledger,
        f.now,
    )
    .unwrap()
    .1;
    let history = f.history.clone();
    let clock = history.lock().unwrap().time.clone();
    clock.store(f.now, Ordering::Relaxed);
    m.runtime = Runtime::new(RelayClock(clock), OsEntropy, move |url, _| {
        Ok(RuntimeLink::new(Relay {
            evidence: BTreeMap::new(),
            history: history.clone(),
            incoming: VecDeque::new(),
            subscriptions: BTreeMap::new(),
            delivered: BTreeSet::new(),
            authority: Authority::adopted(),
            url: url.into(),
            prefix_serial: 0,
            prefixes: BTreeMap::new(),
        }))
    });
    m.set_transport_authority(Authority::adopted());
    sample(m, 150);
}

/// Exercise the focused public observation through its normal proof steps.
/// The payment's spendability can change independently of nonce retirement.
fn replacement_observation(
    f: &mut ApprovalFixture,
    fresh: bool,
    actionable: bool,
) -> crate::app::observations::TallyStatus {
    struct OriginalChain {
        fresh: bool,
        actionable: bool,
    }
    impl ChainView for OriginalChain {
        fn observe(&self, id: &Txid) -> ChainSnapshot {
            ChainSnapshot {
                is_fresh: self.fresh,
                ..Chain.observe(id)
            }
        }
        fn inputs_actionable(&self, _: &[OutPoint]) -> bool {
            self.actionable
        }
        fn broadcast(&self, _: &Transaction) -> BroadcastOutcome {
            panic!("displaying a replacement action attempted to broadcast")
        }
    }
    let chain = OriginalChain { fresh, actionable };
    let end = crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap();
    let member = &mut f.members[1];
    sample(member, 150);
    loop {
        let sample = member
            .observe_tally_payment_with_chain(&f.wallet, &chain, &f.txid, true)
            .unwrap()
            .unwrap();
        if !sample.projection_pending {
            return sample;
        }
        assert!(!sample.can_review_replacement);
        assert!(end.remaining().is_ok() && member.display_step_ready());
        assert!(member
            .continue_public_inbox_until(&f.wallet, f.now, end)
            .unwrap());
    }
}

fn late_signature_repair(musig: bool, reopen: bool) {
    use crate::motion::tally_readiness::State;
    let mut f = if musig {
        approval_fixture_from_setup(setup_profile(3, 3, true), None)
    } else {
        approval_fixture()
    };
    // Produce Alice's whole public vector while Bob is absent. Bob has not
    // received it yet; the following retirement proofs arrive first for him.
    for _ in 0..50 {
        f.now += 1;
        tick(
            &mut f.members[2],
            &f.wallet,
            &f.history,
            Some(f.txid),
            f.now,
        );
        if f.members[2].ledger.motion(&f.txid).unwrap().is_some() {
            break;
        }
    }
    let alice_review = f.members[2].review_motion(&f.wallet, &f.txid).unwrap();
    f.members[2]
        .commit_approval(&f.wallet, &Chain, &alice_review, f.now)
        .unwrap();
    let checked = f.members[1]
        .fixed_held_session(&f.wallet, &f.txid)
        .unwrap()
        .unwrap();
    let alice_groups = checked
        .manifest()
        .groups
        .iter()
        .filter(|g| g.mask & (1 << 2) != 0)
        .map(|g| g.mask)
        .collect::<Vec<_>>();
    let alice_id = checked.plan(2, &alice_groups).unwrap().id().unwrap();
    for _ in 0..100 {
        f.now += 1;
        tick(
            &mut f.members[2],
            &f.wallet,
            &f.history,
            Some(f.txid),
            f.now,
        );
        if f.members[2]
            .ledger
            .fixed_act_lookup(alice_id)
            .unwrap()
            .is_some_and(|a| a.released.is_some())
            && f.members[2]
                .ledger
                .owed()
                .unwrap()
                .iter()
                .all(|r| r.txid != Some(f.txid))
        {
            break;
        }
    }
    assert!(f.members[2]
        .ledger
        .fixed_act(alice_id)
        .unwrap()
        .released
        .is_some());
    assert!(
        f.members[2]
            .ledger
            .owed()
            .unwrap()
            .iter()
            .all(|r| r.txid != Some(f.txid)),
        "Alice's original contribution must have reached the relays before she leaves"
    );
    if !musig {
        readiness_retire_peer(&mut f, 4);
        let healthy = f.members[1].tally_session_assessment(&checked).unwrap();
        assert_ne!(
            healthy.state,
            State::Blocked,
            "an unneeded FROST alternative cannot stop a viable route"
        );
        assert!(healthy.useful_for(1));
    }
    readiness_retire_peer(&mut f, 2);
    if !musig {
        readiness_retire_peer(&mut f, 3);
    }
    let blocked = f.members[1].tally_session_assessment(&checked).unwrap();
    assert_eq!(blocked.state, State::Blocked);
    let projected = f.members[1]
        .tally_payment_status(&f.wallet, &f.txid)
        .unwrap()
        .unwrap();
    assert_eq!(
        projected.work,
        crate::table::member::TallyWorkState::Blocked
    );
    assert!(!projected.can_approve && !projected.approved);
    for (fresh, actionable) in [(false, true), (true, false), (true, true)] {
        let observed = replacement_observation(&mut f, fresh, actionable);
        assert_eq!(
            observed.work,
            crate::app::observations::TallyWorkState::Blocked
        );
        assert_eq!(observed.signatures, 1);
        assert!(!observed.approved && !observed.can_approve);
        assert_eq!(
            observed.can_review_replacement,
            musig && fresh && actionable
        );
    }
    if musig {
        let txid = f.txid;
        let state = f.members[1].request_tally_repair(&f.wallet, &txid).unwrap().state;
        assert!(matches!(state, crate::table::member::TallyRepairState::Queued | crate::table::member::TallyRepairState::Reading));
        let during_repair = replacement_observation(&mut f, true, true);
        assert_eq!(during_repair.work, crate::app::observations::TallyWorkState::Blocked);
        assert!(!during_repair.can_review_replacement,
            "an active search for an original signature must not advertise a replacement review");
    }
    let previous_view = f.members[1].tally.as_ref().unwrap().view.clone().unwrap();
    f.members[1].clear_tally_chain();
    assert!(f.members[1].tally_chain_refresh_needed().unwrap());
    let missing_nonce_chain = f.members[1]
        .observe_tally_payment_with_chain(&f.wallet, &Chain, &f.txid, true)
        .unwrap()
        .unwrap();
    assert!(missing_nonce_chain.projection_pending && !missing_nonce_chain.can_approve);
    assert!(
        !missing_nonce_chain.can_review_replacement,
        "fresh payment inputs alone cannot replace the missing nonce-chain observation"
    );
    f.members[1].observe_tally_chain(previous_view).unwrap();
    assert_eq!(projected.signatures, 1);
    assert!(projected
        .sessions
        .iter()
        .flat_map(|s| &s.authors)
        .any(|a| a.unavailable
            && a.reasons
                .contains(&crate::table::member::TallyReason::Retired)));

    assert_eq!(
        blocked.signatures(),
        1,
        "nonce retirement is not a signature"
    );
    let review = f.members[1].review_motion(&f.wallet, &f.txid).unwrap();
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    assert_eq!(
        f.members[1].commit_approval(&f.wallet, &Chain, &review, f.now),
        Err(SpendError::SigningRouteBlocked)
    );
    assert!(f.members[1]
        .ledger
        .exact_authorization(&f.txid)
        .unwrap()
        .is_none());
    assert!(capture.entries().is_empty());
    let held = checked.manifest().encode().unwrap();
    for _ in 0..70 {
        f.now += 1;
        tick(
            &mut f.members[1],
            &f.wallet,
            &f.history,
            Some(f.txid),
            f.now,
        );
        if f.members[1]
            .tally_session_assessment(&checked)
            .unwrap()
            .useful_for(1)
        {
            break;
        }
    }
    let after_late_signature = replacement_observation(&mut f, true, true);
    assert_eq!(after_late_signature.signatures, 2);
    assert!(!after_late_signature.can_review_replacement);
    let recovered = f.members[1].tally_session_assessment(&checked).unwrap();
    assert!(recovered.useful_for(1));
    assert_eq!(recovered.signatures(), 2);
    let projected = f.members[1]
        .tally_payment_status(&f.wallet, &f.txid)
        .unwrap()
        .unwrap();
    assert_eq!(projected.signatures, 2);
    assert_eq!(projected.display_manifest, Some(checked.id()));
    assert!(projected.can_approve && !projected.approved);
    // Preserve the authenticated original, not merely its signature count.
    let repaired_txid = f.txid;
    let originals =
        |m: &Member| -> Vec<Vec<u8>> {
            let mut q = m.ledger.connection().prepare(
            "SELECT p.seal FROM fixed_inbox_parts p JOIN fixed_inbox_slots s ON p.slot=s.slot
             WHERE s.txid=?1 AND s.kind=1 AND s.author=2 ORDER BY s.slot,p.part"
        ).unwrap();
            let rows = q
                .query_map([repaired_txid.to_byte_array().as_slice()], |r| r.get(0))
                .unwrap();
            rows.map(Result::unwrap).collect()
        };
    let saved_originals = originals(&f.members[1]);
    assert!(!saved_originals.is_empty());
    let seen_approval_wraps = f
        .history
        .lock()
        .unwrap()
        .events
        .iter()
        .filter_map(|(id, event)| {
            let member = &f.members[1];
            let opened = crate::envelope::open::open_wrap(
                &member.stream,
                &member.identity.wallet_id,
                event["content"].as_str()?,
            )
            .ok()?;
            saved_originals.contains(&opened.seal_json).then(|| {
                id.parse::<bitcoin::hashes::sha256::Hash>()
                    .unwrap()
                    .to_byte_array()
            })
        })
        .collect::<Vec<_>>();
    assert!(!seen_approval_wraps.is_empty());
    assert!(seen_approval_wraps
        .iter()
        .all(|id| f.members[1].ledger.seen(id).unwrap()));
    // Assessment can see a complete authenticated vector before its ordinary
    // inbox reducer has finished. Finish that original public job before
    // simulating a coherent older projection; deleting its source mid-job is
    // a different, deliberately refused storage-change case.
    for _ in 0..100 {
        if f.members[1].fixed_inbox_check.is_none() {
            break;
        }
        f.now += 1;
        tick(
            &mut f.members[1],
            &f.wallet,
            &f.history,
            Some(f.txid),
            f.now,
        );
        if f.members[1].public_inbox_continuation_ready() {
            f.members[1]
                .continue_public_inbox_until(
                    &f.wallet,
                    f.now,
                    crate::elapsed::Deadline::after(Duration::from_secs(1)).unwrap(),
                )
                .unwrap();
        }
        drain_storage(&mut f.members[1]).unwrap();
    }
    assert!(f.members[1].fixed_inbox_check.is_none());
    assert!(capture.entries().is_empty());
    // A lost public approval projection is recoverable even though the exact
    // wrap/artifact was already consumed and every unsigned alternative is
    // retired. Only the authenticated saved vector may restore this route.
    // Remove the object's accounting together with its row, as a coherent
    // older SQL snapshot would. An orphan accounting row is storage corruption
    // and intentionally cannot be overwritten by an incoming message.
    f.members[1].ledger.connection().execute(
        "DELETE FROM peer_sql_charges WHERE id IN (SELECT slot FROM fixed_inbox_slots WHERE txid=?1 AND kind=1 AND author=2)",
        [f.txid.to_byte_array().as_slice()],
    ).unwrap();
    let removed = f.members[1]
        .ledger
        .connection()
        .execute(
            "DELETE FROM fixed_inbox_slots WHERE txid=?1 AND kind=1 AND author=2",
            [f.txid.to_byte_array().as_slice()],
        )
        .unwrap();
    assert!(removed > 0);
    let lost = f.members[1].tally_session_assessment(&checked).unwrap();
    assert_eq!(lost.state, State::Blocked);
    assert_eq!(lost.signatures(), 1);
    let cursor = f.members[1].ledger.cursor(Plane::Table).unwrap();
    if reopen {
        reopen_late_signature_receiver(&mut f);
        let reopened = f.members[1].tally_session_assessment(&checked).unwrap();
        assert_eq!(reopened.state, State::Blocked);
        assert_eq!(reopened.signatures(), 1);
        assert!(originals(&f.members[1]).is_empty());
        assert_eq!(f.members[1].ledger.cursor(Plane::Table).unwrap(), cursor);
        assert!(seen_approval_wraps
            .iter()
            .all(|id| f.members[1].ledger.seen(id).unwrap()));
        assert!(f.members[1]
            .ledger
            .exact_authorization(&f.txid)
            .unwrap()
            .is_none());
    }
    f.members[1]
        .request_tally_repair(&f.wallet, &f.txid)
        .unwrap();
    let mut public_repair_steps = 0;
    for _ in 0..100 {
        f.now += 1;
        tick(
            &mut f.members[1],
            &f.wallet,
            &f.history,
            Some(f.txid),
            f.now,
        );
        // The real controller schedules this independent lane from its hint.
        // A network turn alone must not synchronously verify a replayed vector.
        if f.members[1].repair_proof_ready() {
            assert!(f.members[1]
                .continue_public_inbox_until(
                    &f.wallet,
                    f.now,
                    crate::elapsed::Deadline::after(Duration::from_secs(1)).unwrap(),
                )
                .unwrap());
            public_repair_steps += 1;
        }
        if f.members[1]
            .tally_session_assessment(&checked)
            .unwrap()
            .signatures()
            == 2
            && f.members[1].tally_repair_status(&f.txid).unwrap().state
                == crate::table::member::TallyRepairState::Finished
        {
            break;
        }
    }
    if reopen {
        assert!(
            public_repair_steps > 0,
            "cold repair must use scheduled public work"
        );
    } else {
        assert_eq!(
            public_repair_steps, 0,
            "reuse the complete exact public proof"
        );
    }
    let repaired = f.members[1].tally_session_assessment(&checked).unwrap();
    assert_eq!(
        repaired.signatures(),
        2,
        "public check did not replay the previously seen approval"
    );
    assert!(repaired.useful_for(1));
    let repair = f.members[1].tally_repair_status(&f.txid).unwrap();
    assert_eq!(
        repair.state,
        crate::table::member::TallyRepairState::Finished
    );
    assert!(repair.evidence > 0);
    assert_eq!(originals(&f.members[1]), saved_originals);
    assert!(f.members[1].ledger.cursor(Plane::Table).unwrap() >= cursor);
    assert!(
        capture.entries().is_empty(),
        "public repair entered private signing"
    );
    assert!(f.members[1]
        .ledger
        .exact_authorization(&f.txid)
        .unwrap()
        .is_none());

    if reopen {
        // New outer wrappers cannot add a signature or change the original
        // author/plan. The receiver rewraps without the original author's key;
        // no sender protocol turn occurs throughout repair/replay.
        let mut duplicate_ids = Vec::new();
        for (n, seal) in saved_originals.iter().rev().enumerate() {
            let receiver = &f.members[1];
            let wrap = crate::envelope::build::wrap_retained_seal(
                &receiver.stream,
                &receiver.publisher,
                &receiver.identity.wallet_id,
                seal,
                f.now - n as u64,
                &mut OsEntropy,
            )
            .unwrap();
            duplicate_ids.push(wrap.id);
            f.history.lock().unwrap().events.insert(
                crate::socket::event::lower_hex(&wrap.id),
                serde_json::from_slice(&wrap.event).unwrap(),
            );
        }
        for _ in 0..8 {
            f.now += 1;
            tick(
                &mut f.members[1],
                &f.wallet,
                &f.history,
                Some(f.txid),
                f.now,
            );
        }
        assert_eq!(
            f.members[1]
                .tally_session_assessment(&checked)
                .unwrap()
                .signatures(),
            2
        );
        assert_eq!(originals(&f.members[1]), saved_originals);
        assert!(duplicate_ids
            .iter()
            .all(|id| f.members[1].ledger.seen(id).unwrap()));
        assert!(capture.entries().is_empty());
        assert!(f.members[1]
            .ledger
            .exact_authorization(&f.txid)
            .unwrap()
            .is_none());
    }

    // Re-reading after store/runtime reopen is public; consent below remains
    // one explicit command, following the repaired original's verification.
    let review = f.members[1].review_motion(&f.wallet, &f.txid).unwrap();

    assert_eq!(
        f.members[1].tally_approval_preflight(&f.wallet, &review),
        Ok(())
    );

    assert!(
        capture.entries().is_empty(),
        "a late signature cannot manufacture Bob's consent"
    );
    assert_eq!(
        f.members[1]
            .fixed_held_session(&f.wallet, &f.txid)
            .unwrap()
            .unwrap()
            .manifest()
            .encode()
            .unwrap(),
        held
    );
    f.members[1]
        .commit_approval(&f.wallet, &Chain, &review, f.now)
        .unwrap();
    for _ in 0..100 {
        f.now += 1;
        tick(
            &mut f.members[1],
            &f.wallet,
            &f.history,
            Some(f.txid),
            f.now,
        );
        if f.members[1]
            .ledger
            .fixed_payment(&f.txid)
            .unwrap()
            .is_some_and(|p| p.completion.is_some())
        {
            break;
        }
    }
    assert!(f.members[1]
        .ledger
        .fixed_payment(&f.txid)
        .unwrap()
        .unwrap()
        .completion
        .is_some());
    assert!(!capture.entries().is_empty());
    eprintln!("Late signature repair: musig={musig} receiver_reopened={reopen} original={} evidence={} signatures_before=1 signatures_repaired=2 complete=true", saved_originals.len(), repair.evidence);
    drop(f.members);
    for l in f.layouts {
        std::fs::remove_dir_all(l.database.parent().unwrap()).unwrap();
    }
}

#[test]
fn tally_readiness_peer_retirement_does_not_abandon_an_entered_whole_vector() {
    peer_retirement_during_vector(false);
}

#[test]
fn tally_readiness_direct_projection_change_refuses_a_pinned_private_read() {
    peer_retirement_during_vector(true);
}

fn peer_retirement_during_vector(direct_projection: bool) {
    use crate::motion::tally_readiness::State;
    let mut f = approval_fixture();
    let checked = f.members[1]
        .fixed_held_session(&f.wallet, &f.txid)
        .unwrap()
        .unwrap();
    let groups = checked
        .manifest()
        .groups
        .iter()
        .filter(|g| g.mask & 2 != 0)
        .map(|g| g.mask)
        .collect::<Vec<_>>();
    let id = checked.plan(1, &groups).unwrap().id().unwrap();
    let review = f.members[1].review_motion(&f.wallet, &f.txid).unwrap();
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    f.members[1]
        .commit_approval(&f.wallet, &Chain, &review, f.now)
        .unwrap();
    for _ in 0..100 {
        f.now += 1;
        f.history
            .lock()
            .unwrap()
            .time
            .store(f.now, Ordering::Relaxed);
        drain_storage(&mut f.members[1]).unwrap();
        sample(&mut f.members[1], 150);
        f.members[1].ledger.musig2_chain_checked(f.txid, true);
        f.members[1]
            .fixed_commit_approval(&f.wallet, &review, &checked, f.now)
            .unwrap();
        // This low-level schedule observes each durable phase explicitly;
        // returned dispatch no longer means the journal receipt is installed.
        drain_storage(&mut f.members[1]).unwrap();
        if !capture.entries().is_empty() {
            break;
        }
    }
    assert_eq!(capture.entries().len(), 1);
    assert!(
        f.members[1].ledger.fixed_act(id).unwrap().result.is_none(),
        "pause with an incomplete private vector"
    );
    let mut notices = Vec::new();
    for owner in [2, 3, 4] {
        if direct_projection {
            readiness_retire_peer(&mut f, owner);
        } else {
            notices.extend(readiness_publish_retirement(&mut f, owner));
        }
    }
    assert!(
        f.members[1].tally_new_action_useful(&checked).unwrap(),
        "the original vector keeps its continuation duty, not fresh authority"
    );
    if direct_projection {
        assert_eq!(
            f.members[1]
                .tally_session_assessment(&checked)
                .unwrap()
                .state,
            State::Blocked
        );
        assert_eq!(
            f.members[1].fixed_commit_approval(&f.wallet, &review, &checked, f.now),
            Err(SpendError::Store(LedgerError::StaleProposal)),
            "out-of-band writes cannot refresh a pinned private read",
        );
        assert_eq!(capture.entries().len(), 1);
        assert!(f.members[1].ledger.fixed_act(id).unwrap().result.is_none());
        drop(f.members);
        for l in f.layouts {
            std::fs::remove_dir_all(l.database.parent().unwrap()).unwrap();
        }
        return;
    }
    assert_eq!(notices.len(), 6);
    assert!(notices
        .iter()
        .all(|id| !f.members[1].ledger.seen(id).unwrap()));
    let requests = f.history.lock().unwrap().requests;
    for _ in 0..60 {
        let private_pending = f.members[1].tally_private_target().unwrap().is_some();
        if !private_pending {
            assert_eq!(capture.entries().len(), groups.len());
        }
        f.now += 1;
        tick(
            &mut f.members[1],
            &f.wallet,
            &f.history,
            Some(f.txid),
            f.now,
        );
        if private_pending {
            assert_eq!(
                f.history.lock().unwrap().requests,
                requests,
                "save every private component before relay intake"
            );
            assert!(notices
                .iter()
                .all(|id| !f.members[1].ledger.seen(id).unwrap()));
        }
        // Once private work is saved, ordinary intake may resume while the
        // same public vector is being packaged. Retirement cannot undo it.
        if f.members[1].ledger.fixed_act(id).unwrap().result.is_some() {
            break;
        }
    }
    assert!(f.members[1].ledger.fixed_act(id).unwrap().result.is_some());
    assert_eq!(
        capture.entries().len(),
        groups.len(),
        "every original vector component runs exactly once"
    );
    assert_eq!(
        capture.entries().iter().collect::<BTreeSet<_>>().len(),
        groups.len()
    );
    assert!(capture.entries().iter().all(|(seat, _)| *seat == 1));
    // Queued peer retirement still reaches ordinary intake afterward. It
    // blocks new unsigned work. Its receipt can precede the separate durable
    // release that makes Bob's verified contribution visible.
    for _ in 0..100 {
        f.now += 1;
        tick(
            &mut f.members[1],
            &f.wallet,
            &f.history,
            Some(f.txid),
            f.now,
        );
        if notices
            .iter()
            .all(|id| f.members[1].ledger.seen(id).unwrap())
            && f.members[1].ledger.fixed_act(id).unwrap().released.is_some()
        {
            break;
        }
    }
    assert!(notices
        .iter()
        .all(|id| f.members[1].ledger.seen(id).unwrap()));
    assert!(f.members[1].ledger.fixed_act(id).unwrap().released.is_some());
    let assessment = f.members[1].tally_session_assessment(&checked).unwrap();
    assert_eq!(assessment.state, State::Blocked);
    assert_eq!(assessment.signatures(), 2);
    assert_eq!(capture.entries().len(), groups.len());
    drop(f.members);
    for l in f.layouts {
        std::fs::remove_dir_all(l.database.parent().unwrap()).unwrap();
    }
}

#[test]
fn tally_repair_recovers_seen_retirement_proofs_received_before_manifest_admission() {
    use crate::motion::{
        tally_readiness::{Reason, Resource},
        tally_witness,
    };
    let mut f = approval_fixture();
    let checked = f.members[1]
        .fixed_held_session(&f.wallet, &f.txid)
        .unwrap()
        .unwrap();
    let offer = checked
        .manifest()
        .offers
        .iter()
        .find_map(|o| match o {
            crate::motion::sign_protocol::ManifestOffer::Tally(o) if o.header.owner == 2 => {
                Some(o.clone())
            }
            _ => None,
        })
        .unwrap();
    let header = offer.header.id().unwrap();
    let policy = f.members[2].ledger.tally_policy().unwrap().unwrap();
    // This member has not seen the original payment. Hide all payment carriers
    // while it consumes the ordinary table's checkpoint history first.
    assert!(f.members[3].ledger.motion(&f.txid).unwrap().is_none());
    let hidden = f
        .history
        .lock()
        .unwrap()
        .events
        .iter()
        .filter_map(|(id, event)| {
            let opened = crate::envelope::open::open_wrap(
                &f.members[3].stream,
                &policy.wallet,
                event["content"].as_str()?,
            )
            .ok()?;
            match opened.payload {
                Payload::FixedSigning { unsigned_txid, .. }
                | Payload::PsbtWithTerms { unsigned_txid, .. }
                    if unsigned_txid == f.txid =>
                {
                    Some(id.clone())
                }
                _ => None,
            }
        })
        .collect::<BTreeSet<_>>();
    assert!(!hidden.is_empty());
    f.history.lock().unwrap().hidden.extend(hidden.clone());
    readiness_retire_peer(&mut f, 2);
    let notice = f.members[2].ledger.tally_supply().unwrap().notices[&header].clone();
    let mut ids = Vec::new();
    for head in [&notice.activation, &notice.retirement] {
        let original = crate::envelope::tally::open_original(
            &f.members[2].ledger.tally_checkpoint_event(head).unwrap(),
            &f.members[2].stream,
            &policy,
            2,
            f.members[2].publisher.public(),
            crate::socket::event::Window {
                table_created: 1,
                backdate_margin: 0,
                now: f.now,
            },
        )
        .unwrap();
        let wrapped = crate::envelope::build::wrap_retained_seal(
            &f.members[2].stream,
            &f.members[2].publisher,
            &policy.wallet,
            original.seal(),
            f.now,
            &mut OsEntropy,
        )
        .unwrap();
        let event: Value = serde_json::from_slice(&wrapped.event).unwrap();
        f.history
            .lock()
            .unwrap()
            .events
            .insert(crate::socket::event::lower_hex(&wrapped.id), event);
        ids.push(wrapped.id);
    }
    for _ in 0..60 {
        f.now += 1;
        tick(&mut f.members[3], &f.wallet, &f.history, None, f.now);
        if ids.iter().all(|id| f.members[3].ledger.seen(id).unwrap()) {
            break;
        }
    }
    assert!(ids.iter().all(|id| f.members[3].ledger.seen(id).unwrap()));
    assert!(f.members[3].ledger.motion(&f.txid).unwrap().is_none());
    let (_, heads) = f.members[3]
        .ledger
        .tally_session_heads(&policy, &f.members[3].stream, 2)
        .unwrap();
    assert_eq!(
        tally_witness::resource(&policy, &offer.header, 1, checked.id(), [9; 32], &heads).unwrap(),
        Resource::Unavailable(Reason::Retired)
    );
    // Cached offers now retain activation/omission even before a manifest is
    // admitted. Explicitly lose only this optional owner evidence to exercise
    // recovery of already-seen originals; keep the cursor and private journal.
    f.members[3].ledger.connection().execute_batch(
        "DELETE FROM peer_sql_charges WHERE id IN (SELECT id FROM tally_session_evidence_heads WHERE scope IN (SELECT id FROM tally_session_evidence_scopes WHERE owner=2));
         DELETE FROM peer_sql_charges WHERE id IN (SELECT id FROM tally_session_evidence_scopes WHERE owner=2);
         DELETE FROM tally_session_evidence_heads WHERE scope IN (SELECT id FROM tally_session_evidence_scopes WHERE owner=2);
         DELETE FROM tally_session_evidence_scopes WHERE owner=2;"
    ).unwrap();
    let (_, heads) = f.members[3]
        .ledger
        .tally_session_heads(&policy, &f.members[3].stream, 2)
        .unwrap();
    assert_eq!(
        tally_witness::resource(&policy, &offer.header, 1, checked.id(), [9; 32], &heads).unwrap(),
        Resource::Unknown(Reason::EvidenceMissing)
    );
    let cursor = f.members[3].ledger.cursor(Plane::Table).unwrap();
    f.history
        .lock()
        .unwrap()
        .hidden
        .retain(|id| !hidden.contains(id));
    f.members[3]
        .courier
        .begin_fresh_observation(77, f.now)
        .unwrap();
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let mut restored = false;
    for _ in 0..100 {
        f.now += 1;
        tick(
            &mut f.members[3],
            &f.wallet,
            &f.history,
            Some(f.txid),
            f.now,
        );
        if f.members[3].ledger.motion(&f.txid).unwrap().is_none() {
            continue;
        }
        let (_, heads) = f.members[3]
            .ledger
            .tally_session_heads(&policy, &f.members[3].stream, 2)
            .unwrap();
        if tally_witness::resource(&policy, &offer.header, 1, checked.id(), [9; 32], &heads)
            .unwrap()
            == Resource::Unavailable(Reason::Retired)
        {
            restored = true;
            break;
        }
    }
    assert!(
        restored,
        "automatic repair did not revisit the authenticated seen checkpoint pair"
    );
    assert!(f.members[3].ledger.cursor(Plane::Table).unwrap() >= cursor);
    assert!(ids.iter().all(|id| f.members[3].ledger.seen(id).unwrap()));
    assert!(f.members[3]
        .ledger
        .exact_authorization(&f.txid)
        .unwrap()
        .is_none());
    assert!(capture.entries().is_empty());
    let status = f.members[3].tally_repair_status(&f.txid).unwrap();
    assert!(status.evidence > 0);
    assert!(matches!(
        status.state,
        crate::table::member::TallyRepairState::Reading
            | crate::table::member::TallyRepairState::Finished
    ));
    let first = f.members[3]
        .request_tally_repair(&f.wallet, &f.txid)
        .unwrap();
    let same = f.members[3]
        .request_tally_repair(&f.wallet, &f.txid)
        .unwrap();
    assert_eq!(first, same);
    // Lose only the rebuildable SQL evidence, then reopen its ledger and the
    // process-local repair/courier state. Protected nonce and admission history
    // remains intact. Seen wraps and the cursor must not prevent reconstruction.
    f.members[3].tally_interrupt_repair();
    f.members[3].ledger.connection().execute_batch(
        "DELETE FROM peer_sql_charges WHERE id IN (SELECT id FROM tally_session_evidence_heads);
         DELETE FROM peer_sql_charges WHERE id IN (SELECT id FROM tally_session_evidence_scopes);
         DELETE FROM tally_session_evidence_heads;
         DELETE FROM tally_session_evidence_scopes;"
    ).unwrap();
    restart(
        &mut f.members[3],
        &f.layouts[3],
        "tally-public-repair-reopen",
    );
    let m = &mut f.members[3];
    m.tally = Some(crate::table::member::tally::State::new(policy.clone()));
    m.courier = Member::courier_for(
        Plane::Table,
        &m.identity,
        m.table_root,
        m.publisher.public(),
        m.publishers.clone(),
        &m.relays,
        &m.ledger,
        f.now,
    )
    .unwrap()
    .1;
    m.set_transport_authority(Authority::adopted());
    assert_eq!(
        m.tally_repair_status(&f.txid).unwrap().state,
        crate::table::member::TallyRepairState::NotRequested
    );
    let (_, heads) = m.ledger.tally_session_heads(&policy, &m.stream, 2).unwrap();
    assert!(heads.is_empty());
    assert!(ids.iter().all(|id| m.ledger.seen(id).unwrap()));
    // No incoming manifest and no manual request: startup owns discovery.
    restored = false;
    for _ in 0..100 {
        f.now += 1;
        tick(
            &mut f.members[3],
            &f.wallet,
            &f.history,
            Some(f.txid),
            f.now,
        );
        let (_, heads) = f.members[3]
            .ledger
            .tally_session_heads(&policy, &f.members[3].stream, 2)
            .unwrap();
        if tally_witness::resource(&policy, &offer.header, 1, checked.id(), [9; 32], &heads)
            .unwrap()
            == Resource::Unavailable(Reason::Retired)
        {
            restored = true;
            break;
        }
    }
    assert!(
        restored,
        "startup repair could not reconstruct surviving public proofs"
    );
    assert!(f.members[3].ledger.cursor(Plane::Table).unwrap() >= cursor);
    assert!(f.members[3]
        .ledger
        .exact_authorization(&f.txid)
        .unwrap()
        .is_none());
    assert!(capture.entries().is_empty());

    drop(f.members);
    for layout in f.layouts {
        std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
    }
}

#[test]
fn tally_repair_timeout_and_priority_interrupt_never_certify_an_old_observation() {
    use crate::table::member::TallyRepairState;
    let mut f = approval_fixture();
    f.members[1]
        .request_tally_repair(&f.wallet, &f.txid)
        .unwrap();
    f.members[1]
        .tally_repair_turn(&f.wallet, f.now, Some(crate::elapsed::Deadline::expired()))
        .unwrap();
    assert_eq!(
        f.members[1].tally_repair_status(&f.txid).unwrap().state,
        TallyRepairState::Queued,
        "an exhausted pump budget started a fresh repair"
    );
    f.members[1]
        .tally_repair_turn(&f.wallet, f.now, None)
        .unwrap();
    assert_eq!(
        f.members[1].tally_repair_status(&f.txid).unwrap().state,
        TallyRepairState::Reading
    );
    let sequence = f.members[1].ledger.next_signing_observation().unwrap();
    assert!(f.members[1]
        .courier
        .observation_progress(sequence)
        .is_some());
    f.members[1].tally_interrupt_repair();
    assert_eq!(
        f.members[1].tally_repair_status(&f.txid).unwrap().state,
        TallyRepairState::Incomplete
    );
    assert!(f.members[1]
        .courier
        .observation_progress(sequence)
        .is_none());
    assert_eq!(
        f.members[1].ledger.next_signing_observation().unwrap(),
        sequence,
        "repair cannot consume or forge a protected signing-delivery record"
    );
    f.members[1]
        .courier
        .begin_fresh_observation(sequence, f.now + 1)
        .unwrap();
    let fresh = f.members[1].courier.observation_progress(sequence).unwrap();
    assert_eq!(fresh.processed_routes, 0);
    f.members[1]
        .request_tally_repair(&f.wallet, &f.txid)
        .unwrap();
    f.members[1].tally_test_expire_repair();
    f.members[1]
        .tally_repair_turn(&f.wallet, f.now + 2, None)
        .unwrap();
    assert_eq!(
        f.members[1].tally_repair_status(&f.txid).unwrap().state,
        TallyRepairState::Incomplete
    );
    for offset in 3..8 {
        f.members[1]
            .tally_repair_turn(&f.wallet, f.now + offset, None)
            .unwrap();
        assert_eq!(
            f.members[1].tally_repair_status(&f.txid).unwrap().state,
            TallyRepairState::Incomplete,
            "startup discovery silently renewed an expired explicit check"
        );
    }
    assert_eq!(
        f.members[1].ledger.tally_next_repair_payment(None).unwrap(),
        Some(f.txid)
    );
    assert_eq!(
        f.members[1]
            .ledger
            .tally_next_repair_payment(Some(f.txid))
            .unwrap(),
        None,
        "startup cursor must finish instead of wrapping forever"
    );
    assert!(f.members[1]
        .ledger
        .exact_authorization(&f.txid)
        .unwrap()
        .is_none());
    drop(f.members);
    for l in f.layouts {
        std::fs::remove_dir_all(l.database.parent().unwrap()).unwrap();
    }
}

#[test]
fn tally_repair_scope_excludes_manifest_replay_and_budget_exhaustion_stays_incomplete() {
    use crate::table::member::TallyRepairState;
    let mut f = approval_fixture();
    f.members[1]
        .request_tally_repair(&f.wallet, &f.txid)
        .unwrap();
    f.members[1]
        .tally_repair_turn(&f.wallet, f.now, None)
        .unwrap();
    let originals = f.members[1].ledger.retained_artifacts(&f.txid).unwrap();
    assert!(!originals.is_empty());
    let mut tested = false;
    for original in originals {
        let opened = crate::envelope::open::open_seal(
            &f.members[1].stream,
            &f.members[1].identity.wallet_id,
            &original.seal_json,
        )
        .unwrap();
        if let Payload::FixedSigning { body, .. } = &opened.payload {
            if crate::motion::sign_protocol::Fragment::decode(body).is_ok() {
                assert_eq!(
                    f.members[1]
                        .tally
                        .as_mut()
                        .unwrap()
                        .repair
                        .active
                        .as_mut()
                        .unwrap()
                        .matches([0; 32], &opened),
                    std::task::Poll::Ready(false)
                );
                tested = true;
            }
        }
    }
    assert!(
        tested,
        "fixture must hold real authenticated proposal originals"
    );
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    f.members[1].tally_test_repair_event_limit(1);
    for _ in 0..30 {
        f.now += 1;
        tick(
            &mut f.members[1],
            &f.wallet,
            &f.history,
            Some(f.txid),
            f.now,
        );
        if f.members[1].tally_repair_status(&f.txid).unwrap().state == TallyRepairState::Incomplete
        {
            break;
        }
    }
    assert_eq!(
        f.members[1].tally_repair_status(&f.txid).unwrap().state,
        TallyRepairState::Incomplete
    );
    assert!(f.members[1]
        .ledger
        .exact_authorization(&f.txid)
        .unwrap()
        .is_none());
    assert!(capture.entries().is_empty());
    drop(f.members);
    for l in f.layouts {
        std::fs::remove_dir_all(l.database.parent().unwrap()).unwrap();
    }
}

fn ready_storage_completion_fixture() -> (
    ApprovalFixture,
    crate::motion::signing_context::Checked,
    [u8; 32],
) {
    ready_storage_completion_fixture_from(approval_fixture())
}
fn ready_storage_completion_fixture_mode(
    musig: bool,
) -> (
    ApprovalFixture,
    crate::motion::signing_context::Checked,
    [u8; 32],
) {
    let setup = if musig {
        setup_mode(true)
    } else {
        setup_quorum(2, 2)
    };
    ready_storage_completion_fixture_from(approval_fixture_from_setup(setup, None))
}
fn ready_storage_completion_fixture_from<W: WalletView>(
    mut f: ApprovalFixture<W>,
) -> (
    ApprovalFixture<W>,
    crate::motion::signing_context::Checked,
    [u8; 32],
) {
    let checked = f.members[1]
        .fixed_held_session(&f.wallet, &f.txid)
        .unwrap()
        .unwrap();
    let groups = checked
        .manifest()
        .groups
        .iter()
        .filter(|g| g.mask & 2 != 0)
        .map(|g| g.mask)
        .collect::<Vec<_>>();
    let id = checked.plan(1, &groups).unwrap().id().unwrap();
    let review = f.members[1].review_motion(&f.wallet, &f.txid).unwrap();
    f.members[1]
        .commit_approval(&f.wallet, &Chain, &review, f.now)
        .unwrap();
    for _ in 0..60 {
        f.now += 1;
        tick(
            &mut f.members[1],
            &f.wallet,
            &f.history,
            Some(f.txid),
            f.now,
        );
        if f.members[1].tally_test_private_ready() {
            return (f, checked, id);
        }
    }
    panic!("original private continuation was not confirmed");
}

// Explicit fixture host: exercise the production owned-job API, never insert
// a synchronous fallback into Member or renew its original deadline.
fn run_receive(member: &mut Member, wallet: &impl WalletView) -> Result<Option<Drive>, DriveError> {
    let original_deadline = member.tally_receive_deadline();
    if let Some(end) = original_deadline {
        let execution = crate::store::TallyIntakeExecution::test_new(
            member.runtime_scope().unwrap(),
            end,
            crate::store::TallyIntakeExecution::MAX_RECEIVE_STAGES,
        );
        member.retain_tally_receive_execution(&execution).unwrap();
        member.run_tally_receive(
            wallet,
            execution,
            &crate::store::TallyIntakeExecution::test_admission(),
        );
    }
    let result = member.take_tally_receive_result().transpose();
    if let Err(error) = &result {
        if std::env::var_os("MDK_TALLY_REFUSALS").is_some() {
            // Observe only after the original result is adopted. No replay,
            // renewal, reconciliation, swallowing or reclassification of it.
            eprintln!(
                "Fixture original receive outcome: seat={} error={error:?} deadline={:?} drained={} member={:?} ledger={:?} retained_receipts_accounted={:?}",
                member.identity.my_slot,
                original_deadline.map(crate::elapsed::Deadline::remaining),
                member.tally_receive_drained(),
                member.ensure_usable(),
                member.ledger.ensure_usable(),
                member.receive_receipts.as_ref().map(crate::store::TallyIntakeReceipts::accounted),
            );
        }
    }
    result
}
fn run_peer(member: &mut Member) {
    if let Some(end) = member.tally_proposer_queue_deadline() {
        let execution =
            crate::store::TallyIntakeExecution::test_new(member.runtime_scope().unwrap(), end, 1);
        member
            .retain_tally_proposer_queue_execution(&execution)
            .unwrap();
        member.run_tally_proposer_queue(
            execution,
            &crate::store::TallyIntakeExecution::test_admission(),
        );
    }
    if let Some(end) = member.tally_peer_storage_deadline() {
        let execution =
            crate::store::TallyIntakeExecution::test_new(member.runtime_scope().unwrap(), end, 2);
        member.retain_tally_peer_execution(&execution).unwrap();
        member.run_tally_peer_storage(
            execution,
            &crate::store::TallyIntakeExecution::test_admission(),
        );
    }
}

/// Drive only the original approval's public continuation. This does not tick
/// chain time, recreate consent or extend any protocol/command deadline.
fn drain_public_approval(
    member: &mut Member,
    review: &ReviewedPayment,
    checked: &crate::motion::signing_context::Checked,
    groups: &[u32],
    now: u64,
) -> Result<crate::store::fixed_acts::Act, SpendError> {
    for _ in 0..4096 {
        drain_storage(member)?;
        if let Some(act) = member.tally_prepare_approval(review, checked, groups, now)? {
            return Ok(act);
        }
    }
    panic!("original public approval did not finish");
}

#[track_caller]
fn drain_storage(member: &mut Member) -> Result<(), SpendError> {
    let caller = std::panic::Location::caller();
    let started = Instant::now();
    let until = crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap();
    let mut polls = 0_usize;
    loop {
        run_peer(member);
        polls += 1;
        match member.poll_tally_storage_completion() {
            Ok(true) => return Ok(()),
            Ok(false) => {
                if until.remaining().is_err() {
                    // Failure-only scheduling metadata. No ledger read, private
                    // operation, adopted receipt or renewed deadline.
                    #[cfg(any(test, feature = "test-support"))]
                    let stage = member.tally_test_signing_stage();
                    #[cfg(not(any(test, feature = "test-support")))]
                    let stage = "test_support_disabled";
                    let ready = member.tally_storage_completion_ready();
                    panic!(
                        "Fixture storage completion expired: seat={} caller={caller} elapsed_ms={} polls={polls} receive_pending={} stage={stage} storage_ready={ready:?} peer_pending={} queue_pending={}",
                        member.identity.my_slot,
                        started.elapsed().as_millis(),
                        member.receive_job.is_some(),
                        member.tally_peer_storage_deadline().is_some(),
                        member.tally_proposer_queue_deadline().is_some(),
                    );
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(e) => return Err(e),
        }
    }
}

#[test]
fn tally_member_entry_completion_survives_disconnect_without_private_reentry() {
    let (mut f, checked, id) = ready_storage_completion_fixture();
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let m = &mut f.members[1];
    let _ = m.snapshot_at(f.now);
    let (lane, observed, release) = crate::store::orderings::journal_worker::Reservation::gated();
    m.tally_test_begin_entry(&checked, lane);
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(m.take_tally_public_completion().is_none());
    m.clear_tally_chain();
    m.set_transport_authority(Authority::adopted());
    for _ in 0..20 {
        assert!(!m.poll_tally_storage_completion().unwrap());
        // Even an expired host turn yields before asking the busy store for
        // payment configuration or chain facts; it must not poison the writer.
        let turn = m
            .drive_once_until(&f.wallet, &At, f.now, crate::elapsed::Deadline::expired())
            .unwrap();
        assert!(turn.cooperative_yield);
        let snapshot = m.snapshot_at(f.now);
        assert!(snapshot.storage_pending && !snapshot.reopen_required);
    }
    release.send(()).unwrap();
    drain_storage(m).unwrap();
    let state = m.ledger.fixed_act(id).unwrap().tally.unwrap();
    assert_eq!(state.entered, 1);
    assert!(state.saved.is_empty());
    assert!(!m.tally_test_private_ready());
    assert!(m.tally_test_compute_save(&checked).is_err());
    assert!(capture.entries().is_empty());
    assert!(m.ensure_usable().is_ok());
}

#[test]
fn tally_member_saved_completion_survives_disconnect_and_missing_chain() {
    let (mut f, checked, id) = ready_storage_completion_fixture();
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let m = &mut f.members[1];
    let (lane, observed, release) = crate::store::orderings::journal_worker::Reservation::gated();
    m.tally_test_begin_entry(&checked, lane);
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    release.send(()).unwrap();
    drain_storage(m).unwrap();
    sample(m, 150);
    m.tally_test_compute_save(&checked).unwrap();
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(capture.entries().len(), 1);
    m.clear_tally_chain();
    m.set_transport_authority(Authority::adopted());
    assert!(!m.poll_tally_storage_completion().unwrap());
    release.send(()).unwrap();
    drain_storage(m).unwrap();
    let state = m.ledger.fixed_act(id).unwrap().tally.unwrap();
    assert_eq!(state.entered, 1);
    assert_eq!(state.saved.len(), 1);
    assert!(!m.tally_test_private_ready());
    assert!(m.tally_test_compute_save(&checked).is_err());
    assert_eq!(capture.entries().len(), 1);
    assert!(m.ensure_usable().is_ok());
}

#[test]
fn tally_member_failed_save_retains_public_completion_outside_live_owner() {
    let (mut f, checked, id) = ready_storage_completion_fixture();
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let m = &mut f.members[1];
    let (lane, observed, release) = crate::store::orderings::journal_worker::Reservation::gated();
    m.tally_test_begin_entry(&checked, lane);
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    release.send(()).unwrap();
    drain_storage(m).unwrap();
    sample(m, 150);
    m.tally_test_compute_save(&checked).unwrap();
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    m.clear_tally_chain();
    m.set_transport_authority(Authority::adopted());
    // The test gate panics before Saved I/O when disconnected. The public
    // result is held by Member state and cannot disappear with this worker.
    drop(release);
    assert!(matches!(
        drain_storage(m),
        Err(SpendError::Store(LedgerError::ReopenRequired))
    ));
    for _ in 0..3 {
        assert!(m.tally_test_public_held());
        m.set_transport_authority(Authority::adopted());
        assert!(matches!(
            m.poll_tally_storage_completion(),
            Err(SpendError::Store(LedgerError::ReopenRequired))
        ));
    }
    assert!(m.snapshot_at(f.now).reopen_required);
    let public = m.take_tally_public_completion().unwrap();
    assert!(m.take_tally_public_completion().is_none());
    restart(m, &f.layouts[1], "tally-completion-held-reopen");
    m.clear_tally_chain();
    m.frost_share = None;
    // Public reconciliation is independent of both chain freshness and custody.
    public.reconcile(m).unwrap();
    public.reconcile(m).unwrap();
    let saved = m.ledger.fixed_act(id).unwrap().tally.unwrap();
    assert_eq!(saved.entered, 1);
    assert_eq!(saved.saved.len(), 1);
    assert_eq!(capture.entries().len(), 1);
    // A different member/history cannot adopt this output.
    assert!(public.reconcile(&mut f.members[2]).is_err());
}

#[test]
fn tally_member_full_saved_completion_releases_signing_slot_before_public_recovery() {
    let (mut f, checked, id) = ready_storage_completion_fixture();
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let m = &mut f.members[1];
    let groups = checked
        .plan(
            1,
            &checked
                .manifest()
                .groups
                .iter()
                .filter(|g| g.mask & 2 != 0)
                .map(|g| g.mask)
                .collect::<Vec<_>>(),
        )
        .unwrap()
        .groups;
    let components = m
        .ledger
        .fixed_act(id)
        .unwrap()
        .tally
        .unwrap()
        .components
        .len();
    for ordinal in 0..components {
        sample(m, 150);
        let (lane, observed, release) =
            crate::store::orderings::journal_worker::Reservation::gated();
        m.tally_test_begin_entry(&checked, lane);
        observed.recv_timeout(Duration::from_secs(2)).unwrap();
        release.send(()).unwrap();
        drain_storage(m).unwrap();
        sample(m, 150);
        m.tally_test_compute_save(&checked).unwrap();
        observed.recv_timeout(Duration::from_secs(2)).unwrap();
        m.clear_tally_chain();
        release.send(()).unwrap();
        drain_storage(m).unwrap();
        assert_eq!(m.tally_test_signing_pending(), ordinal + 1 < components,
            "a fully saved vector must release the active signing slot before a later public recovery turn");
    }
    m.frost_share = None;
    assert_eq!(capture.entries().len(), components);
    // Public recovery checks one saved partial per turn and starts the write
    // only after the last one.
    for checked_partials in 1..=components {
        assert!(m
            .tally_approval(&checked, &groups, f.now)
            .unwrap()
            .is_none());
        assert_eq!(
            m.tally_test_public_approval_pending(),
            checked_partials == components
        );
    }
    drain_storage(m).unwrap();
    let recovered = m.tally_approval(&checked, &groups, f.now).unwrap().unwrap();
    assert!(recovered.result.is_some());
    assert_eq!(capture.entries().len(), components);
    assert!(!m.tally_test_signing_pending());
}

#[test]
fn tally_member_controller_yields_during_entering_and_saved_without_busy_reads() {
    let (mut f, _checked, id) = ready_storage_completion_fixture();
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let m = &mut f.members[1];
    let (lane, observed, release) = crate::store::orderings::journal_worker::Reservation::gated();
    m.tally_test_next_lane(lane);
    sample(m, 150);
    fn drive_to_write(
        member: &mut Member,
        wallet: &impl WalletView,
        now: u64,
        observed: &std::sync::mpsc::Receiver<()>,
    ) -> Drive {
        // Current production reads custody/domain material asynchronously before
        // entry and compute. Drive those continuations under one fixed deadline;
        // a single turn no longer implies the journal write has been dispatched.
        let end = crate::elapsed::Deadline::after(Duration::from_secs(2)).unwrap();
        loop {
            assert!(
                end.remaining().is_ok(),
                "controller did not reach the write gate"
            );
            if member.poll_tally_storage_completion().unwrap()
                && member.tally_chain_refresh_needed().unwrap()
            {
                sample(member, 150);
            }
            let turn = member.drive_once_until(wallet, &At, now, end).unwrap();
            run_receive(member, wallet).unwrap();
            if observed.try_recv().is_ok() {
                assert!(
                    end.remaining().is_ok(),
                    "controller blocked on a gated write"
                );
                return turn;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    let turn = drive_to_write(m, &f.wallet, f.now, &observed);
    assert!(turn.cooperative_yield && m.storage_pending());
    for _ in 0..20 {
        let turn = m
            .drive_once_until(&f.wallet, &At, f.now, crate::elapsed::Deadline::expired())
            .unwrap();
        assert!(turn.cooperative_yield && m.snapshot_at(f.now).storage_pending);
        assert!(capture.entries().is_empty());
    }
    release.send(()).unwrap();
    drain_storage(m).unwrap();
    sample(m, 150);
    let turn = drive_to_write(m, &f.wallet, f.now, &observed);
    assert!(turn.cooperative_yield && m.storage_pending());
    assert_eq!(capture.entries().len(), 1);
    m.clear_tally_chain();
    m.set_transport_authority(Authority::adopted());
    let turn = m
        .drive_once_until(&f.wallet, &At, f.now, crate::elapsed::Deadline::expired())
        .unwrap();
    assert!(turn.cooperative_yield && !m.snapshot_at(f.now).reopen_required);
    release.send(()).unwrap();
    // The expired budget and missing chain do not prevent public completion.
    let until = crate::elapsed::Deadline::after(Duration::from_secs(2)).unwrap();
    while m.storage_pending() {
        m.drive_once_until(&f.wallet, &At, f.now, crate::elapsed::Deadline::expired())
            .unwrap();
        assert!(until.remaining().is_ok());
        std::thread::sleep(Duration::from_millis(1));
    }
    let state = m.ledger.fixed_act(id).unwrap().tally.unwrap();
    assert_eq!(state.entered, 1);
    assert_eq!(state.saved.len(), 1);
    assert_eq!(capture.entries().len(), 1);
    assert!(m.ensure_usable().is_ok());
}

#[test]
fn tally_member_paused_entered_vector_releases_scheduler_without_private_reentry() {
    let (mut f, checked, id) = ready_storage_completion_fixture();
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let m = &mut f.members[1];
    let (lane, observed, release) = crate::store::orderings::journal_worker::Reservation::gated();
    m.tally_test_next_lane(lane);
    sample(m, 150);
    // Nonce-domain reads now yield before Entering. Service that same attempt
    // through the real driver, keeping one chain sample and one turn deadline.
    let deadline = crate::elapsed::Deadline::after(Duration::from_secs(2)).unwrap();
    loop {
        m.drive_once_until(&f.wallet, &At, f.now, deadline).unwrap();
        run_receive(m, &f.wallet).unwrap();
        if observed.try_recv().is_ok() {
            break;
        }
        assert!(
            deadline.remaining().is_ok(),
            "original Entering write did not start"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    release.send(()).unwrap();
    drain_storage(m).unwrap();
    m.ledger.pause_dispatch(&f.txid, [19; 32]).unwrap();
    sample(m, 150);
    m.drive_once_until(
        &f.wallet,
        &At,
        f.now,
        crate::elapsed::Deadline::after(Duration::from_secs(2)).unwrap(),
    )
    .unwrap();
    run_receive(m, &f.wallet).unwrap();
    assert!(m.tally_private_target().unwrap().is_none());
    assert!(!m.tally_test_private_ready());
    assert!(m.tally_test_compute_save(&checked).is_err());
    let state = m.ledger.fixed_act(id).unwrap().tally.unwrap();
    assert_eq!(state.entered, 1);
    assert!(state.saved.is_empty());
    assert!(capture.entries().is_empty());
    assert!(m.ensure_usable().is_ok());
}

fn drain_retirement(
    retired: &mut crate::table::member::TallyRetirement,
) -> crate::table::member::TallyRetirementStatus {
    use crate::table::member::TallyRetirementStatus;
    let until = crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap();
    loop {
        let status = retired.poll();
        if status != TallyRetirementStatus::Pending {
            return status;
        }
        assert!(until.remaining().is_ok());
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn tally_retirement_entry_keeps_original_lease_until_completion_without_scalar() {
    use crate::table::member::TallyRetirementStatus as R;
    let (mut f, checked, id) = ready_storage_completion_fixture();
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let (lane, observed, release) = crate::store::orderings::journal_worker::Reservation::gated();
    f.members[1].tally_test_begin_entry(&checked, lane);
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    let started = Instant::now();
    let mut retired = f.members.remove(1).retire_tally_completion().unwrap();
    assert!(started.elapsed() < Duration::from_secs(1));
    for _ in 0..10 {
        assert_eq!(retired.poll(), R::Pending);
        assert!(matches!(
            Ledger::open(&f.layouts[1], &mut OsEntropy),
            Err(crate::store::open::OpenRefusal::AlreadyLeased)
        ));
        assert!(retired.reconcile(&mut f.members[0]).is_err());
    }
    release.send(()).unwrap();
    assert_eq!(drain_retirement(&mut retired), R::Released);
    assert_eq!(retired.poll(), R::Released);
    assert!(!retired.has_public_result());
    let ledger = Ledger::open(&f.layouts[1], &mut OsEntropy).unwrap();
    let act = ledger.fixed_act(id).unwrap().tally.unwrap();
    assert_eq!(act.entered, 1);
    assert!(act.saved.is_empty());
    assert!(capture.entries().is_empty());
}

fn retire_computed_component(fail_write: bool) {
    use crate::table::member::TallyRetirementStatus as R;
    let (mut f, checked, id) = ready_storage_completion_fixture();
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let (lane, observed, release) = crate::store::orderings::journal_worker::Reservation::gated();
    let member = &mut f.members[1];
    member.tally_test_begin_entry(&checked, lane);
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    release.send(()).unwrap();
    drain_storage(member).unwrap();
    sample(member, 150);
    member.tally_test_compute_save(&checked).unwrap();
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(capture.entries().len(), 1);
    let mut retired = f.members.remove(1).retire_tally_completion().unwrap();
    assert_eq!(retired.poll(), R::Pending);
    assert!(matches!(
        Ledger::open(&f.layouts[1], &mut OsEntropy),
        Err(crate::store::open::OpenRefusal::AlreadyLeased)
    ));
    if fail_write {
        drop(release);
    } else {
        release.send(()).unwrap();
    }
    let expected = if fail_write {
        R::ReopenRequired
    } else {
        R::Released
    };
    assert_eq!(drain_retirement(&mut retired), expected);
    assert_eq!(retired.poll(), expected);
    assert_eq!(retired.has_public_result(), fail_write);
    let ledger = Ledger::open(&f.layouts[1], &mut OsEntropy).unwrap();
    let act = ledger.fixed_act(id).unwrap().tally.unwrap();
    assert_eq!(act.entered, 1);
    assert_eq!(act.saved.len(), usize::from(!fail_write));
    if fail_write {
        let recipient = &mut f.members[0];
        let before = recipient.ledger.fixed_test_journal().journal_bytes();
        assert!(retired.reconcile(recipient).is_err());
        assert_eq!(
            recipient.ledger.fixed_test_journal().journal_bytes(),
            before
        );
        // Public reconciliation depends on the reopened original history, not
        // on the old signer, its chain observation or its live transport.
        recipient.ledger = ledger;
        recipient.clear_tally_chain();
        recipient.frost_share = None;
        retired.reconcile(recipient).unwrap();
        let once = recipient.ledger.fixed_test_journal().journal_bytes();
        retired.reconcile(recipient).unwrap();
        assert_eq!(recipient.ledger.fixed_test_journal().journal_bytes(), once);
        assert_eq!(
            recipient
                .ledger
                .fixed_act(id)
                .unwrap()
                .tally
                .unwrap()
                .saved
                .len(),
            1
        );
    }
    assert_eq!(capture.entries().len(), 1);
}

#[test]
fn tally_retirement_saved_write_completes_after_last_session_owner_drops() {
    retire_computed_component(false);
}

#[test]
fn tally_retirement_failed_saved_write_survives_owner_release_and_wrong_history() {
    retire_computed_component(true);
}

fn retirement_service_finishes_without_reopening_old_wallet(fail_save: Option<bool>) {
    use crate::table::member::{TallySessionRefusal, TallySessionRegistry};
    let (mut f, checked, id) = ready_storage_completion_fixture();
    let registry = TallySessionRegistry::with_limit(1).unwrap();
    let home = f.layouts[1].database.parent().unwrap();
    let other = home.join("different-wallet");
    let permit = registry.claim(home).unwrap();
    let completion_storage = permit.test_completion_storage();
    let mut member = permit.attach(f.members.remove(1)).unwrap();
    assert_eq!(member.test_completion_storage(), completion_storage);
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let (lane, observed, release) = crate::store::orderings::journal_worker::Reservation::gated();
    member.tally_test_begin_entry(&checked, lane);
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    if fail_save.is_some() {
        release.send(()).unwrap();
        drain_storage(&mut member).unwrap();
        sample(&mut member, 150);
        member.tally_test_compute_save(&checked).unwrap();
        observed.recv_timeout(Duration::from_secs(2)).unwrap();
    }
    drop(member);
    assert!(matches!(
        registry.claim(&other),
        Err(TallySessionRefusal::Capacity)
    ));
    assert!(matches!(
        Ledger::open(&f.layouts[1], &mut OsEntropy),
        Err(crate::store::open::OpenRefusal::AlreadyLeased)
    ));
    if fail_save == Some(true) {
        drop(release);
    } else {
        release.send(()).unwrap();
    }
    let until = crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap();
    // No claim/poll against the original home: the pre-reserved native service
    // must drain its receipt and release its lease/worker by itself.
    let ledger = loop {
        match Ledger::open(&f.layouts[1], &mut OsEntropy) {
            Ok(ledger) => break ledger,
            Err(crate::store::open::OpenRefusal::AlreadyLeased) => {
                assert!(until.remaining().is_ok());
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(error) => panic!("unexpected reopen refusal: {error:?}"),
        }
    };
    let act = ledger.fixed_act(id).unwrap().tally.unwrap();
    assert_eq!(act.entered, 1);
    assert_eq!(act.saved.len(), usize::from(fail_save == Some(false)));
    assert_eq!(capture.entries().len(), usize::from(fail_save.is_some()));
    if fail_save == Some(true) {
        assert!(matches!(
            registry.claim(&other),
            Err(TallySessionRefusal::Capacity)
        ));
        let claim = || loop {
            match registry.claim(home) {
                Ok(permit) => {
                    assert_eq!(permit.test_completion_storage(), completion_storage);
                    break permit;
                }
                Err(TallySessionRefusal::Busy) => {
                    assert!(until.remaining().is_ok());
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(error) => panic!("lost original recovery slot: {error:?}"),
            }
        };
        // An abandoned constructor and a wrong-history candidate both retain
        // the original public output, with no capacity eviction.
        drop(claim());
        assert!(claim().attach(f.members.pop().unwrap()).is_err());
        assert!(matches!(
            registry.claim(&other),
            Err(TallySessionRefusal::Capacity)
        ));
        let mut reopened = f.members.remove(0);
        reopened.ledger = ledger;
        reopened.clear_tally_chain();
        reopened.frost_share = None;
        let recovered = claim().attach(reopened).unwrap();
        assert_eq!(recovered.test_completion_storage(), completion_storage);
        assert_eq!(
            recovered
                .ledger
                .fixed_act(id)
                .unwrap()
                .tally
                .unwrap()
                .saved
                .len(),
            1
        );
        assert_eq!(capture.entries().len(), 1);
        drop(recovered);
    }
    loop {
        match registry.claim(&other) {
            Ok(permit) => {
                drop(permit);
                break;
            }
            Err(TallySessionRefusal::Capacity) => {
                assert!(until.remaining().is_ok());
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(error) => panic!("unexpected admission refusal: {error:?}"),
        }
    }
}

#[test]
fn tally_retirement_service_drains_abandoned_entry_without_scalar_or_reopen() {
    retirement_service_finishes_without_reopening_old_wallet(None);
}
#[test]
fn tally_retirement_service_drains_abandoned_saved_result_and_releases_capacity() {
    retirement_service_finishes_without_reopening_old_wallet(Some(false));
}
#[test]
fn tally_retirement_service_retains_failed_public_result_across_failed_constructors() {
    retirement_service_finishes_without_reopening_old_wallet(Some(true));
}

#[test]
fn tally_checkpoint_member_retirement_keeps_write_but_cannot_publish_after_owner_loss() {
    use crate::table::member::TallyRetirementStatus as R;
    let (mut members, layouts, wallet, _) = setup_mode(true);
    let history = Arc::new(Mutex::new(History::default()));
    attach(&mut members, &history);
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let member = &mut members[1];
    sample(member, 150);
    let policy = member.ledger.tally_policy().unwrap().unwrap();
    let scope = (policy.id().unwrap(), policy.roster[1].0);
    let (lane, observed, release) = crate::store::orderings::journal_worker::Reservation::gated();
    member.tally_test_next_checkpoint_lane(lane);
    let until = crate::elapsed::Deadline::after(Duration::from_secs(10)).unwrap();
    loop {
        if member.poll_tally_storage_completion().unwrap() {
            sample(member, 150);
            member.tally_prime_supply(NOW, None).unwrap();
        }
        if observed.try_recv().is_ok() {
            break;
        }
        assert!(until.remaining().is_ok());
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(member.storage_pending());
    let sent = history.lock().unwrap().events.clone();
    assert!(
        sent.is_empty(),
        "checkpoint must not reach relay before durable receipt"
    );
    for _ in 0..10 {
        let drive = member
            .drive_once_until(&wallet, &At, NOW, crate::elapsed::Deadline::expired())
            .unwrap();
        assert!(drive.cooperative_yield);
        assert!(member.snapshot_at(NOW).storage_pending);
        assert!(!member.poll_tally_storage_completion().unwrap());
    }
    let mut retired = members.remove(1).retire_tally_completion().unwrap();
    assert_eq!(retired.poll(), R::Pending);
    assert!(matches!(
        Ledger::open(&layouts[1], &mut OsEntropy),
        Err(crate::store::open::OpenRefusal::AlreadyLeased)
    ));
    release.send(()).unwrap();
    assert_eq!(drain_retirement(&mut retired), R::Released);
    assert!(!retired.has_public_result());
    assert_eq!(history.lock().unwrap().events, sent);
    assert!(capture.entries().is_empty());
    let reopened = Ledger::open(&layouts[1], &mut OsEntropy).unwrap();
    let slot = reopened.tally_checkpoint_slot(scope).unwrap();
    assert!(slot.prepared.is_some() && slot.confirmed.is_none());
    assert!(reopened
        .tally_supply()
        .unwrap()
        .windows
        .values()
        .all(|window| window.activated.is_none()));
}

#[test]
fn tally_confirmation_member_retirement_keeps_fact_without_activating_supply() {
    use crate::table::member::TallyRetirementStatus as R;
    let (mut members, layouts, wallet, _) = setup_mode(true);
    let history = Arc::new(Mutex::new(History::default()));
    attach(&mut members, &history);
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let member = &mut members[1];
    sample(member, 150);
    let policy = member.ledger.tally_policy().unwrap().unwrap();
    let scope = (policy.id().unwrap(), policy.roster[1].0);
    let (lane, observed, release) = crate::store::orderings::journal_worker::Reservation::gated();
    member.tally_test_next_confirmation_lane(lane);
    let until = crate::elapsed::Deadline::after(Duration::from_secs(3)).unwrap();
    loop {
        // The original checkpoint write must finish before the confirmation
        // exchange can advance; never read the ledger while either is pending.
        if member.poll_tally_storage_completion().unwrap() {
            sample(member, 150);
            member.tally_prime_supply(NOW, None).unwrap();
        }
        if observed.try_recv().is_ok() {
            break;
        }
        assert!(until.remaining().is_ok());
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(member.storage_pending());
    let sent = history.lock().unwrap().events.clone();
    assert!(
        !sent.is_empty(),
        "confirmation follows relay ACK/readback of the original"
    );
    for _ in 0..10 {
        let drive = member
            .drive_once_until(&wallet, &At, NOW, crate::elapsed::Deadline::expired())
            .unwrap();
        assert!(drive.cooperative_yield);
        assert!(member.snapshot_at(NOW).storage_pending);
        assert!(!member.poll_tally_storage_completion().unwrap());
    }
    let mut retired = members.remove(1).retire_tally_completion().unwrap();
    assert_eq!(retired.poll(), R::Pending);
    assert!(matches!(
        Ledger::open(&layouts[1], &mut OsEntropy),
        Err(crate::store::open::OpenRefusal::AlreadyLeased)
    ));
    release.send(()).unwrap();
    assert_eq!(drain_retirement(&mut retired), R::Released);
    assert!(!retired.has_public_result());
    assert_eq!(history.lock().unwrap().events, sent);
    assert!(capture.entries().is_empty());
    let reopened = Ledger::open(&layouts[1], &mut OsEntropy).unwrap();
    let slot = reopened.tally_checkpoint_slot(scope).unwrap();
    assert!(slot.confirmed.is_some());
    assert_eq!(slot.prepared, slot.confirmed);
    let supply = reopened.tally_supply().unwrap();
    assert!(!supply.windows.is_empty());
    assert!(supply
        .windows
        .values()
        .all(|window| window.activated.is_none()));
}

#[test]
fn tally_confirmation_member_disconnect_never_enters_private_signing() {
    let mut f = approval_fixture();
    let checked = f.members[1]
        .fixed_held_session(&f.wallet, &f.txid)
        .unwrap()
        .unwrap();
    let groups = checked
        .manifest()
        .groups
        .iter()
        .filter(|g| g.mask & 2 != 0)
        .map(|g| g.mask)
        .collect::<Vec<_>>();
    let id = checked.plan(1, &groups).unwrap().id().unwrap();
    let review = f.members[1].review_motion(&f.wallet, &f.txid).unwrap();
    f.members[1]
        .commit_approval(&f.wallet, &Chain, &review, f.now)
        .unwrap();
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let member = &mut f.members[1];
    let policy = member.ledger.tally_policy().unwrap().unwrap();
    let scope = (policy.id().unwrap(), policy.roster[1].0);
    let (lane, observed, release) = crate::store::orderings::journal_worker::Reservation::gated();
    member.tally_test_next_confirmation_lane(lane);
    // This watchdog covers real setup/SQL/crypto before the gated confirmation
    // worker is reached. It is not the protocol deadline or a signing permit.
    let until = crate::elapsed::Deadline::after(Duration::from_secs(30)).unwrap();
    loop {
        if member.poll_tally_storage_completion().unwrap() {
            f.now += 1;
            f.history
                .lock()
                .unwrap()
                .time
                .store(f.now, Ordering::Relaxed);
            sample(member, 150);
            member.ledger.musig2_chain_checked(f.txid, true);
            member.drive_once(&f.wallet, &At, f.now).unwrap();
            run_receive(member, &f.wallet).unwrap();
            run_peer(member);
        }
        if observed.try_recv().is_ok() {
            break;
        }
        assert!(until.remaining().is_ok());
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(!member.tally_test_private_ready());
    member.clear_tally_chain();
    member.set_transport_authority(Authority::adopted());
    for _ in 0..10 {
        assert!(!member.poll_tally_storage_completion().unwrap());
        assert!(
            member
                .drive_once_until(&f.wallet, &At, f.now, crate::elapsed::Deadline::expired())
                .unwrap()
                .cooperative_yield
        );
    }
    release.send(()).unwrap();
    drain_storage(member).unwrap();
    let head = member
        .ledger
        .tally_checkpoint_slot(scope)
        .unwrap()
        .confirmed
        .unwrap();
    assert_eq!(
        head.checkpoint().unwrap().plan,
        id,
        "gate must delay this signing checkpoint"
    );
    let act = member.ledger.fixed_act(id).unwrap().tally.unwrap();
    assert_eq!(act.entered, 0);
    assert!(act.saved.is_empty());
    assert!(!member.tally_test_private_ready());
    assert!(member.tally_test_compute_save(&checked).is_err());
    assert!(capture.entries().is_empty());
    assert!(member.ensure_usable().is_ok());
}

#[test]
fn tally_observation_member_retirement_keeps_evidence_without_readback_authority() {
    use crate::table::member::TallyRetirementStatus as R;
    let (mut members, layouts, wallet, _) = setup_mode(true);
    let history = Arc::new(Mutex::new(History::default()));
    attach(&mut members, &history);
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let member = &mut members[1];
    sample(member, 150);
    let policy = member.ledger.tally_policy().unwrap().unwrap();
    let scope = (policy.id().unwrap(), policy.roster[1].0);
    let (lane, observed, release) = crate::store::orderings::journal_worker::Reservation::gated();
    member.tally_test_next_observation_lane(lane);
    let until = crate::elapsed::Deadline::after(Duration::from_secs(3)).unwrap();
    loop {
        // Wait for the actual received original, keeping all ledger reads
        // outside a pending original or observation write.
        if member.poll_tally_storage_completion().unwrap() {
            sample(member, 150);
            member.tally_prime_supply(NOW, None).unwrap();
        }
        if observed.try_recv().is_ok() {
            break;
        }
        assert!(until.remaining().is_ok());
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(member.storage_pending());
    let sent = history.lock().unwrap().events.clone();
    assert!(
        !sent.is_empty(),
        "the observed readback follows original publication"
    );
    for _ in 0..10 {
        let drive = member
            .drive_once_until(&wallet, &At, NOW, crate::elapsed::Deadline::expired())
            .unwrap();
        assert!(drive.cooperative_yield);
        assert!(member.snapshot_at(NOW).storage_pending);
        assert!(!member.poll_tally_storage_completion().unwrap());
    }
    let mut retired = members.remove(1).retire_tally_completion().unwrap();
    assert_eq!(retired.poll(), R::Pending);
    assert!(matches!(
        Ledger::open(&layouts[1], &mut OsEntropy),
        Err(crate::store::open::OpenRefusal::AlreadyLeased)
    ));
    release.send(()).unwrap();
    assert_eq!(drain_retirement(&mut retired), R::Released);
    assert!(!retired.has_public_result());
    assert_eq!(history.lock().unwrap().events, sent);
    assert!(capture.entries().is_empty());
    let reopened = Ledger::open(&layouts[1], &mut OsEntropy).unwrap();
    let slot = reopened.tally_checkpoint_slot(scope).unwrap();
    assert!(slot.confirmed.is_none());
    assert_eq!(
        slot.observed.unwrap().event(),
        slot.prepared.unwrap().event()
    );
    let supply = reopened.tally_supply().unwrap();
    assert!(!supply.windows.is_empty());
    assert!(supply
        .windows
        .values()
        .all(|window| window.activated.is_none()));
}

#[test]
fn tally_worker_member_queued_turn_is_pending_without_store_reads_or_deadline_renewal() {
    let (mut members, _, wallet, _) = setup_mode(true);
    let history = Arc::new(Mutex::new(History::default()));
    attach(&mut members, &history);
    let member = &mut members[0];
    let end = crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap();
    let turn = member.drive_once_until(&wallet, &At, NOW, end).unwrap();
    assert!(turn.cooperative_yield && member.storage_pending());
    assert_eq!(member.tally_receive_deadline(), Some(end));
    let barriers = member.ledger.barriers().count();
    for _ in 0..20 {
        assert!(
            member
                .drive_once_until(
                    &wallet,
                    &At,
                    NOW + 1,
                    crate::elapsed::Deadline::after(Duration::from_secs(30)).unwrap()
                )
                .unwrap()
                .cooperative_yield
        );
        assert!(member.snapshot_at(NOW).storage_pending);
        assert!(!member.poll_tally_storage_completion().unwrap());
        assert_eq!(member.tally_receive_deadline(), Some(end));
    }
    assert_eq!(member.ledger.barriers().count(), barriers);
    run_receive(member, &wallet).unwrap().unwrap();
    drain_storage(member).unwrap();
    assert!(member.take_tally_receive_result().is_none());
    assert!(member.ensure_usable().is_ok());
}

#[test]
fn tally_worker_member_retirement_discards_raw_batch_without_invocation() {
    let (mut members, _, wallet, _) = setup_mode(true);
    let history = Arc::new(Mutex::new(History::default()));
    attach(&mut members, &history);
    let mut member = members.remove(0);
    member
        .drive_once_until(
            &wallet,
            &At,
            NOW,
            crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap(),
        )
        .unwrap();
    assert!(member.tally_receive_deadline().is_some());
    let mut retirement = member.retire_tally_completion().unwrap();
    assert_eq!(
        retirement.poll(),
        crate::table::member::TallyRetirementStatus::ReopenRequired
    );
    assert!(!retirement.has_public_result());
}

#[test]
fn tally_worker_member_refused_native_admission_never_runs_the_received_turn() {
    struct Refused;
    impl crate::store::TallyStorageAdmission for Refused {
        fn invoke(&self, _: &mut dyn FnMut()) -> Result<(), LedgerError> {
            Err(LedgerError::StaleProposal)
        }
    }
    let (mut members, _, wallet, _) = setup_mode(true);
    let history = Arc::new(Mutex::new(History::default()));
    attach(&mut members, &history);
    let member = &mut members[0];
    assert!(member.tally_receive_drained());
    member
        .drive_once_until(
            &wallet,
            &At,
            NOW,
            crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap(),
        )
        .unwrap();
    assert!(!member.tally_receive_drained());
    let barriers = member.ledger.barriers().count();
    let execution = crate::store::TallyIntakeExecution::test_new(
        member.runtime_scope().unwrap(),
        member.tally_receive_deadline().unwrap(),
        128,
    );
    let retained = execution.receipts();
    member.retain_tally_receive_execution(&execution).unwrap();
    member.run_tally_receive(&wallet, execution, &Refused);
    assert!(
        member.storage_pending(),
        "finished raw job still awaits exact result adoption"
    );
    assert!(matches!(
        member.take_tally_receive_result(),
        Some(Err(DriveError::Ledger(LedgerError::StaleProposal)))
    ));
    assert!(matches!(retained.poll(), std::task::Poll::Ready(ref outcomes) if outcomes.is_empty()));
    assert_eq!(member.ledger.barriers().count(), barriers);
    assert!(member.take_tally_receive_result().is_none());
    assert!(member.tally_receive_drained());
    member.ledger.require_reopen();
    assert!(
        !member.tally_receive_drained(),
        "uncertain store is never drained"
    );
}

#[test]
fn tally_worker_retirement_retains_uncertain_projection_and_never_replays_missing_rows() {
    use roundtable_core::runtime::projections::State as ProjectionState;
    for after in [false, true] {
        let (mut members, layouts, _, _) = setup_mode(true);
        let history = Arc::new(Mutex::new(History::default()));
        attach(&mut members, &history);
        let policy = members[1].ledger.tally_policy().unwrap().unwrap();
        let owner = crate::table::tally_supply::Owner::new(&mut OsEntropy).unwrap();
        let checkpoint = owner
            .next_checkpoint(
                &members[1].ledger,
                &policy,
                1,
                &[],
                NOW as u32,
                &mut OsEntropy,
            )
            .unwrap();
        let built = crate::envelope::tally::build_original(
            &members[1].stream,
            &policy,
            1,
            &members[1].seal,
            &members[1].publisher,
            &checkpoint,
            &mut OsEntropy,
        )
        .unwrap();
        let original = crate::envelope::tally::open_original(
            &built.event,
            &members[1].stream,
            &policy,
            1,
            members[1].publisher.public(),
            crate::socket::event::Window {
                table_created: 1,
                backdate_margin: 0,
                now: NOW,
            },
        )
        .unwrap();
        let mut member = members.remove(0);
        let intake = member
            .ledger
            .prepare_tally_peer_checkpoint(&policy, &member.stream, 0, 1, original.seal())
            .unwrap();
        let mut execution = crate::store::TallyIntakeExecution::test_new(
            member.runtime_scope().unwrap(),
            crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap(),
            2,
        );
        let retained = execution.receipts();
        member.receive_receipts = Some(retained.clone());
        execution.test_hook(move |at| {
            if at == after {
                panic!("uncertain native projection");
            }
        });
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            execution.run(
                intake,
                &mut member.ledger,
                &crate::store::TallyIntakeExecution::test_admission(),
            )
        }))
        .is_err());
        assert!(!retained.accounted());
        assert!(
            !member.tally_receive_drained(),
            "uncertain receive receipts remain owned"
        );
        let mut retired = member.retire_tally_completion().unwrap();
        assert_eq!(
            retired.poll(),
            crate::table::member::TallyRetirementStatus::ReopenRequired
        );
        assert!(retired.has_public_result());
        let mut reopened = members.remove(0);
        assert!(
            retired.reconcile(&mut reopened).is_err(),
            "different history cannot clear the duty"
        );
        reopened.ledger = Ledger::open(&layouts[0], &mut OsEntropy).unwrap();
        let barriers = reopened.ledger.barriers().count();
        assert_eq!(retired.reconcile(&mut reopened).is_ok(), after);
        assert_eq!(
            reopened.ledger.barriers().count(),
            barriers,
            "readback never replays a write"
        );
        assert!(
            matches!(retained.poll(), std::task::Poll::Ready(ref outcomes)
            if outcomes.len() == 1 && outcomes[0].state == if after { ProjectionState::Reconciled } else { ProjectionState::Indeterminate })
        );
        assert_eq!(
            reopened
                .ledger
                .tally_session_heads(&policy, &reopened.stream, 1)
                .unwrap()
                .1
                .len(),
            usize::from(after)
        );
    }
}

fn supply_async_retirement(activation: bool) {
    use crate::table::member::TallyRetirementStatus as R;
    let (mut members, layouts, wallet, _) = setup_mode(true);
    let history = Arc::new(Mutex::new(History::default()));
    attach(&mut members, &history);
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let member = &mut members[1];
    sample(member, 150);
    let policy = member.ledger.tally_policy().unwrap().unwrap();
    let scope = (policy.id().unwrap(), policy.roster[1].0);
    let (lane, observed, release) = crate::store::orderings::journal_worker::Reservation::gated();
    if activation {
        member.tally_test_next_activation_lane(lane);
    } else {
        member.tally_test_next_generation_lane(lane);
    }
    let until = crate::elapsed::Deadline::after(Duration::from_secs(10)).unwrap();
    loop {
        if member.poll_tally_storage_completion().unwrap() {
            sample(member, 150);
            member.tally_prime_supply(NOW, None).unwrap();
        }
        if observed.try_recv().is_ok() {
            break;
        }
        assert!(until.remaining().is_ok(), "supply boundary was not reached");
        std::thread::sleep(Duration::from_millis(1));
    }
    let sent = history.lock().unwrap().events.clone();
    assert_eq!(sent.is_empty(), !activation);
    for _ in 0..10 {
        assert!(!member.poll_tally_storage_completion().unwrap());
        assert!(
            member
                .drive_once_until(&wallet, &At, NOW, crate::elapsed::Deadline::expired())
                .unwrap()
                .cooperative_yield
        );
        assert!(member.snapshot_at(NOW).storage_pending);
    }
    let mut retired = members.remove(1).retire_tally_completion().unwrap();
    assert_eq!(retired.poll(), R::Pending);
    assert!(matches!(
        Ledger::open(&layouts[1], &mut OsEntropy),
        Err(crate::store::open::OpenRefusal::AlreadyLeased)
    ));
    release.send(()).unwrap();
    assert_eq!(drain_retirement(&mut retired), R::Released);
    assert!(!retired.has_public_result());
    assert_eq!(history.lock().unwrap().events, sent);
    assert!(capture.entries().is_empty());
    let reopened = Ledger::open(&layouts[1], &mut OsEntropy).unwrap();
    let supply = reopened.tally_supply().unwrap();
    assert_eq!(
        supply.windows.len(),
        1,
        "yielding must not mint a second allocation"
    );
    let window = supply.windows.values().next().unwrap();
    assert_eq!(window.activated.is_some(), activation);
    let slot = reopened.tally_checkpoint_slot(scope).unwrap();
    if activation {
        assert_eq!(slot.prepared, slot.confirmed);
        assert_eq!(window.activated, Some(slot.confirmed.unwrap().event()));
    } else {
        assert!(slot.prepared.is_none() && slot.confirmed.is_none());
    }
}

#[test]
fn tally_supply_async_member_generation_retirement_keeps_fact_without_publication() {
    supply_async_retirement(false);
}
#[test]
fn tally_supply_async_member_activation_retirement_keeps_fact_without_live_continuation() {
    supply_async_retirement(true);
}

#[test]
fn tally_notice_async_member_completion_survives_offline_retirement_without_publication() {
    use crate::table::member::TallyRetirementStatus as R;
    let (lane, observed, release) = crate::store::orderings::journal_worker::Reservation::gated();
    let (mut members, layouts, _wallet, _) = setup_mode(true);
    let history = Arc::new(Mutex::new(History::default()));
    attach(&mut members, &history);
    let member = &mut members[1];
    let until = crate::elapsed::Deadline::after(Duration::from_secs(10)).unwrap();
    let id = loop {
        sample(member, 150);
        member.prime_test_supply(NOW).unwrap();
        if let Some((id, _)) = member
            .ledger
            .tally_supply()
            .unwrap()
            .windows
            .iter()
            .find(|(_, w)| w.activated.is_some())
        {
            break *id;
        }
        assert!(until.remaining().is_ok());
    };
    let policy = member.ledger.tally_policy().unwrap().unwrap();
    let marker = crate::table::nonce_marker::installed().unwrap();
    let owner = crate::table::tally_supply::Owner::new(&mut OsEntropy).unwrap();
    owner
        .retire(&mut member.ledger, marker.as_ref(), id)
        .unwrap();
    let cp = owner
        .next_checkpoint(
            &member.ledger,
            &policy,
            1,
            &[],
            (NOW + 1) as u32,
            &mut OsEntropy,
        )
        .unwrap();
    let minted = crate::envelope::tally::build_original(
        &member.stream,
        &policy,
        1,
        &member.seal,
        &member.publisher,
        &cp,
        &mut OsEntropy,
    )
    .unwrap();
    let original = crate::envelope::tally::open_original(
        &minted.event,
        &member.stream,
        &policy,
        1,
        member.publisher.public(),
        crate::socket::event::Window {
            table_created: 1,
            backdate_margin: 0,
            now: NOW + 1,
        },
    )
    .unwrap();
    member.ledger.prepare_tally_checkpoint(&original).unwrap();
    member
        .ledger
        .record_tally_confirmation((policy.id().unwrap(), policy.roster[1].0), original.id())
        .unwrap();
    owner
        .cleanup_retired(&mut member.ledger, marker.as_ref(), &policy, 1)
        .unwrap();
    let proof = member.ledger.tally_supply().unwrap().notices[&id].clone();
    // An ordinary supply turn queues both wraps through the actual Member.
    member.prime_test_supply(NOW + 1).unwrap();
    let events: Vec<[u8; 32]> = {
        let mut q = member
            .ledger
            .connection()
            .prepare("SELECT event FROM tally_notice_events")
            .unwrap();
        q.query_map([], |row| row.get::<_, Vec<u8>>(0))
            .unwrap()
            .map(|r| r.unwrap().try_into().unwrap())
            .collect()
    };
    assert_eq!(events.len(), 2);
    member
        .ledger
        .commit_inbound(crate::store::orderings::CommitBatch {
            published: &events,
            ..Default::default()
        })
        .unwrap();
    let sent = history.lock().unwrap().events.clone();
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    member.set_transport_authority(Authority::default());
    member.tally_test_next_notice_lane(lane);
    // No live owner or chain view is available. The parent must end this turn
    // immediately after dispatch instead of reading its pending store again.
    member.tally_prime_supply(NOW + 1, None).unwrap();
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    for _ in 0..10 {
        assert!(!member.poll_tally_storage_completion().unwrap());
    }
    let mut retired = members.remove(1).retire_tally_completion().unwrap();
    assert_eq!(retired.poll(), R::Pending);
    assert!(matches!(
        Ledger::open(&layouts[1], &mut OsEntropy),
        Err(crate::store::open::OpenRefusal::AlreadyLeased)
    ));
    release.send(()).unwrap();
    assert_eq!(drain_retirement(&mut retired), R::Released);
    assert!(!retired.has_public_result());
    assert!(capture.entries().is_empty());
    assert_eq!(history.lock().unwrap().events, sent);
    let ledger = Ledger::open(&layouts[1], &mut OsEntropy).unwrap();
    assert!(!ledger.tally_supply().unwrap().notices.contains_key(&id));
    let index = ledger.fixed_test_journal();
    let execution = proof.activation.original().execution;
    // Blob cleanup retains whole executions, including another wrapping of
    // the same original checkpoint. Equality of one BlobRef is too narrow.
    assert!(index
        .tally_checkpoints
        .references()
        .any(|r| r.execution == execution));
    assert!(!index
        .tally_supply
        .references()
        .any(|r| r.execution == execution));
    assert!(
        ledger.tally_checkpoint_event(&proof.activation).is_ok(),
        "finishing a notice must not erase independently retained checkpoint executions"
    );
    assert_eq!(
        ledger
            .connection()
            .query_row::<usize, _, _>("SELECT COUNT(*) FROM tally_notice_events", [], |r| r.get(0))
            .unwrap(),
        0
    );
}

fn maintenance_async_member_retirement(cleanup: bool) {
    use crate::table::{
        member::TallyRetirementStatus as R,
        nonce_marker::{MarkerKey, MemoryMarker, NonceMarker},
    };
    // Own the gated worker before exhausting the other slots. Dropping a
    // Reservation closes its channel; its worker releases capacity later.
    let (lane, observed, release) =
        crate::store::orderings::journal_worker::Reservation::gated_once();
    let (mut members, layouts, wallet, _) = setup_mode(true);
    let history = Arc::new(Mutex::new(History::default()));
    attach(&mut members, &history);
    let member = &mut members[1];
    let until = crate::elapsed::Deadline::after(Duration::from_secs(10)).unwrap();
    let (id, window) = loop {
        sample(member, 150);
        member.prime_test_supply(NOW).unwrap();
        if let Some(found) = member
            .ledger
            .tally_supply()
            .unwrap()
            .windows
            .into_iter()
            .find(|(_, w)| w.activated.is_some())
        {
            break found;
        }
        assert!(until.remaining().is_ok());
    };
    let marker = crate::table::nonce_marker::installed().unwrap();
    let key = MarkerKey {
        history: crate::motion::nonce_window::digest(
            b"consumption-marker",
            &member.ledger.history_identity(),
        ),
        stream: window.allocation,
    };
    if cleanup {
        let owner = crate::table::tally_supply::Owner::new(&mut OsEntropy).unwrap();
        owner
            .retire(&mut member.ledger, marker.as_ref(), id)
            .unwrap();
    }
    let height = if cleanup {
        150
    } else {
        window.decoded().unwrap().header.expires_height
    };
    // Exercise actual Member admission under pool pressure. A pending cleanup
    // or retirement cannot consume its journal/marker duties without a lane.
    if !cleanup {
        let mut lanes = Vec::new();
        let until = crate::elapsed::Deadline::after(Duration::from_secs(2)).unwrap();
        while lanes.len() < 3 {
            match crate::store::orderings::journal_worker::Reservation::new() {
                Ok(lane) => lanes.push(lane),
                Err(LedgerError::Capacity) => {
                    assert!(
                        until.remaining().is_ok(),
                        "setup workers did not release their slots"
                    );
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(error) => panic!("unexpected worker admission failure: {error:?}"),
            }
        }
        let supply = member.ledger.tally_supply().unwrap();
        let allocations = member.ledger.nonce_windows().unwrap();
        for _ in 0..10 {
            sample(member, height);
            member.tally_prime_supply(NOW, None).unwrap();
        }
        // Notice housekeeping still commits SQL on each ordinary turn; it is
        // independent of this reserved maintenance append.
        assert_eq!(member.ledger.tally_supply().unwrap(), supply);
        assert_eq!(member.ledger.nonce_windows().unwrap(), allocations);
        assert!(!member.ledger.tally_supply().unwrap().windows[&id].retired);
        assert_eq!(marker.read(key).unwrap(), Some(0));
        drop(lanes);
    }
    member.tally_test_next_maintenance_lane(lane);
    let until = crate::elapsed::Deadline::after(Duration::from_secs(10)).unwrap();
    loop {
        if member.poll_tally_storage_completion().unwrap() {
            sample(member, height);
            member.tally_prime_supply(NOW, None).unwrap();
        }
        if observed.try_recv().is_ok() {
            break;
        }
        assert!(
            until.remaining().is_ok(),
            "maintenance boundary was not reached"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let sent = history.lock().unwrap().events.clone();
    for _ in 0..10 {
        assert!(!member.poll_tally_storage_completion().unwrap());
        assert!(
            member
                .drive_once_until(&wallet, &At, NOW, crate::elapsed::Deadline::expired())
                .unwrap()
                .cooperative_yield
        );
        assert!(member.snapshot_at(NOW).storage_pending);
    }
    let replacement = Arc::new(MemoryMarker::default());
    crate::table::nonce_marker::install_for_this_thread(replacement.clone());
    let mut retired = members.remove(1).retire_tally_completion().unwrap();
    assert_eq!(retired.poll(), R::Pending);
    assert!(matches!(
        Ledger::open(&layouts[1], &mut OsEntropy),
        Err(crate::store::open::OpenRefusal::AlreadyLeased)
    ));
    release.send(()).unwrap();
    let status = drain_retirement(&mut retired);
    crate::table::nonce_marker::install_for_this_thread(marker.clone());
    assert_eq!(
        status,
        R::Released,
        "late completion must retain the original marker adapter"
    );
    assert!(!retired.has_public_result());
    assert!(capture.entries().is_empty());
    assert_eq!(history.lock().unwrap().events, sent);
    assert_eq!(marker.read(key).unwrap(), None);
    assert_eq!(replacement.read(key).unwrap(), None);
    let reopened = Ledger::open(&layouts[1], &mut OsEntropy).unwrap();
    let supply = reopened.tally_supply().unwrap();
    assert_eq!(supply.windows.contains_key(&id), !cleanup);
    if cleanup {
        let notice = &supply.notices[&id];
        assert!(reopened.tally_checkpoint_event(&notice.activation).is_ok());
        assert!(reopened.tally_checkpoint_event(&notice.retirement).is_ok());
    } else {
        assert!(supply.windows[&id].retired);
    }
    assert!(!reopened
        .nonce_windows()
        .unwrap()
        .windows
        .contains_key(&window.allocation));
}

#[test]
fn tally_maintenance_async_member_retirement_keeps_original_marker_and_no_live_continuation() {
    maintenance_async_member_retirement(false);
}
#[test]
fn tally_maintenance_async_member_cleanup_retirement_keeps_public_proofs() {
    maintenance_async_member_retirement(true);
}

#[test]
fn tally_supply_async_capacity_refusal_precedes_domain_and_nonce_allocation() {
    let (mut members, _layouts, _wallet, _) = setup_mode(true);
    let history = Arc::new(Mutex::new(History::default()));
    attach(&mut members, &history);
    let member = &mut members[1];
    sample(member, 150);
    let policy = member.ledger.tally_policy().unwrap().unwrap();
    let scope = crate::store::nonce_domain::Scope::from_policy(&policy, 1).unwrap();
    let lanes = (0..4)
        .map(|_| crate::store::orderings::journal_worker::Reservation::new().unwrap())
        .collect::<Vec<_>>();
    for _ in 0..30 {
        member.tally_prime_supply(NOW, None).unwrap();
    }
    assert!(member
        .ledger
        .nonce_domain(&scope, &member.seal.secret)
        .unwrap()
        .is_none());
    assert!(member.ledger.nonce_windows().unwrap().windows.is_empty());
    assert!(member.ledger.tally_supply().unwrap().windows.is_empty());
    assert!(history.lock().unwrap().events.is_empty());
    drop(lanes);
    let until = crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap();
    loop {
        sample(member, 150);
        member.prime_test_supply(NOW).unwrap();
        if !member.ledger.tally_supply().unwrap().windows.is_empty() {
            break;
        }
        assert!(until.remaining().is_ok());
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(member.ledger.tally_supply().unwrap().windows.len(), 1);
    assert_eq!(member.ledger.nonce_windows().unwrap().windows.len(), 1);
    assert!(
        history.lock().unwrap().events.is_empty(),
        "generation receipt alone does not publish"
    );
}

fn domain_async_member_owner_loss(retire: bool) {
    use crate::table::member::TallyRetirementStatus as R;
    let (mut members, layouts, wallet, _) = setup_mode(true);
    let history = Arc::new(Mutex::new(History::default()));
    attach(&mut members, &history);
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let member = &mut members[1];
    sample(member, 150);
    let policy = member.ledger.tally_policy().unwrap().unwrap();
    let scope = crate::store::nonce_domain::Scope::from_policy(&policy, 1).unwrap();
    let checkpoint_scope = (policy.id().unwrap(), policy.roster[1].0);
    let key = member.seal.secret;
    let (lane, observed, release) = crate::store::orderings::journal_worker::Reservation::gated();
    member.tally_test_next_domain_lane(lane);
    let until = crate::elapsed::Deadline::after(Duration::from_secs(10)).unwrap();
    loop {
        if member.poll_tally_storage_completion().unwrap() {
            sample(member, 150);
            member.tally_prime_supply(NOW, None).unwrap();
        }
        if observed.try_recv().is_ok() {
            break;
        }
        assert!(until.remaining().is_ok(), "domain boundary was not reached");
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(history.lock().unwrap().events.is_empty());
    for _ in 0..10 {
        assert!(!member.poll_tally_storage_completion().unwrap());
        assert!(
            member
                .drive_once_until(&wallet, &At, NOW, crate::elapsed::Deadline::expired())
                .unwrap()
                .cooperative_yield
        );
        assert!(member.snapshot_at(NOW).storage_pending);
    }
    if retire {
        let mut retired = members.remove(1).retire_tally_completion().unwrap();
        assert_eq!(retired.poll(), R::Pending);
        assert!(matches!(
            Ledger::open(&layouts[1], &mut OsEntropy),
            Err(crate::store::open::OpenRefusal::AlreadyLeased)
        ));
        release.send(()).unwrap();
        assert_eq!(drain_retirement(&mut retired), R::Released);
        assert!(!retired.has_public_result());
        let reopened = Ledger::open(&layouts[1], &mut OsEntropy).unwrap();
        assert!(reopened.nonce_domain(&scope, &key).unwrap().is_some());
        assert!(reopened.nonce_windows().unwrap().windows.is_empty());
        assert!(reopened.tally_supply().unwrap().windows.is_empty());
        let slot = reopened.tally_checkpoint_slot(checkpoint_scope).unwrap();
        assert!(slot.prepared.is_none() && slot.confirmed.is_none());
    } else {
        member.set_transport_authority(Authority::adopted());
        release.send(()).unwrap();
        drain_storage(member).unwrap();
        let domain = member
            .ledger
            .nonce_domain(&scope, &key)
            .unwrap()
            .unwrap()
            .id();
        for _ in 0..10 {
            assert!(matches!(
                member.tally_prime_supply(NOW, None),
                Err(SpendError::StaleChain)
            ));
            assert!(member.ledger.nonce_windows().unwrap().windows.is_empty());
            assert!(member.ledger.tally_supply().unwrap().windows.is_empty());
        }
        let until = crate::elapsed::Deadline::after(Duration::from_secs(10)).unwrap();
        loop {
            sample(member, 151);
            member.prime_test_supply(NOW).unwrap();
            if !member.ledger.tally_supply().unwrap().windows.is_empty() {
                break;
            }
            assert!(
                until.remaining().is_ok(),
                "fresh exchange did not generate supply"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        let supply = member.ledger.tally_supply().unwrap();
        assert_eq!(supply.windows.len(), 1);
        assert_eq!(member.ledger.nonce_windows().unwrap().windows.len(), 1);
        let offer = supply.windows.values().next().unwrap().decoded().unwrap();
        assert_eq!(
            offer.header.domain, domain,
            "fresh live authority reuses the immutable domain"
        );
        assert_eq!(
            offer.header.created_height, 151,
            "creation uses the fresh chain view"
        );
        assert!(supply.windows.values().all(|w| w.activated.is_none()));
    }
    assert!(history.lock().unwrap().events.is_empty());
    assert!(capture.entries().is_empty());
}

#[test]
fn tally_domain_async_member_retirement_keeps_only_the_immutable_fact() {
    domain_async_member_owner_loss(true);
}

#[test]
fn tally_domain_async_member_disconnect_requires_fresh_context_before_generation() {
    domain_async_member_owner_loss(false);
}

#[path = "tally_notice_worker_tests.rs"]
mod notice_worker;

// The real Entering/Saved owner remains pending through repeated ready probes.
// Deny SQL and remove the journal name only after the append has returned.
fn assert_adoption_ready_without_io(member: &mut Member, layout: &StoreLayout) {
    use rusqlite::hooks::{AuthContext, Authorization};
    use std::sync::atomic::{AtomicUsize, Ordering};
    let until = crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap();
    while member.tally_storage_completion_ready() != Some(true) {
        assert!(until.remaining().is_ok());
        std::thread::sleep(Duration::from_millis(1));
    }
    let count = Arc::new(AtomicUsize::new(0));
    let observed = count.clone();
    member
        .ledger
        .connection()
        .authorizer(Some(move |_: AuthContext<'_>| {
            observed.fetch_add(1, Ordering::SeqCst);
            Authorization::Deny
        }))
        .unwrap();
    let hidden = layout.log.with_extension("adoption-ready");
    std::fs::rename(&layout.log, &hidden).unwrap();
    for _ in 0..100 {
        assert_eq!(member.tally_storage_completion_ready(), Some(true));
    }
    std::fs::rename(&hidden, &layout.log).unwrap();
    member
        .ledger
        .connection()
        .authorizer(None::<fn(AuthContext<'_>) -> Authorization>)
        .unwrap();
    assert_eq!(count.load(Ordering::SeqCst), 0);
}

#[test]
fn tally_adoption_readiness_retains_original_enter_and_saved_receipts_without_io() {
    let (mut f, checked, id) = ready_storage_completion_fixture();
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let member = &mut f.members[1];
    let (lane, observed, release) = crate::store::orderings::journal_worker::Reservation::gated();
    member.tally_test_begin_entry(&checked, lane);
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    for _ in 0..100 {
        assert_eq!(member.tally_storage_completion_ready(), Some(false));
    }
    release.send(()).unwrap();
    assert_adoption_ready_without_io(member, &f.layouts[1]);
    assert!(member.storage_pending(), "readiness must not adopt entry");
    let (reader, reading, release_read) =
        crate::store::orderings::nonce_domain_read::Reader::gated();
    member.tally_test_material_reader(id, 3, reader);
    assert!(
        !member.poll_tally_storage_completion().unwrap(),
        "adopting Entered starts the next ciphertext read, not private computation"
    );
    reading.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(member.tally_storage_completion_ready(), Some(false));
    assert!(capture.entries().is_empty());
    release_read.send(()).unwrap();
    assert_adoption_ready_without_io(member, &f.layouts[1]);
    assert!(
        member.storage_pending(),
        "readiness must not adopt the read"
    );
    assert!(member.poll_tally_storage_completion().unwrap());
    assert_eq!(member.tally_storage_completion_ready(), None);
    assert!(capture.entries().is_empty());
    sample(member, 150);
    member.tally_test_compute_save(&checked).unwrap();
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    for _ in 0..100 {
        assert_eq!(member.tally_storage_completion_ready(), Some(false));
    }
    release.send(()).unwrap();
    assert_adoption_ready_without_io(member, &f.layouts[1]);
    assert!(member.storage_pending(), "readiness must not adopt Saved");
    member.clear_tally_chain();
    member.set_transport_authority(Authority::default());
    assert!(member.poll_tally_storage_completion().unwrap());
    assert_eq!(member.tally_storage_completion_ready(), None);
    let saved = member.ledger.fixed_act(id).unwrap().tally.unwrap();
    assert_eq!(saved.entered, 1);
    assert_eq!(saved.saved.len(), 1);
    assert_eq!(capture.entries().len(), 1);
    assert!(!member.tally_test_private_ready());
}

#[test]
fn tally_adoption_panicked_save_keeps_exact_public_output_for_same_history_recovery() {
    for after in [false, true] {
        let (mut f, checked, id) = ready_storage_completion_fixture();
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let member = &mut f.members[1];
        let (lane, observed, release) =
            crate::store::orderings::journal_worker::Reservation::gated();
        member.tally_test_begin_entry(&checked, lane);
        observed.recv_timeout(Duration::from_secs(2)).unwrap();
        release.send(()).unwrap();
        drain_storage(member).unwrap();
        sample(member, 150);
        member.tally_test_compute_save(&checked).unwrap();
        observed.recv_timeout(Duration::from_secs(2)).unwrap();
        if after {
            release.send(()).unwrap();
        } else {
            drop(release);
        }
        assert_adoption_ready_without_io(member, &f.layouts[1]);
        member.clear_tally_chain();
        member.set_transport_authority(Authority::default());
        crate::table::tally_signing::adoption_test::panic_at(after);
        for _ in 0..3 {
            assert!(matches!(
                member.poll_tally_storage_completion(),
                Err(SpendError::Store(LedgerError::ReopenRequired))
            ));
            assert_eq!(member.tally_storage_completion_ready(), Some(true));
            assert!(member.tally_test_public_held());
        }
        let public = member.take_tally_public_completion().unwrap();
        restart(member, &f.layouts[1], "tally-adoption-panic-reopen");
        member.clear_tally_chain();
        member.frost_share = None;
        public.reconcile(member).unwrap();
        public.reconcile(member).unwrap();
        let saved = member.ledger.fixed_act(id).unwrap().tally.unwrap();
        assert_eq!(saved.entered, 1);
        assert_eq!(saved.saved.len(), 1);
        assert_eq!(capture.entries().len(), 1);
        assert!(public.reconcile(&mut f.members[2]).is_err());
    }
}

#[test]
fn tally_adoption_member_panic_retains_state_and_unconsumed_public_owner() {
    for saved in [false, true] {
        let (mut f, checked, id) = ready_storage_completion_fixture();
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let member = &mut f.members[1];
        let policy = member.tally.as_ref().unwrap().policy.clone();
        let (lane, observed, release) =
            crate::store::orderings::journal_worker::Reservation::gated();
        member.tally_test_begin_entry(&checked, lane);
        observed.recv_timeout(Duration::from_secs(2)).unwrap();
        release.send(()).unwrap();
        if saved {
            drain_storage(member).unwrap();
            sample(member, 150);
            member.tally_test_compute_save(&checked).unwrap();
            observed.recv_timeout(Duration::from_secs(2)).unwrap();
            // No Saved journal bytes exist: the original Member alone holds
            // the public signature when its adoption call panics.
            drop(release);
        }
        assert_adoption_ready_without_io(member, &f.layouts[1]);
        member.tally_test_panic_adoption();
        for _ in 0..3 {
            assert!(matches!(
                member.poll_tally_storage_completion(),
                Err(SpendError::Store(LedgerError::ReopenRequired))
            ));
            assert_eq!(member.tally_storage_completion_ready(), Some(true));
            assert_eq!(member.tally.as_ref().unwrap().policy, policy);
            assert!(!member.tally_test_private_ready());
        }
        let public = member.take_tally_public_completion();
        assert_eq!(public.is_some(), saved);
        restart(member, &f.layouts[1], "tally-adoption-member-panic");
        if let Some(public) = public {
            public.reconcile(member).unwrap();
            public.reconcile(member).unwrap();
        }
        let record = member.ledger.fixed_act(id).unwrap().tally.unwrap();
        assert_eq!(record.entered, 1);
        assert_eq!(record.saved.len(), usize::from(saved));
        assert_eq!(capture.entries().len(), usize::from(saved));
    }
}

#[test]
fn proof_cleanup_member_remains_pending_after_receipt_and_finishes_after_owner_loss() {
    for musig in [false, true] {
        proof_cleanup_blocks_broadcast_completion(musig);
    }
}

fn proof_cleanup_blocks_broadcast_completion(musig: bool) {
    let (mut members, layouts, wallet, psbt) = setup_mode(musig);
    let history = Arc::new(Mutex::new(History::default()));
    attach(&mut members, &history);
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let member = &mut members[1];
    // A synthetic already-armed result row isolates bookkeeping from signing.
    // Native tests separately exercise a real signed transaction and backend.
    let txid = psbt.unsigned_tx.compute_txid();
    member
        .ledger
        .connection()
        .execute(
            "INSERT INTO proposal_broadcast_state VALUES(?1,1,1,0,NULL,0)",
            [txid.to_byte_array().as_slice()],
        )
        .unwrap();
    sample(member, 150);
    let (lane, observed, release) = crate::store::orderings::journal_worker::Reservation::gated();
    member.tally_test_next_checkpoint_lane(lane);
    let until = crate::elapsed::Deadline::after(Duration::from_secs(10)).unwrap();
    loop {
        if member.poll_tally_storage_completion().unwrap() {
            sample(member, 150);
            member.tally_prime_supply(NOW, None).unwrap();
        }
        if observed.try_recv().is_ok() {
            break;
        }
        assert!(until.remaining().is_ok());
        std::thread::sleep(Duration::from_millis(1));
    }
    // A real orphan exists before the checkpoint write returns. It requires
    // multiple streaming turns, independent of the already durable checkpoint.
    let blobs = crate::store::signing_blobs::Blobs::open(
        &layouts[1].signing,
        member.ledger.history_identity(),
        false,
    )
    .unwrap();
    let (orphan, bytes) = blobs
        .encode(
            [0x73; 32],
            crate::store::signing_blobs::Kind::Request,
            &vec![7; 192 * 1024],
        )
        .unwrap();
    blobs.install(&orphan, &bytes).unwrap();
    drop(blobs);
    let file = layouts[1]
        .signing
        .join("objects")
        .join(crate::socket::event::lower_hex(&orphan.digest));
    release.send(()).unwrap();
    while member.tally_storage_completion_ready() != Some(true) {
        assert!(until.remaining().is_ok());
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(!member.poll_tally_storage_completion().unwrap());
    assert!(
        member.ledger.ensure_usable().is_ok(),
        "journal receipt is already adopted"
    );
    assert!(
        member.storage_pending(),
        "proof cleanup still owns completion"
    );
    assert!(file.exists());
    for answer in [
        crate::motion::broadcast::Sent::Accepted,
        crate::motion::broadcast::Sent::PossiblySent,
        crate::motion::broadcast::Sent::Rejected(
            crate::table::seams::BroadcastRejectReason::FeePolicy,
        ),
    ] {
        assert_eq!(
            member.record_broadcast_result(&txid, 1, answer),
            Err(SpendError::Store(LedgerError::Pending)),
            "a backend answer must not invalidate the original cleanup revision"
        );
        assert_eq!(
            member
                .ledger
                .last_broadcast_outcome(&txid)
                .unwrap()
                .unwrap()
                .kind,
            crate::store::BroadcastResultKind::Pending
        );
    }
    member.clear_tally_chain();
    member.set_transport_authority(Authority::default());
    let sent = history.lock().unwrap().events.clone();
    let mut turns = 0;
    loop {
        assert!(member.snapshot_at(NOW).storage_pending);
        assert!(
            member
                .drive_once_until(&wallet, &At, NOW, crate::elapsed::Deadline::expired())
                .unwrap()
                .cooperative_yield
        );
        turns += 1;
        if member.poll_tally_storage_completion().unwrap() {
            break;
        }
        assert!(member.storage_pending());
        assert!(until.remaining().is_ok());
    }
    assert!(turns >= 3);
    assert!(!file.exists());
    assert!(!member.storage_pending());
    assert!(capture.entries().is_empty());
    assert_eq!(history.lock().unwrap().events, sent);
    member
        .record_broadcast_result(&txid, 1, crate::motion::broadcast::Sent::Accepted)
        .unwrap();
    assert_eq!(
        member.last_broadcast_result(&txid).unwrap().unwrap().kind,
        crate::store::BroadcastResultKind::Accepted
    );
    assert!(member.ensure_usable().is_ok());
}

#[test]
fn tally_allocation_member_pending_and_retirement_never_generate_an_offer() {
    use crate::table::member::TallyRetirementStatus as R;
    let (mut members, layouts, wallet, _) = setup_mode(true);
    let history = Arc::new(Mutex::new(History::default()));
    attach(&mut members, &history);
    let member = &mut members[1];
    sample(member, 150);
    let (lane, observed, release) = crate::store::orderings::journal_worker::Reservation::gated();
    member.tally_test_next_allocation_lane(lane);
    let until = crate::elapsed::Deadline::after(Duration::from_secs(10)).unwrap();
    loop {
        if member.poll_tally_storage_completion().unwrap() {
            sample(member, 150);
            member.tally_prime_supply(NOW, None).unwrap();
        }
        if observed.try_recv().is_ok() {
            break;
        }
        assert!(until.remaining().is_ok());
        std::thread::sleep(Duration::from_millis(1));
    }
    for _ in 0..10 {
        assert!(!member.poll_tally_storage_completion().unwrap());
        assert!(
            member
                .drive_once_until(&wallet, &At, NOW, crate::elapsed::Deadline::expired())
                .unwrap()
                .cooperative_yield
        );
        assert!(member.snapshot_at(NOW).storage_pending);
    }
    assert!(history.lock().unwrap().events.is_empty());
    let mut retired = members.remove(1).retire_tally_completion().unwrap();
    assert_eq!(retired.poll(), R::Pending);
    assert!(matches!(
        Ledger::open(&layouts[1], &mut OsEntropy),
        Err(crate::store::open::OpenRefusal::AlreadyLeased)
    ));
    release.send(()).unwrap();
    loop {
        let status = retired.poll();
        if observed.try_recv().is_ok() {
            release.send(()).unwrap();
        }
        if status == R::Released {
            break;
        }
        assert_eq!(status, R::Pending);
        assert!(until.remaining().is_ok());
        std::thread::sleep(Duration::from_millis(1));
    }
    let reopened = Ledger::open(&layouts[1], &mut OsEntropy).unwrap();
    assert!(reopened.tally_supply().unwrap().windows.is_empty());
    assert_eq!(reopened.nonce_windows().unwrap().windows.len(), 1);
    assert!(history.lock().unwrap().events.is_empty());
}

#[test]
fn tally_reconciliation_async_member_close_keeps_inherited_bits_and_original_marker() {
    use crate::table::{
        member::TallyRetirementStatus as R,
        nonce_marker::{MarkerKey, MemoryMarker, NonceMarker},
    };
    let (lane, observed, release) =
        crate::store::orderings::journal_worker::Reservation::gated_once();
    let (mut members, layouts, wallet, _) = setup_mode(true);
    let history = Arc::new(Mutex::new(History::default()));
    attach(&mut members, &history);
    let member = &mut members[1];
    let until = crate::elapsed::Deadline::after(Duration::from_secs(10)).unwrap();
    let (id, window) = loop {
        sample(member, 150);
        member.prime_test_supply(NOW).unwrap();
        if let Some(found) = member
            .ledger
            .tally_supply()
            .unwrap()
            .windows
            .into_iter()
            .find(|(_, w)| w.activated.is_some())
        {
            break found;
        }
        assert!(until.remaining().is_ok());
    };
    let policy = member.ledger.tally_policy().unwrap().unwrap();
    let slot = member
        .ledger
        .tally_checkpoint_slot((policy.id().unwrap(), policy.roster[1].0))
        .unwrap();
    let mut cp = slot.latest().unwrap().unwrap().checkpoint().unwrap();
    cp.previous = cp.digest().unwrap();
    cp.sequence += 1;
    cp.timestamp += 1;
    cp.windows
        .iter_mut()
        .find(|w| w.header == id)
        .unwrap()
        .unavailable = 1;
    cp.context = [43; 32];
    cp.plan = [44; 32];
    cp.delta = vec![crate::motion::tally_checkpoint::Delta {
        header: id,
        mask: 1,
    }];
    let minted = crate::envelope::tally::build_original(
        &member.stream,
        &policy,
        1,
        &member.seal,
        &member.publisher,
        &cp,
        &mut OsEntropy,
    )
    .unwrap();
    let original = crate::envelope::tally::open_original(
        &minted.event,
        &member.stream,
        &policy,
        1,
        member.publisher.public(),
        crate::socket::event::Window {
            table_created: 1,
            backdate_margin: 0,
            now: NOW + 1,
        },
    )
    .unwrap();
    member.ledger.observe_tally_checkpoint(&original).unwrap();
    let marker = crate::table::nonce_marker::installed().unwrap();
    let key = MarkerKey {
        history: crate::motion::nonce_window::digest(
            b"consumption-marker",
            &member.ledger.history_identity(),
        ),
        stream: window.allocation,
    };
    member.tally_test_next_maintenance_lane(lane);
    let until = crate::elapsed::Deadline::after(Duration::from_secs(10)).unwrap();
    loop {
        if member.poll_tally_storage_completion().unwrap() {
            sample(member, 150);
            member.tally_prime_supply(NOW + 1, None).unwrap();
        }
        if observed.try_recv().is_ok() {
            break;
        }
        assert!(
            until.remaining().is_ok(),
            "inherited evidence did not yield to its append"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let sent = history.lock().unwrap().events.clone();
    for _ in 0..5 {
        assert!(!member.poll_tally_storage_completion().unwrap());
        assert!(
            member
                .drive_once_until(&wallet, &At, NOW + 1, crate::elapsed::Deadline::expired())
                .unwrap()
                .cooperative_yield
        );
        assert!(member.snapshot_at(NOW + 1).storage_pending);
    }
    let replacement = Arc::new(MemoryMarker::default());
    crate::table::nonce_marker::install_for_this_thread(replacement.clone());
    let mut retired = members.remove(1).retire_tally_completion().unwrap();
    assert_eq!(retired.poll(), R::Pending);
    assert!(matches!(
        Ledger::open(&layouts[1], &mut OsEntropy),
        Err(crate::store::open::OpenRefusal::AlreadyLeased)
    ));
    release.send(()).unwrap();
    let status = drain_retirement(&mut retired);
    crate::table::nonce_marker::install_for_this_thread(marker.clone());
    assert_eq!(status, R::Released);
    assert!(!retired.has_public_result());
    assert!(capture.entries().is_empty());
    assert_eq!(history.lock().unwrap().events, sent);
    assert_eq!(marker.read(key).unwrap(), Some(1));
    assert_eq!(replacement.read(key).unwrap(), None);
    let reopened = Ledger::open(&layouts[1], &mut OsEntropy).unwrap();
    let allocations = reopened.nonce_windows().unwrap();
    let a = &allocations.windows[&window.allocation];
    assert_eq!(a.skipped, 1);
    assert!(a.claims.is_empty());
    assert!(a.retired.is_none());
    assert!(!reopened.tally_supply().unwrap().windows[&id].retired);
}

#[path = "tally_claim_member_tests.rs"]
mod claim_tests;

#[path = "tally_preparation_member_tests.rs"]
mod preparation_tests;

#[path = "tally_binding_member_tests.rs"]
mod binding_tests;

#[path = "tally_reservation_handoff_tests.rs"]
mod reservation_handoff_tests;

#[path = "tally_approval_preparation_tests.rs"]
mod approval_preparation_tests;

#[path = "tally_private_confirmation_member_tests.rs"]
mod private_confirmation_tests;

#[path = "tally_public_approval_member_tests.rs"]
mod public_approval_tests;

#[path = "tally_own_use_tests.rs"]
mod own_use_tests;

#[path = "tally_creation_height_tests.rs"]
mod creation_height_tests;
#[path = "tally_domain_read_member_tests.rs"]
mod domain_read_tests;
#[path = "tally_own_use_async_tests.rs"]
mod own_use_async_tests;
#[path = "tally_session_creation_height_tests.rs"]
mod session_creation_height_tests;
#[path = "tally_supply_read_member_tests.rs"]
mod supply_read_tests;

#[path = "tally_proposer_preparation_tests.rs"]
mod proposer_preparation_tests;

#[path = "tally_late_offer_member_tests.rs"]
mod late_offer_member_tests;
#[path = "tally_local_retirement_tests.rs"]
mod local_retirement_tests;
#[path = "tally_mixed_history_tests.rs"]
mod mixed_history_tests;
#[path = "tally_readiness_capacity_tests.rs"]
mod readiness_capacity_tests;
#[path = "tally_readiness_selection_tests.rs"]
mod readiness_selection_tests;
#[path = "tally_repair_member_tests.rs"]
mod repair_member_tests;
#[path = "tally_signing_read_tests.rs"]
mod signing_read_tests;
#[path = "tally_supply_exchange_read_tests.rs"]
mod supply_exchange_read_tests;

#[path = "tally_manifest_cache_tests.rs"]
mod manifest_cache_tests;

#[path = "tally_musig_context_tests.rs"]
mod musig_context_tests;

#[test]
fn tally_command_preflight_requires_a_current_sample_without_changing_original_review() {
    use crate::table::member::TallyProposalReadiness as R;
    for musig in [false, true] {
        let (mut members, _layouts, wallet, psbt) = setup_mode(musig);
        let history = Arc::new(Mutex::new(History::default()));
        attach(&mut members, &history);
        let mut now = NOW;
        let review = members[0]
            .review_payment_at(&wallet, &psbt.serialize(), "command chain", now)
            .unwrap();
        for _ in 0..100 {
            now += 1;
            for m in &mut members {
                tick(m, &wallet, &history, None, now);
            }
            if members[0]
                .tally_proposal_readiness(&wallet, &review.txid())
                .unwrap()
                == Some(R::Ready)
            {
                break;
            }
        }
        assert_eq!(
            members[0]
                .tally_proposal_readiness(&wallet, &review.txid())
                .unwrap(),
            Some(R::Ready)
        );
        let original = members[0]
            .ledger
            .motion(&review.txid())
            .unwrap()
            .unwrap()
            .psbt;
        members[0].clear_tally_chain();
        assert_eq!(
            members[0].tally_approval_preflight(&wallet, &review),
            Err(SpendError::SigningDataNotReady(R::ChainUnavailable))
        );
        sample(&mut members[0], 150);
        members[0]
            .tally_approval_preflight(&wallet, &review)
            .unwrap();
        assert_eq!(
            members[0]
                .ledger
                .motion(&review.txid())
                .unwrap()
                .unwrap()
                .psbt,
            original
        );
        assert!(members[0]
            .ledger
            .exact_authorization(&review.txid())
            .unwrap()
            .is_none());
    }
}

#[path = "tally_completion_contract_tests.rs"]
mod completion_contract_tests;

#[path = "tally_manifest_inbox_tests.rs"]
mod manifest_inbox_tests;

#[path = "tally_delivery_read_tests.rs"]
mod delivery_read_tests;

#[path = "tally_completed_cosigner_priority_tests.rs"]
mod completed_cosigner_priority_tests;

#[path = "tally_dependency_projection_tests.rs"]
mod dependency_projection_tests;

#[path = "tally_status_projection_tests.rs"]
mod status_projection_tests;

#[path = "tally_independent_originals_tests.rs"]
mod independent_originals;


#[test]
fn idle_frost_skips_sample_expiry_and_wakes_on_a_same_height_reorg() {
    struct Reorg(u32);
    impl Reader for Reorg {
        fn network(&self) -> crate::Network {
            crate::Network::Regtest
        }
        fn tip(&mut self) -> Result<Tip, tally_chain::Error> {
            Ok(Tip {
                height: self.0,
                hash: self.block_hash(self.0)?,
            })
        }
        fn block_hash(&mut self, height: u32) -> Result<bitcoin::BlockHash, tally_chain::Error> {
            ChainReader(self.0).block_hash(if height == self.0 { height + 1 } else { height })
        }
    }
    let (mut members, _, wallet, _) = setup_quorum(2, 2);
    let history = Arc::new(Mutex::new(History::default()));
    attach(&mut members, &history);
    let mut now = NOW;
    for _ in 0..240 {
        now += 1;
        for m in &mut members {
            tick(m, &wallet, &history, None, now);
        }
        if members.iter().all(|m| {
            m.tally_next_wake(now).is_some_and(|next| next > now + 10)
                && m.ledger
                    .tally_supply()
                    .unwrap()
                    .windows
                    .values()
                    .any(|w| w.activated.is_some() && !w.retired)
        }) {
            break;
        }
    }
    let m = &mut members[0];
    sample(m, 150);
    assert!(m.tally_next_wake(now).unwrap() > now + 5);
    std::thread::sleep(tally_chain::MAX_AGE + Duration::from_millis(50));
    assert!(m.tally_chain_refresh_needed().unwrap());
    assert!(!m.tally_background_chain_needed().unwrap());
    m.note_tally_tip_hint(ChainReader(150).tip().unwrap().hash);
    assert!(!m.tally_background_chain_needed().unwrap());
    m.note_tally_tip_hint(Reorg(150).tip().unwrap().hash);
    assert!(m.tally_background_chain_needed().unwrap());
    let view = View::acquire(
        &mut Reorg(150),
        &crate::Network::Regtest.negotiation_chain(),
        &m.tally_chain_heights().unwrap().unwrap(),
        crate::elapsed::Deadline::after(Duration::from_secs(2)).unwrap(),
    )
    .unwrap();
    m.observe_tally_chain(view).unwrap();
    assert!(m.tally_next_wake(now).unwrap() <= now + 1);
}
