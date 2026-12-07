//! Transport-only fake; every envelope, admission, F3 commit and reducer is real.
use super::*;
use crate::socket::seams::{Clock, Deadline, LinkError, LinkStep, RelayLink};
use crate::table::runtime::{Runtime, RuntimeLink};
use serde_json::{json, Value};
use std::collections::{BTreeSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

struct At;
impl Clock for At {
    fn now_unix(&self) -> u64 {
        NOW
    }
}
#[derive(Default)]
struct RelayHistory {
    page_hints: bool,
    events: BTreeMap<String, Value>,
    withheld: BTreeSet<String>,
    connection_allowances: Vec<Duration>,
    cold_delay: Option<Duration>,
}
type History = Arc<Mutex<RelayHistory>>;
fn visible(history: &History) -> Vec<Value> {
    let history = history.lock().unwrap();
    history
        .events
        .iter()
        .filter(|(id, _)| !history.withheld.contains(*id))
        .map(|(_, event)| event.clone())
        .collect()
}
struct Relay {
    history: History,
    incoming: VecDeque<Vec<u8>>,
    subscriptions: BTreeMap<String, Vec<Value>>,
    delivered: BTreeSet<(String, String)>,
    prefix_serial: u64,
    prefixes: BTreeMap<u64, usize>,
}
fn matches(event: &Value, filters: &[Value]) -> bool {
    filters.iter().any(|filter| {
        ["authors", "ids", "kinds"].iter().all(|key| {
            let field = match *key {
                "authors" => "pubkey",
                "ids" => "id",
                _ => "kind",
            };
            filter
                .get(key)
                .and_then(Value::as_array)
                .is_none_or(|values| values.contains(&event[field]))
        }) && filter
            .get("since")
            .and_then(Value::as_u64)
            .is_none_or(|since| event["created_at"].as_u64().unwrap() >= since)
            && filter
                .get("until")
                .and_then(Value::as_u64)
                .is_none_or(|until| event["created_at"].as_u64().unwrap() <= until)
    })
}
impl Relay {
    fn deliver(&mut self, sub: &str, event: &Value) {
        if self
            .delivered
            .insert((sub.to_owned(), event["id"].as_str().unwrap().to_owned()))
        {
            self.incoming
                .push_back(serde_json::to_vec(&json!(["EVENT", sub, event])).unwrap());
        }
    }
}
impl RelayLink for Relay {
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
    fn send(&mut self, bytes: &[u8], _: Deadline) -> Result<(), LinkError> {
        let message: Value = serde_json::from_slice(bytes).unwrap();
        let message = message.as_array().unwrap();
        match message[0].as_str().unwrap() {
            "EVENT" => {
                let event = &message[1];
                let id = event["id"].as_str().unwrap();
                self.history
                    .lock()
                    .unwrap()
                    .events
                    .insert(id.to_owned(), event.clone());
                self.incoming
                    .push_back(serde_json::to_vec(&json!(["OK", id, true, ""])).unwrap());
            }
            "REQ" => {
                let sub = message[1].as_str().unwrap();
                let filters = message[2..].to_vec();
                let mut events = visible(&self.history)
                    .into_iter()
                    .filter(|event| matches(event, &filters))
                    .collect::<Vec<_>>();
                events.sort_by_key(|event| {
                    (
                        std::cmp::Reverse(event["created_at"].as_u64().unwrap()),
                        event["id"].as_str().unwrap().to_owned(),
                    )
                });
                let limit = filters
                    .iter()
                    .filter_map(|f| f.get("limit").and_then(Value::as_u64))
                    .max()
                    .unwrap_or(u64::MAX);
                let end = if self.history.lock().unwrap().page_hints {
                    let hint = if events.len() as u64 > limit {
                        "more"
                    } else {
                        "finish"
                    };
                    json!(["EOSE", sub, [hint]])
                } else {
                    json!(["EOSE", sub])
                };
                for event in events
                    .into_iter()
                    .take(usize::try_from(limit).unwrap_or(usize::MAX))
                {
                    self.deliver(sub, &event);
                }
                self.incoming.push_back(serde_json::to_vec(&end).unwrap());
                self.subscriptions.insert(sub.to_owned(), filters);
            }
            "CLOSE" => {
                self.subscriptions.remove(message[1].as_str().unwrap());
            }
            _ => panic!("unexpected relay command: {message:?}"),
        }
        Ok(())
    }
    fn step(&mut self, _: Deadline) -> Result<LinkStep, LinkError> {
        let events = visible(&self.history);
        for (sub, filters) in self.subscriptions.clone() {
            for event in events.iter().filter(|event| matches(event, &filters)) {
                self.deliver(&sub, event);
            }
        }
        let message = self.incoming.pop_front();
        if message.is_some() {
            for remaining in self.prefixes.values_mut() {
                *remaining = remaining.saturating_sub(1);
            }
        }
        Ok(message.map_or(LinkStep::Quiet, LinkStep::Message))
    }
}

struct DelayedAt(
    Arc<std::sync::atomic::AtomicBool>,
    Arc<std::sync::atomic::AtomicU64>,
);
impl Clock for DelayedAt {
    fn now_unix(&self) -> u64 {
        if self.0.swap(false, Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(4100));
        }
        self.1.load(Ordering::SeqCst)
    }
}
fn attach(
    members: &mut [Member],
    history: &History,
    delay: &Arc<std::sync::atomic::AtomicBool>,
) -> Arc<std::sync::atomic::AtomicU64> {
    let time = Arc::new(std::sync::atomic::AtomicU64::new(NOW));
    let publishers = members
        .iter()
        .map(|m| m.publisher.public())
        .collect::<Vec<_>>();
    for member in members {
        member.publishers = publishers.clone();
        member.table_root = Some([6; 32]);
        member.courier = Member::courier_for(
            Plane::Table,
            &member.identity,
            member.table_root,
            member.publisher.public(),
            publishers.clone(),
            &member.relays,
            &member.ledger,
            NOW,
        )
        .unwrap()
        .1;
        let history = history.clone();
        member.runtime = Runtime::new(
            DelayedAt(delay.clone(), time.clone()),
            OsEntropy,
            move |_, deadline| {
                let delay = {
                    let mut history = history.lock().unwrap();
                    history
                        .connection_allowances
                        .push(deadline.remaining().unwrap());
                    history.cold_delay
                };
                if let Some(delay) = delay {
                    std::thread::sleep(delay);
                }
                if deadline.is_expired() {
                    return Err(LinkError::Broken);
                }
                Ok(RuntimeLink::new(Relay {
                    history: history.clone(),
                    incoming: VecDeque::new(),
                    subscriptions: BTreeMap::new(),
                    delivered: BTreeSet::new(),
                    prefix_serial: 0,
                    prefixes: BTreeMap::new(),
                }))
            },
        );
        assert!(member.ledger.fixed_held_offers().unwrap().is_empty());
    }
    time
}
fn drive(
    member: &mut Member,
    wallet: &Wallet,
    time: &Arc<std::sync::atomic::AtomicU64>,
) -> crate::table::member::Drive {
    let now = time.fetch_add(1, Ordering::SeqCst) + 1;
    member.drive_once(wallet, &At, now).unwrap()
}

#[test]
fn fixed_nonce_offer_survives_courier_refill_and_reaches_its_proposer() {
    let (mut members, _, wallet, _) = setup();
    let history = History::default();
    let time = attach(&mut members, &history, &Arc::default());
    let window = members[1].fixed_publish_window(0, NOW).unwrap();
    assert!(members[1].ledger.negotiation_pending().unwrap().is_empty());
    assert_eq!(members[1].ledger.owed_nonce_windows().unwrap().len(), 1);
    for _ in 0..10 {
        drive(&mut members[1], &wallet, &time);
        drive(&mut members[0], &wallet, &time);
        if members[0]
            .ledger
            .fixed_held_offers()
            .unwrap()
            .iter()
            .any(|(_, o, _)| o.descriptor.id() == window)
        {
            break;
        }
    }
    let held = members[0].ledger.fixed_held_offers().unwrap();
    assert!(held.iter().any(|(owner, offer, free)| *owner == 1
        && offer.descriptor.id() == window
        && *free == u32::MAX));
    assert!(members[0]
        .ledger
        .motion(&Txid::all_zeros())
        .unwrap()
        .is_none());
}

#[test]
fn fixed_member_frost_payment_traverses_the_real_courier_in_three_visits() {
    let (mut members, _, wallet, psbt) = setup_threshold(3);
    let history = History::default();
    history.lock().unwrap().page_hints = true;
    let time = attach(&mut members, &history, &Arc::default());
    for signer in members.iter_mut().skip(1) {
        signer.fixed_publish_window(0, NOW).unwrap();
    }
    for _ in 0..48 {
        for m in &mut members {
            drive(m, &wallet, &time);
        }
        let owners = members[0]
            .ledger
            .fixed_held_offers()
            .unwrap()
            .into_iter()
            .map(|(seat, _, _)| seat)
            .collect::<BTreeSet<_>>();
        if owners.len() == 4 {
            break;
        }
    }
    assert_eq!(
        members[0]
            .ledger
            .fixed_held_offers()
            .unwrap()
            .into_iter()
            .map(|(seat, _, _)| seat)
            .collect::<BTreeSet<_>>()
            .len(),
        4
    );
    let review = members[0]
        .review_payment_at(&wallet, &psbt.serialize(), "three visits", NOW)
        .unwrap();
    let txid = review.txid();
    members[0]
        .commit_approval(&wallet, &Chain, &review, NOW)
        .unwrap();
    // After the original reaches the relay the proposer leaves, permanently
    // for this test. Each later approver also gets just one visit.
    for _ in 0..12 {
        members[0].ledger.musig2_chain_checked(txid, true);
        drive(&mut members[0], &wallet, &time);
        if members[0]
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
        members[0]
            .ledger
            .owed()
            .unwrap()
            .iter()
            .all(|r| r.txid != Some(txid)),
        "proposer original must actually leave"
    );
    for _ in 0..48 {
        members[0].ledger.musig2_chain_checked(txid, true);
        drive(&mut members[0], &wallet, &time);
        if matches!(
            members[0]
                .ledger
                .signing_delivery_episode(&txid)
                .unwrap()
                .unwrap()
                .phase,
            crate::store::signing_delivery::Phase::Checked { .. }
        ) {
            break;
        }
    }
    let delivery = members[0]
        .ledger
        .signing_delivery_episode(&txid)
        .unwrap()
        .unwrap();
    assert!(
        matches!(
            delivery.phase,
            crate::store::signing_delivery::Phase::Checked { .. }
        ),
        "the proposer must process a finite read after its original was handed off: {delivery:?}"
    );
    let observed = members[0]
        .payment_delivery(&txid, time.load(std::sync::atomic::Ordering::SeqCst))
        .unwrap()
        .unwrap();
    assert_eq!(
        observed.phase,
        crate::table::member::PaymentDeliveryPhase::Checked
    );
    assert_eq!(observed.required_messages, observed.handed_off_messages);
    assert_eq!(
        members[0].frost_status(&txid).unwrap().state,
        "waiting_for_signatures"
    );
    for seat in [1usize, 2] {
        // A turn reads at most eight relay frames, the backlog arrives once per
        // subscription after the reconnect, and the manifest check takes about
        // thirteen more turns: 26 and 27 turns were measured.
        for _ in 0..48 {
            drive(&mut members[seat], &wallet, &time);
            if members[seat].ledger.motion(&txid).unwrap().is_some() {
                break;
            }
        }
        let review = members[seat].review_motion(&wallet, &txid).unwrap();
        members[seat]
            .commit_approval(&wallet, &Chain, &review, NOW)
            .unwrap();
        for _ in 0..24 {
            members[seat].ledger.musig2_chain_checked(txid, true);
            drive(&mut members[seat], &wallet, &time);
            if members[seat]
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
            members[seat]
                .ledger
                .owed()
                .unwrap()
                .iter()
                .all(|r| r.txid != Some(txid)),
            "approval/final original must leave"
        );
    }
    let stored = members[2].ledger.motion(&txid).unwrap().unwrap();
    let held = members[2].frost_hold(&wallet, &stored.psbt, &txid).unwrap();
    assert!(held.complete());
    members[2]
        .index_verified_proposal(&wallet, &txid, None)
        .unwrap();
    let status = members[2].frost_status(&txid).unwrap();
    assert_eq!(status.state, "complete");
    assert!(status.approved && status.signature_saved);
    assert_eq!(
        members[2]
            .proposal_summary(&txid)
            .unwrap()
            .unwrap()
            .signatures,
        3
    );
    let dispatch = members[2]
        .begin_broadcast_dispatch(&wallet, &Chain, &txid, NOW)
        .unwrap()
        .unwrap();
    let ordinal = dispatch.attempt_ordinal();
    let sent = dispatch.send(&Chain);
    members[2]
        .record_broadcast_result(&txid, ordinal, sent)
        .unwrap();

    held.verify_final_transaction(&Member::extract_musig2_tx(&held.psbt).unwrap())
        .unwrap();
    for seat in [3usize, 4] {
        assert!(members[seat].ledger.motion(&txid).unwrap().is_none());
    }
}

/// Per-route relay fakes. Every configured relay URL gets its own store and its
/// own behaviour, so what one relay stores, serves or acknowledges is
/// independent of the others. Transport only: every envelope, admission, F3
/// commit, reducer, courier and delivery driver on the member side is real.
#[allow(dead_code)]
mod routed {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicU64};

    /// Three distinct routes `validate_relays` accepts (invitation.rs:63). The
    /// single-relay fixture already uses the first one. They are never dialled:
    /// the runtime connector maps each URL to an in-process fake.
    pub(super) const ROUTES: [&str; 3] = [
        "ws://127.0.0.1:1/",
        "ws://127.0.0.1:2/",
        "ws://127.0.0.1:3/",
    ];

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(super) enum Behaviour {
        /// Stores, serves and acknowledges every EVENT.
        Honest,
        /// Stores and serves every EVENT but never delivers its OK.
        WithholdAcks,
        /// Accepts the connection, swallows every frame, answers nothing and
        /// stores nothing. Its lane never finishes bootstrap.
        Silent,
        /// Refuses every dial and breaks an existing lane.
        Down,
    }

    #[derive(Clone)]
    pub(super) struct Route {
        history: History,
        behaviour: Arc<Mutex<Behaviour>>,
    }

    impl Route {
        pub(super) fn new(behaviour: Behaviour) -> Self {
            Self {
                history: History::default(),
                behaviour: Arc::new(Mutex::new(behaviour)),
            }
        }
        pub(super) fn report_page_bounds(&self) {
            self.history.lock().unwrap().page_hints = true;
        }
        pub(super) fn set(&self, behaviour: Behaviour) {
            *self.behaviour.lock().unwrap() = behaviour;
        }
        pub(super) fn behaviour(&self) -> Behaviour {
            *self.behaviour.lock().unwrap()
        }
        /// Store one exact outbox wrap here, as if its author had published it
        /// to this relay only. Returns the event id (lower hex).
        pub(super) fn insert(&self, event_json: &[u8]) -> String {
            let event: Value = serde_json::from_slice(event_json).unwrap();
            let id = event["id"].as_str().unwrap().to_owned();
            self.history
                .lock()
                .unwrap()
                .events
                .insert(id.clone(), event);
            id
        }
        pub(super) fn holds(&self, id: &str) -> bool {
            self.history.lock().unwrap().events.contains_key(id)
        }
        pub(super) fn stored(&self) -> usize {
            self.history.lock().unwrap().events.len()
        }
        /// Keep the event stored but leave it out of every read and live feed
        /// (`visible` in this file filters `withheld` for REQ and for `step`).
        pub(super) fn withhold(&self, id: &str) {
            self.history.lock().unwrap().withheld.insert(id.to_owned());
        }
        pub(super) fn release(&self, id: &str) {
            self.history.lock().unwrap().withheld.remove(id);
        }
    }

    /// The file's `Relay` fake behind a per-route behaviour switch.
    struct RoutedLink {
        inner: Relay,
        behaviour: Arc<Mutex<Behaviour>>,
    }

    impl RoutedLink {
        fn behaviour(&self) -> Behaviour {
            *self.behaviour.lock().unwrap()
        }
    }

    fn is_publication_receipt(bytes: &[u8]) -> bool {
        serde_json::from_slice::<Value>(bytes)
            .is_ok_and(|message| message[0].as_str() == Some("OK"))
    }

    impl RelayLink for RoutedLink {
        fn supports_observation_prefix(&self) -> bool {
            true
        }
        fn capture_observation_prefix(&mut self) -> Option<u64> {
            self.inner.capture_observation_prefix()
        }
        fn observation_prefix_drained(&self, token: u64) -> bool {
            self.inner.observation_prefix_drained(token)
        }
        fn release_observation_prefix(&mut self, token: u64) {
            self.inner.release_observation_prefix(token)
        }
        fn send(&mut self, bytes: &[u8], deadline: Deadline) -> Result<(), LinkError> {
            match self.behaviour() {
                Behaviour::Down => Err(LinkError::Broken),
                Behaviour::Silent => Ok(()),
                Behaviour::Honest | Behaviour::WithholdAcks => self.inner.send(bytes, deadline),
            }
        }
        fn step(&mut self, deadline: Deadline) -> Result<LinkStep, LinkError> {
            match self.behaviour() {
                Behaviour::Down => Err(LinkError::Broken),
                Behaviour::Silent => Ok(LinkStep::Quiet),
                Behaviour::Honest => self.inner.step(deadline),
                // The inner fake queues OK on send; dropping it here withholds
                // the receipt while the event stays stored and readable.
                Behaviour::WithholdAcks => loop {
                    match self.inner.step(deadline)? {
                        LinkStep::Message(bytes) if is_publication_receipt(&bytes) => continue,
                        other => return Ok(other),
                    }
                },
            }
        }
    }

    /// Like this file's `attach` (frost_relay_tests.rs:166), but relay i of
    /// each member's configured list is `routes[i]`. It does not assert an
    /// empty offer cache, so supply may be delivered directly beforehand.
    pub(super) fn attach_routes(members: &mut [Member], routes: &[Route]) -> Arc<AtomicU64> {
        let time = Arc::new(AtomicU64::new(NOW));
        let publishers = members
            .iter()
            .map(|m| m.publisher.public())
            .collect::<Vec<_>>();
        for member in members.iter_mut() {
            assert_eq!(
                member.relays.len(),
                routes.len(),
                "one fake route per configured relay"
            );
            member.publishers = publishers.clone();
            member.table_root = Some([6; 32]);
            member.courier = Member::courier_for(
                Plane::Table,
                &member.identity,
                member.table_root,
                member.publisher.public(),
                publishers.clone(),
                &member.relays,
                &member.ledger,
                NOW,
            )
            .unwrap()
            .1;
            let by_url = member
                .relays
                .iter()
                .cloned()
                .zip(routes.iter().cloned())
                .collect::<BTreeMap<String, Route>>();
            member.runtime = Runtime::new(
                DelayedAt(Arc::new(AtomicBool::new(false)), time.clone()),
                OsEntropy,
                move |url, deadline| {
                    let route = by_url.get(url).expect("only configured routes are dialled");
                    if deadline.is_expired() || route.behaviour() == Behaviour::Down {
                        return Err(LinkError::Broken);
                    }
                    Ok(RuntimeLink::new(RoutedLink {
                        inner: Relay {
                            history: route.history.clone(),
                            incoming: VecDeque::new(),
                            subscriptions: BTreeMap::new(),
                            delivered: BTreeSet::new(),
                            prefix_serial: 0,
                            prefixes: BTreeMap::new(),
                        },
                        behaviour: route.behaviour.clone(),
                    }))
                },
            );
        }
        time
    }

    /// One real member turn one simulated second later (the file's `drive`,
    /// for any wallet view). `fresh` payments get a chain check first, as the
    /// three-visit test does (frost_relay_tests.rs:266).
    pub(super) fn drive_fresh(
        member: &mut Member,
        wallet: &impl WalletView,
        time: &Arc<AtomicU64>,
        fresh: &[Txid],
    ) -> (u64, crate::table::member::Drive) {
        for txid in fresh {
            member.ledger.musig2_chain_checked(*txid, true);
        }
        let now = time.fetch_add(1, Ordering::SeqCst) + 1;
        (now, member.drive_once(wallet, &At, now).unwrap())
    }

    pub(super) fn episode(member: &Member, txid: &Txid) -> crate::store::signing_delivery::Episode {
        member
            .ledger
            .signing_delivery_episode(txid)
            .unwrap()
            .expect("an explicit local action opened this delivery window")
    }

    pub(super) fn event_hex(event_json: &[u8]) -> String {
        serde_json::from_slice::<Value>(event_json).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    pub(super) fn owed_for(member: &Member, txid: &Txid) -> Vec<crate::store::orderings::OwedWrap> {
        member
            .ledger
            .owed()
            .unwrap()
            .into_iter()
            .filter(|row| row.txid == Some(*txid))
            .collect()
    }

    /// Nonce positions this member's own windows have consumed.
    pub(super) fn consumed(member: &Member) -> u32 {
        member
            .ledger
            .nonce_windows()
            .unwrap()
            .windows
            .values()
            .map(|w| w.used().count_ones())
            .sum()
    }

    /// Each owner publishes one window for `proposer`; the proposer absorbs and
    /// promotes exactly that offer (the pattern of frost_session_tests.rs:2441-2445).
    pub(super) fn supply(
        members: &mut [Member],
        proposer: usize,
        owners: &[usize],
        wallet: &impl WalletView,
    ) {
        for &owner in owners {
            let window = members[owner]
                .fixed_publish_window(proposer as u8, NOW)
                .unwrap();
            let offers = members[owner]
                .ledger
                .owed_nonce_windows()
                .unwrap()
                .into_iter()
                .filter(|r| {
                    members[owner]
                        .ledger
                        .fixed_offer_window(&r.event_id)
                        .unwrap()
                        == Some(window)
                })
                .map(|r| (members[owner].publisher.public(), r.event_json))
                .collect::<Vec<_>>();
            assert_eq!(offers.len(), 1, "one owed offer per new window");
            absorb_events(&mut members[proposer], wallet, &offers);
            members[proposer].fixed_promote_ready_offers(19).unwrap();
        }
    }

    /// `setup_quorum` (frost_session_tests.rs:67-200) with an explicit relay
    /// list. Keys, shares, policy, scope, stream and coin are identical; only
    /// the member's configured routes (and the temp directory prefix) differ.
    pub(super) fn setup_routes(
        threshold: u16,
        count: usize,
        relays: &[&str],
    ) -> (Vec<Member>, Vec<StoreLayout>, Wallet, Psbt) {
        crate::table::nonce_marker::ensure_for_this_thread();
        let shares = (1..=count)
            .map(|x| {
                7 + 11 * x as u16
                    + if threshold == 3 {
                        13 * (x * x) as u16
                    } else {
                        0
                    }
            })
            .collect::<Vec<_>>();
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let run = NEXT.fetch_add(1, Ordering::Relaxed);
        let secp = Secp256k1::new();
        let pk = |n| {
            PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&scalar(n)).unwrap())
                .serialize()
        };
        let policy = RangedFrost::new(
            bitcoin::Network::Regtest,
            ThresholdInfo::new(
                threshold as u32,
                pk(7),
                shares.iter().map(|s| pk(*s)).collect(),
            )
            .unwrap(),
        )
        .unwrap();
        let scope = Scope {
            profile: [1; 32],
            chain: [2; 32],
            wallet: [3; 32],
            policy: [4; 32],
            epoch: 0,
        };
        let seals = (11..11 + count as u16)
            .map(|n| SecretKey::from_slice(&scalar(n)).unwrap())
            .collect::<Vec<_>>();
        let mut members = Vec::new();
        let mut layouts = Vec::new();
        for seat in 0..count {
            let home = std::env::temp_dir()
                .join(format!("frost-routes-{}-{run}-{seat}", std::process::id()));
            std::fs::create_dir_all(&home).unwrap();
            let layout = StoreLayout::beside(&home, "member");
            let master =
                Xpriv::new_master(bitcoin::Network::Regtest, &[seat as u8 + 21; 32]).unwrap();
            let path = DerivationPath::from_str("m/48'/1'/0'/2'").unwrap();
            let account = AccountKey::new(
                master.fingerprint(&secp),
                path.clone(),
                master.derive_priv(&secp, &path).unwrap(),
            );
            let mut member = Member::threshold_fixture(
                &layout,
                Identity {
                    session_id: [5; 32],
                    wallet_id: [3; 32],
                    network: crate::Network::Regtest,
                    members: count,
                    threshold,
                    my_slot: seat as u8,
                    table_created: NOW - 3600,
                },
                account,
                &seals,
                [6; 32],
                [4; 32],
                relays.iter().map(|r| (*r).to_owned()).collect(),
                "FROST test",
                NOW,
            );
            member.operating_policy = Some(OperatingPolicy::KeyPath(KeyPathPolicy::Frost(
                policy.clone(),
            )));
            member.frost_scope = Some(scope.clone());
            member.frost_share = Some(std::sync::Arc::new(SecretShare::from_bytes(scalar(shares[seat])).unwrap()));
            members.push(member);
            layouts.push(layout);
        }
        for m in &mut members {
            m.ledger
                .select_proposal_policy(agreed_envelope().id())
                .unwrap();
        }
        let coin = ResolvedInput {
            outpoint: OutPoint {
                txid: Txid::from_byte_array([7; 32]),
                vout: 0,
            },
            txout: TxOut {
                value: Amount::from_sat(100_000),
                script_pubkey: policy.script_pubkey(Keychain::External, 0).unwrap(),
            },
            keychain: Keychain::External,
            derivation_index: 0,
        };
        let tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: coin.outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(98_000),
                script_pubkey: ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array(
                    [8; 20],
                )),
            }],
        };
        let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
        psbt.inputs[0].witness_utxo = Some(coin.txout.clone());
        (members, layouts, Wallet(coin), psbt)
    }

    /// The manifest fragment an outbox wrap carries, if it carries one.
    pub(super) fn fragment_of(
        member: &Member,
        row: &crate::store::orderings::OwedWrap,
    ) -> Option<crate::motion::sign_protocol::Fragment> {
        let event: Value = serde_json::from_slice(&row.event_json).ok()?;
        let opened = crate::envelope::open::open_wrap(
            &member.stream,
            &member.identity.wallet_id,
            event["content"].as_str()?,
        )
        .ok()?;
        match opened.payload {
            Payload::FixedSigning { body, .. } if body.get(1) == Some(&2) => {
                crate::motion::sign_protocol::Fragment::decode(&body).ok()
            }
            _ => None,
        }
    }
}

/// Plan §3.2 item 2. Every member-level FROST/MuSig2 fixture used one relay, so
/// q = floor(R/2)+1 was exercised only in storage tests. These use R = 3, q = 2.
mod three_relays {
    use super::routed::*;
    use super::*;
    use crate::store::signing_delivery::{Phase, Stop, LIFETIME};
    use crate::table::member::PaymentDeliveryPhase as P;

    fn checked_routes(phase: &Phase) -> Option<(u8, u8)> {
        match phase {
            Phase::Checked {
                routes, processed, ..
            } => Some((*routes, *processed)),
            _ => None,
        }
    }

    /// (a) One relay acknowledges, one stores but never acknowledges, one is
    /// silent. Nothing is "shared" and no read fence starts until a strict
    /// majority acknowledged every original; the silent relay never counts
    /// toward the handoff or the read, and decides nothing else either.
    #[test]
    fn a_fixed_payment_is_shared_only_on_a_strict_relay_majority_and_silence_decides_nothing() {
        let (mut members, _layouts, wallet, psbt) = setup_routes(2, 3, &ROUTES);
        supply(&mut members, 0, &[2], &wallet);
        let routes = [
            Route::new(Behaviour::Honest),
            Route::new(Behaviour::WithholdAcks),
            Route::new(Behaviour::Silent),
        ];
        for route in &routes {
            route.report_page_bounds();
        }
        let time = attach_routes(&mut members, &routes);
        let t0 = time.load(std::sync::atomic::Ordering::SeqCst);
        let review = members[0]
            .review_payment_at(&wallet, &psbt.serialize(), "three relays", t0)
            .unwrap();
        let txid = review.txid();
        members[0]
            .commit_approval(&wallet, &Chain, &review, t0)
            .unwrap();
        let opened = episode(&members[0], &txid);
        assert_eq!((opened.started, opened.expires), (t0, t0 + LIFETIME));
        let consent = members[0].ledger.exact_authorization(&txid).unwrap();

        // 1. One acknowledgement out of three is never a handoff, however long
        //    it lasts. 45 s is past ATTEMPT_TIMEOUT_SECONDS (outbox.rs:191), so
        //    the withheld receipts have timed out and been re-sent at least once.
        let mut now = t0;
        for _ in 0..45 {
            now = drive_fresh(&mut members[0], &wallet, &time, &[txid]).0;
            let d = members[0]
                .payment_delivery(&txid, now)
                .unwrap()
                .expect("a saved local approval has a delivery record");
            assert_eq!(d.relay_count, 3);
            assert!(matches!(d.phase, P::Preparing | P::Sharing), "{d:?}");
            assert!(
                d.minimum_acknowledged_relays <= 1 && d.handed_off_messages == 0,
                "{d:?}"
            );
            assert!(
                d.work_active,
                "an unfinished handoff keeps bounded work eligible"
            );
            let e = episode(&members[0], &txid);
            assert_eq!(
                e.phase,
                Phase::Sending,
                "no post-send read before a majority fence"
            );
            assert_eq!(
                (e.generation, e.expires),
                (opened.generation, opened.expires)
            );
        }
        let d = members[0].payment_delivery(&txid, now).unwrap().unwrap();
        assert_eq!(
            (d.phase, d.minimum_acknowledged_relays),
            (P::Sharing, 1),
            "{d:?}"
        );
        let rows = owed_for(&members[0], &txid);
        assert!(
            !rows.is_empty(),
            "the originals stay owed until every relay took them"
        );
        for row in &rows {
            let id = event_hex(&row.event_json);
            assert_eq!(
                row.relay_ok_mask, 0b001,
                "only the honest relay's receipt bit"
            );
            assert!(
                routes[0].holds(&id) && routes[1].holds(&id),
                "the withholding relay did store it"
            );
            assert!(!routes[2].holds(&id), "the silent relay stored nothing");
        }
        assert_eq!(
            members[0].signing_delivery_deadline(now).unwrap(),
            Some(opened.expires),
            "the owner keeps its original window while the handoff is short of a majority"
        );

        // 2. The second relay starts answering: two of three is a strict majority.
        routes[1].set(Behaviour::Honest);
        let mut shared = None;
        for _ in 0..240 {
            now = drive_fresh(&mut members[0], &wallet, &time, &[txid]).0;
            let d = members[0].payment_delivery(&txid, now).unwrap().unwrap();
            if d.phase != P::Sharing {
                shared = Some(d);
                break;
            }
        }
        let d = shared.expect("re-sent originals are acknowledged by a second relay");
        assert!(
            matches!(d.phase, P::Shared | P::Checking | P::Checked),
            "{d:?}"
        );
        assert_eq!(
            d.minimum_acknowledged_relays, 2,
            "the silent relay never counts"
        );
        assert_eq!(d.handed_off_messages, d.required_messages);

        // 3. The post-send read finishes on the two answering routes. The silent
        //    route's missing EOSE neither holds it open nor is counted.
        for _ in 0..120 {
            if checked_routes(&episode(&members[0], &txid).phase).is_some() {
                break;
            }
            now = drive_fresh(&mut members[0], &wallet, &time, &[txid]).0;
        }
        let e = episode(&members[0], &txid);
        let (requested, processed) = checked_routes(&e.phase)
            .unwrap_or_else(|| panic!("the read must finish with two of three routes: {e:?}"));
        assert_eq!((requested, processed), (0b111, 0b011));
        assert_eq!(
            members[0]
                .payment_delivery(&txid, now)
                .unwrap()
                .unwrap()
                .phase,
            P::Checked
        );

        // 4. Nothing a relay did, or failed to do, decided anything else.
        assert_eq!(
            (e.generation, e.started, e.expires),
            (opened.generation, opened.started, opened.expires)
        );
        assert_eq!(
            members[0].ledger.exact_authorization(&txid).unwrap(),
            consent
        );
        assert!(members[0]
            .ledger
            .fixed_payment(&txid)
            .unwrap()
            .unwrap()
            .completion
            .is_none());
        assert_eq!(consumed(&members[0]), 0, "no relay outcome spends a nonce");
        members[0].ledger.musig2_chain_checked(txid, true);
        assert_eq!(
            members[0].frost_status(&txid).unwrap().state,
            "waiting_for_signatures"
        );
        assert!(
            owed_for(&members[0], &txid)
                .iter()
                .all(|r| r.relay_ok_mask == 0b011),
            "the silent relay is still owed its copy (a repair obligation, not a handoff)"
        );
        assert_eq!(routes[2].stored(), 0);
        assert_eq!(
            members[0].signing_delivery_deadline(now).unwrap(),
            None,
            "copies still owed to a silent relay do not keep the owner running"
        );
    }

    /// (a, second half) Completion comes from verified signatures, never from a
    /// relay majority: with one relay withholding receipts and one silent for
    /// the whole run, the payment still completes and the window closes on it.
    #[test]
    fn a_verified_completion_needs_no_relay_majority_and_silence_cannot_block_it() {
        let (mut members, _layouts, wallet, psbt) = setup_routes(2, 3, &ROUTES);
        supply(&mut members, 0, &[2], &wallet);
        let routes = [
            Route::new(Behaviour::Honest),
            Route::new(Behaviour::WithholdAcks),
            Route::new(Behaviour::Silent),
        ];
        let time = attach_routes(&mut members, &routes);
        let t0 = time.load(std::sync::atomic::Ordering::SeqCst);
        let review = members[0]
            .review_payment_at(&wallet, &psbt.serialize(), "no majority needed", t0)
            .unwrap();
        let txid = review.txid();
        members[0]
            .commit_approval(&wallet, &Chain, &review, t0)
            .unwrap();
        // Enough owner turns to connect, bootstrap, publish and read the one OK.
        for _ in 0..10 {
            drive_fresh(&mut members[0], &wallet, &time, &[txid]);
        }
        // The approver reads the proposal from the relays and approves once.
        let mut approved = false;
        for _ in 0..60 {
            let now = drive_fresh(&mut members[2], &wallet, &time, &[txid]).0;
            if members[2].ledger.motion(&txid).unwrap().is_some() {
                let review = members[2].review_motion(&wallet, &txid).unwrap();
                members[2]
                    .commit_approval(&wallet, &Chain, &review, now)
                    .unwrap();
                approved = true;
                break;
            }
        }
        assert!(
            approved,
            "the proposal is readable from relays that never made a majority"
        );
        for _ in 0..6 {
            drive_fresh(&mut members[2], &wallet, &time, &[txid]);
        }
        // Before the proposer reads the approval: one relay of three acknowledged.
        let before = members[0]
            .payment_delivery(&txid, time.load(std::sync::atomic::Ordering::SeqCst))
            .unwrap()
            .unwrap();
        assert_eq!(
            (before.phase, before.minimum_acknowledged_relays),
            (P::Sharing, 1),
            "{before:?}"
        );
        let mut complete = false;
        let mut most_acknowledged = before.minimum_acknowledged_relays;
        for _ in 0..60 {
            let now = drive_fresh(&mut members[0], &wallet, &time, &[txid]).0;
            if members[0]
                .ledger
                .fixed_payment(&txid)
                .unwrap()
                .unwrap()
                .completion
                .is_some()
            {
                complete = true;
                break;
            }
            // Up to the completing turn the proposal never had a relay majority.
            let d = members[0].payment_delivery(&txid, now).unwrap().unwrap();
            assert!(
                !matches!(d.phase, P::Shared | P::Checking | P::Checked),
                "{d:?}"
            );
            most_acknowledged = most_acknowledged.max(d.minimum_acknowledged_relays);
            for row in owed_for(&members[0], &txid) {
                assert_eq!(
                    row.relay_ok_mask & 0b110,
                    0,
                    "neither the withholding nor the silent relay acknowledged"
                );
            }
        }
        assert!(
            complete,
            "the proposer completes from authenticated messages alone"
        );
        assert_eq!(
            most_acknowledged, 1,
            "one acknowledging relay of three, never a majority"
        );
        // REVIEW: the delivery projection after completion is not asserted; the
        // payment's fixed capacity/active state may change at completion, which
        // would make `payment_delivery` report Preparing rather than Sharing.
        let e = episode(&members[0], &txid);
        assert!(
            matches!(
                e.phase,
                Phase::Broadcasting { .. } | Phase::Stopped(Stop::Complete)
            ),
            "verified completion ends the signing wait without a relay quorum: {e:?}"
        );
        assert_eq!(e.expires, t0 + LIFETIME);
        let stored = members[0].ledger.motion(&txid).unwrap().unwrap();
        let held = members[0].frost_hold(&wallet, &stored.psbt, &txid).unwrap();
        assert!(held.complete());
        held.verify_final_transaction(&Member::extract_musig2_tx(&held.psbt).unwrap())
            .unwrap();
        assert_eq!(routes[2].stored(), 0);
    }

    /// (b) Every relay stores the approver's messages but leaves them out of
    /// every read. The proposer's post-send read still finishes (it processed
    /// what was returned), and that finished read proves nothing: the payment is
    /// neither complete nor closed, consent is unchanged and no work is invented.
    /// When one relay later returns the messages, an ordinary turn completes it.
    #[test]
    fn a_read_that_leaves_out_the_approval_is_not_proof_and_the_approval_still_completes() {
        omitted_approval(true);
    }

    #[test]
    fn sparse_plain_eose_leaves_coverage_unknown_but_accepts_a_later_approval() {
        omitted_approval(false);
    }

    fn omitted_approval(page_hints: bool) {
        let (mut members, _layouts, wallet, psbt) = setup_routes(2, 3, &ROUTES);
        supply(&mut members, 0, &[2], &wallet);
        let routes = [
            Route::new(Behaviour::Honest),
            Route::new(Behaviour::Honest),
            Route::new(Behaviour::Honest),
        ];
        if page_hints {
            for route in &routes {
                route.report_page_bounds();
            }
        }
        let time = attach_routes(&mut members, &routes);
        let t0 = time.load(std::sync::atomic::Ordering::SeqCst);
        let review = members[0]
            .review_payment_at(&wallet, &psbt.serialize(), "omitted", t0)
            .unwrap();
        let txid = review.txid();
        members[0]
            .commit_approval(&wallet, &Chain, &review, t0)
            .unwrap();
        let consent = members[0].ledger.exact_authorization(&txid).unwrap();
        // The approver's own delivery is not under test: it receives directly.
        let proposal = payment_events(&members[0], txid);
        absorb_events(&mut members[2], &wallet, &proposal);
        members[2]
            .fixed_test_finish_public_inbox(&wallet, NOW)
            .unwrap();
        let peer = members[2].review_motion(&wallet, &txid).unwrap();
        members[2]
            .commit_approval(&wallet, &Chain, &peer, t0)
            .unwrap();
        let mut hidden = Vec::new();
        for row in owed_for(&members[2], &txid) {
            for route in &routes {
                let id = route.insert(&row.event_json);
                route.withhold(&id);
            }
            hidden.push(event_hex(&row.event_json));
        }
        assert!(
            !hidden.is_empty(),
            "the approver retained public messages for this payment"
        );

        let mut now = t0;
        for _ in 0..120 {
            now = drive_fresh(&mut members[0], &wallet, &time, &[txid]).0;
            if checked_routes(&episode(&members[0], &txid).phase).is_some() {
                break;
            }
        }
        let e = episode(&members[0], &txid);
        if page_hints {
            let (_, processed) = checked_routes(&e.phase).expect("processed relay histories");
            assert!(processed.count_ones() >= 2);
        } else {
            assert!(
                checked_routes(&e.phase).is_none(),
                "a singleton at the observed relay cap leaves a timestamp gap"
            );
        }
        for id in &hidden {
            assert!(
                routes.iter().all(|r| r.holds(id)),
                "stored everywhere, returned nowhere"
            );
        }
        // The finished read is not evidence of absence, of refusal or of receipt.
        assert!(members[0]
            .ledger
            .fixed_payment(&txid)
            .unwrap()
            .unwrap()
            .completion
            .is_none());
        let state = members[0]
            .ledger
            .proposal_lifecycle(&txid)
            .unwrap()
            .unwrap();
        assert!(
            state.permits_signing() && !state.discarded,
            "an omission closes nothing"
        );
        assert_eq!(
            members[0].ledger.exact_authorization(&txid).unwrap(),
            consent
        );
        assert_eq!(consumed(&members[0]), 0);
        members[0].ledger.musig2_chain_checked(txid, true);
        assert_eq!(
            members[0].frost_status(&txid).unwrap().state,
            "waiting_for_signatures"
        );
        let observed = members[0].payment_delivery(&txid, now).unwrap().unwrap();
        assert_eq!(observed.phase == P::Checked, page_hints);
        if page_hints {
            assert!(members[0].signing_delivery_deadline(now).unwrap().is_none());
        }
        assert_eq!(
            e.expires,
            t0 + LIFETIME,
            "an omission neither ends nor extends the window"
        );

        // One relay stops omitting. A later ordinary turn completes the payment.
        for id in &hidden {
            routes[0].release(id);
        }
        let mut complete = false;
        for _ in 0..120 {
            now = drive_fresh(&mut members[0], &wallet, &time, &[txid]).0;
            if members[0]
                .ledger
                .fixed_payment(&txid)
                .unwrap()
                .unwrap()
                .completion
                .is_some()
            {
                complete = true;
                break;
            }
        }
        // REVIEW: relies on the fake's standing feed re-serving a released
        // event (`Relay::step` delivers every visible match per subscription).
        // If the courier retired that feed, the recovery head checks must fetch
        // it instead; raise the bound to cover the Wallet recovery cadence.
        assert!(
            complete,
            "the returned approval completes the payment on a later turn"
        );
        let stored = members[0].ledger.motion(&txid).unwrap().unwrap();
        let held = members[0].frost_hold(&wallet, &stored.psbt, &txid).unwrap();
        assert!(held.complete());
        held.verify_final_transaction(&Member::extract_musig2_tx(&held.psbt).unwrap())
            .unwrap();
        let _ = now;
    }

    /// (c, proposer side) Every fragment of the manifest needs its own strict
    /// majority, and the majorities need not be the same relays. One fragment
    /// short keeps the whole payment unshared. Seam: per-relay receipt masks via
    /// `f3_merge_batch` (orderings.rs:1068, ORed at :1302-1311), as the S15
    /// fixture does (frost_session_tests.rs:2536) - no courier involved.
    #[test]
    fn every_manifest_fragment_needs_its_own_relay_majority_and_the_majorities_may_differ() {
        let (mut members, _layouts, _single, psbt) = setup_routes(2, 3, &ROUTES);
        let (largest, wallet) = largest_payment(&members, &psbt);
        supply(&mut members, 0, &[1, 2], &wallet);
        let review = members[0]
            .review_payment_at(&wallet, &largest.serialize(), "fragments", NOW)
            .unwrap();
        let txid = review.txid();
        members[0]
            .commit_approval(&wallet, &Chain, &review, NOW)
            .unwrap();
        let rows = owed_for(&members[0], &txid);
        let mut fragments = rows
            .iter()
            .filter_map(|row| fragment_of(&members[0], row).map(|f| (row.event_id, f.index)))
            .collect::<Vec<_>>();
        fragments.sort_by_key(|(_, index)| *index);
        assert!(
            fragments.len() >= 2,
            "REVIEW: the fixture must produce a multi-fragment manifest, got {}",
            fragments.len()
        );
        let d = members[0].payment_delivery(&txid, NOW).unwrap().unwrap();
        assert_eq!(d.phase, P::Sharing);
        assert_eq!(d.handed_off_messages, 0);
        assert!(
            d.required_messages as usize >= fragments.len(),
            "every fragment is a required original"
        );
        // Any non-fragment original is taken by every relay so only fragments decide.
        let others = rows
            .iter()
            .filter(|r| !fragments.iter().any(|(id, _)| *id == r.event_id))
            .map(|r| (r.event_id, 0b111u8))
            .collect::<Vec<_>>();
        if !others.is_empty() {
            members[0]
                .ledger
                .commit_inbound(crate::store::orderings::CommitBatch {
                    acknowledged: &others,
                    ..Default::default()
                })
                .unwrap();
        }
        // Different pairs for different fragments; the first gets one relay only.
        let pairs = [0b011u8, 0b110, 0b101];
        let acks = fragments
            .iter()
            .enumerate()
            .map(|(i, (id, _))| (*id, if i == 0 { 0b001 } else { pairs[i % 3] }))
            .collect::<Vec<_>>();
        members[0]
            .ledger
            .commit_inbound(crate::store::orderings::CommitBatch {
                acknowledged: &acks,
                ..Default::default()
            })
            .unwrap();
        let d = members[0].payment_delivery(&txid, NOW).unwrap().unwrap();
        assert_eq!(
            d.phase,
            P::Sharing,
            "one fragment short of a majority leaves the payment unshared"
        );
        assert_eq!(d.minimum_acknowledged_relays, 1);
        assert_eq!(d.handed_off_messages, d.required_messages - 1);
        // A receipt bit outside the configured list cannot stand in for a real
        // relay: `signing_outgoing` masks by the route mask (signing_delivery_store.rs:216).
        // (The courier never produces such a bit; this pins the projection's own guard.)
        members[0]
            .ledger
            .commit_inbound(crate::store::orderings::CommitBatch {
                acknowledged: &[(fragments[0].0, 0b1000)],
                ..Default::default()
            })
            .unwrap();
        let d = members[0].payment_delivery(&txid, NOW).unwrap().unwrap();
        assert_eq!(
            (d.phase, d.minimum_acknowledged_relays),
            (P::Sharing, 1),
            "{d:?}"
        );
        // The second relay takes the first fragment: every part has two of three.
        members[0]
            .ledger
            .commit_inbound(crate::store::orderings::CommitBatch {
                acknowledged: &[(fragments[0].0, 0b010)],
                ..Default::default()
            })
            .unwrap();
        let d = members[0].payment_delivery(&txid, NOW).unwrap().unwrap();
        assert_eq!(d.phase, P::Shared);
        assert_eq!(d.minimum_acknowledged_relays, 2);
        assert_eq!(d.handed_off_messages, d.required_messages);
        let masks = fragments
            .iter()
            .map(|(id, _)| {
                owed_for(&members[0], &txid)
                    .into_iter()
                    .find(|r| r.event_id == *id)
                    .expect("no fragment reached all three relays, so it is still owed")
                    .relay_ok_mask
                    & 0b111
            })
            .collect::<Vec<_>>();
        assert!(masks.iter().all(|m| m.count_ones() == 2), "{masks:?}");
        assert!(
            masks.windows(2).any(|w| w[0] != w[1]),
            "different majorities per fragment: {masks:?}"
        );
    }

    /// (c, receiver side) Fragment i of the manifest is stored only on relay
    /// i % 3, and relay 1 is down at first. The receiver holds an incomplete
    /// object and creates nothing from it; once relay 1 returns, it assembles
    /// the exact manifest from three different relays, verifies it, approves it
    /// and completes the payment.
    #[test]
    fn a_receiver_assembles_and_verifies_a_manifest_whose_fragments_live_on_different_relays() {
        let (mut members, _layouts, _single, psbt) = setup_routes(2, 3, &ROUTES);
        let (largest, wallet) = largest_payment(&members, &psbt);
        supply(&mut members, 0, &[1, 2], &wallet);
        let routes = [
            Route::new(Behaviour::Honest),
            Route::new(Behaviour::Down),
            Route::new(Behaviour::Honest),
        ];
        let time = attach_routes(&mut members, &routes);
        let t0 = time.load(std::sync::atomic::Ordering::SeqCst);
        let review = members[0]
            .review_payment_at(&wallet, &largest.serialize(), "spread", t0)
            .unwrap();
        let txid = review.txid();
        members[0]
            .commit_approval(&wallet, &Chain, &review, t0)
            .unwrap();
        let rows = owed_for(&members[0], &txid);
        let mut fragments = rows
            .iter()
            .filter_map(|row| fragment_of(&members[0], row).map(|f| (row.clone(), f.index)))
            .collect::<Vec<_>>();
        fragments.sort_by_key(|(_, index)| *index);
        assert!(
            fragments.len() >= 2,
            "REVIEW: multi-fragment manifest expected, got {}",
            fragments.len()
        );
        // The proposer's own courier is never driven: each fragment exists on
        // exactly one relay, so no relay alone holds the whole manifest.
        for (row, index) in &fragments {
            routes[usize::from(*index) % 3].insert(&row.event_json);
        }
        for row in rows
            .iter()
            .filter(|r| fragment_of(&members[0], r).is_none())
        {
            for route in &routes {
                route.insert(&row.event_json);
            }
        }

        // Relay 1 is down: an incomplete body never yields a partial layout.
        for _ in 0..12 {
            drive_fresh(&mut members[2], &wallet, &time, &[]);
        }
        assert!(members[2].ledger.motion(&txid).unwrap().is_none());
        assert!(members[2].review_motion(&wallet, &txid).is_err());
        let (parts, held): (i64, i64) = members[2]
            .ledger
            .connection()
            .query_row(
                "SELECT s.parts,(SELECT COUNT(*) FROM fixed_inbox_parts p WHERE p.slot=s.slot)
                 FROM fixed_inbox_slots s WHERE s.txid=?1 AND s.kind=2 AND s.author=0",
                [txid.to_byte_array().as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(parts as usize, fragments.len());
        assert!(
            held < parts,
            "the fragment on the stopped relay is missing: {held}/{parts}"
        );

        // Relay 1 returns. The receiver assembles across all three relays.
        routes[1].set(Behaviour::Honest);
        let mut now = t0;
        for _ in 0..120 {
            now = drive_fresh(&mut members[2], &wallet, &time, &[]).0;
            if members[2].ledger.motion(&txid).unwrap().is_some() {
                break;
            }
        }
        assert!(
            members[2].ledger.motion(&txid).unwrap().is_some(),
            "assembled once every part arrived"
        );
        let received = members[2]
            .fixed_held_session(&wallet, &txid)
            .unwrap()
            .expect("assembled manifest");
        let sent = members[0]
            .fixed_held_session(&wallet, &txid)
            .unwrap()
            .unwrap();
        assert_eq!(received.id(), sent.id());
        assert_eq!(
            received.manifest().encode().unwrap(),
            sent.manifest().encode().unwrap()
        );

        // The assembled manifest is the one that signs: approve and complete.
        let review = members[2].review_motion(&wallet, &txid).unwrap();
        members[2].ledger.musig2_chain_checked(txid, true);
        members[2]
            .commit_approval(&wallet, &Chain, &review, now)
            .unwrap();
        assert!(members[2]
            .ledger
            .fixed_payment(&txid)
            .unwrap()
            .unwrap()
            .completion
            .is_some());
        let stored = members[2].ledger.motion(&txid).unwrap().unwrap();
        let signed = members[2].frost_hold(&wallet, &stored.psbt, &txid).unwrap();
        assert!(signed.complete());
        signed
            .verify_final_transaction(&Member::extract_musig2_tx(&signed.psbt).unwrap())
            .unwrap();
    }
}

// =============================================================================
// Finish-line plan §3.2 item 3: the delivery contract's "remaining controller
// test" (SIGNING_DELIVERY_EXECUTION_2026-09-27.md:241-246), on the real courier.
//
// What differs from the S15 tests (frost_session_tests.rs:2418-2520,
// `late_session_delivery`, and `checked_delivery_fixture` at :2523): those
// write `Record::Read` / `Record::Checked` into the journal by hand. Here no
// delivery record is injected. Every Read and Checked comes from
// `Member::progress_signing_delivery` (table/member/signing_delivery.rs:152)
// driving `Courier::begin_fresh_observation` / `observation_processed` /
// `observation_progress` (socket/courier.rs:523, :545, :588) through
// `Member::drive_once`, over an in-process relay.
//
// =============================================================================

/// Plan §3.2 item 3. Two admitted payments, one owner, one relay (q = 1).
mod fixed_controller {
    use super::routed::*;
    use super::*;
    use crate::store::signing_delivery::{Phase, LIFETIME};
    use crate::table::member::PaymentDeliveryPhase as P;

    fn checked(phase: &Phase) -> Option<([u8; 32], u64)> {
        match phase {
            Phase::Checked {
                outbound,
                observation,
                ..
            } => Some((*outbound, *observation)),
            _ => None,
        }
    }

    /// A finite read finishes on payment A while payment B's work is runnable.
    /// Checked on A must not stop the owner (the host drain runs while
    /// `signing_delivery_deadline` is Some); B then gets its turn and its own
    /// fresh read. Later, a new local original for A (its signing in a late,
    /// verified root from another proposer) invalidates A's old read fence,
    /// without renewing or extending A's window, and A reads again.
    #[test]
    fn a_finished_read_on_one_payment_keeps_the_owner_running_and_a_new_original_resets_only_its_fence(
    ) {
        let (mut members, _layouts, one, first) = setup_threshold(3);
        // A second payment from a second coin, as in frost_session_tests.rs:2556-2560.
        let mut other = one.0.clone();
        other.outpoint.txid = Txid::from_byte_array([232; 32]);
        let mut second = first.clone();
        second.unsigned_tx.input[0].previous_output = other.outpoint;
        let wallet = CrashWallet(vec![one.0.clone(), other]);
        // Supply for proposer 0 (the owner) and for proposer 1 (the late root),
        // delivered directly: the S15 setup (frost_session_tests.rs:2438-2446).
        supply(&mut members, 0, &[1, 2, 3, 4], &wallet);
        supply(&mut members, 1, &[0, 2, 3, 4], &wallet);
        let routes = [Route::new(Behaviour::Honest)];
        for route in &routes {
            route.report_page_bounds();
        }
        let time = attach_routes(&mut members, &routes);
        let t0 = time.load(std::sync::atomic::Ordering::SeqCst);
        let mut payments = BTreeMap::new();
        for psbt in [&first, &second] {
            let review = members[0]
                .review_payment_at(&wallet, &psbt.serialize(), "two payments", t0)
                .unwrap();
            members[0]
                .commit_approval(&wallet, &Chain, &review, t0)
                .unwrap();
            payments.insert(review.txid(), psbt.clone());
        }
        let txids = payments.keys().copied().collect::<Vec<_>>();
        let opened = txids
            .iter()
            .map(|t| (*t, episode(&members[0], t)))
            .collect::<BTreeMap<_, _>>();
        for e in opened.values() {
            assert_eq!((e.started, e.expires), (t0, t0 + LIFETIME));
        }
        let consent = txids
            .iter()
            .map(|t| (*t, members[0].ledger.exact_authorization(t).unwrap()))
            .collect::<BTreeMap<_, _>>();

        // 1. Drive only the owner until one post-send read finishes.
        let mut now = t0;
        let mut first_checked = None;
        for _ in 0..120 {
            now = drive_fresh(&mut members[0], &wallet, &time, &txids).0;
            let done = txids
                .iter()
                .copied()
                .filter(|t| checked(&episode(&members[0], t).phase).is_some())
                .collect::<Vec<_>>();
            if !done.is_empty() {
                assert_eq!(
                    done.len(),
                    1,
                    "one finite reader holds its cut; the other waits (signing_delivery.rs:275)"
                );
                first_checked = Some(done[0]);
                break;
            }
        }
        let a = first_checked.expect("the owner's own read must finish through the real courier");
        let b = *txids.iter().find(|t| **t != a).unwrap();
        let (a_outbound, a_observation) = checked(&episode(&members[0], &a).phase).unwrap();
        assert_eq!(
            members[0].payment_delivery(&a, now).unwrap().unwrap().phase,
            P::Checked
        );
        let eb = episode(&members[0], &b);
        assert_eq!(eb.phase, Phase::Sending, "B has not read yet: {eb:?}");
        assert!(
            members[0]
                .ledger
                .signing_delivery_work_pending(&b, now)
                .unwrap(),
            "B's work is runnable at the moment A's read finishes"
        );
        assert_eq!(
            members[0].signing_delivery_deadline(now).unwrap(),
            Some(eb.deadline()),
            "Checked on A must not stop the owner while B still has runnable work"
        );

        // 2. B gets its fair turn: its own fresh read starts promptly and finishes.
        //    A keeps its fence: the same outgoing set never starts a second read.
        let mut waited = 0;
        while episode(&members[0], &b).phase == Phase::Sending {
            now = drive_fresh(&mut members[0], &wallet, &time, &txids).0;
            waited += 1;
            assert_eq!(
                checked(&episode(&members[0], &a).phase),
                Some((a_outbound, a_observation))
            );
            // REVIEW: one payment per turn, round-robin (signing_delivery.rs:155-169),
            // so B should read on the next turn it is selected; 6 allows for an
            // acknowledgement of B's originals still in flight.
            assert!(
                waited <= 6,
                "B must start its read within a fair turn of A's Checked"
            );
        }
        for _ in 0..120 {
            if checked(&episode(&members[0], &b).phase).is_some() {
                break;
            }
            now = drive_fresh(&mut members[0], &wallet, &time, &txids).0;
            assert_eq!(
                checked(&episode(&members[0], &a).phase),
                Some((a_outbound, a_observation))
            );
        }
        let (b_outbound, b_observation) = checked(&episode(&members[0], &b).phase)
            .expect("B's own post-send read finishes on the real courier");
        assert!(
            b_observation > a_observation,
            "B read its own fresh cut, after A's"
        );
        for (t, e0) in &opened {
            let e = episode(&members[0], t);
            assert_eq!(
                (e.generation, e.started, e.expires),
                (e0.generation, e0.started, e0.expires),
                "reads never renew or extend a window"
            );
        }
        assert_eq!(members[0].signing_delivery_deadline(now).unwrap(), None);

        // 3. A late, independently verified root for A: proposer 1 proposes the
        //    same payment, and its groups include the owner. Only proposer 1's
        //    original reaches the relay; proposer 1 never drives, so it never
        //    reads the owner's root.
        let late_at = time.load(std::sync::atomic::Ordering::SeqCst);
        let review = members[1]
            .review_payment_at(&wallet, &payments[&a].serialize(), "late root", late_at)
            .unwrap();
        assert_eq!(review.txid(), a);
        members[1]
            .commit_approval(&wallet, &Chain, &review, late_at)
            .unwrap();
        let late = owed_for(&members[1], &a);
        assert!(
            !late.is_empty(),
            "proposer 1 retained its original for the late root"
        );
        for row in &late {
            routes[0].insert(&row.event_json);
        }
        let before = episode(&members[0], &a);
        assert_eq!(
            consumed(&members[0]),
            0,
            "a proposer's own sessions use fresh nonces"
        );
        // Hold the new private act at "runnable, waiting for a fresh chain
        // check" (fixed_session.rs:982): the controller alone must keep the owner
        // eligible here, because no signing has happened yet.
        members[0].ledger.musig2_chain_checked(a, false);
        let mut runnable = false;
        for _ in 0..60 {
            now = drive_fresh(&mut members[0], &wallet, &time, &[b]).0;
            if members[0]
                .ledger
                .signing_delivery_work_pending(&a, now)
                .unwrap()
            {
                let e = episode(&members[0], &a);
                assert_eq!(
                    checked(&e.phase),
                    Some((a_outbound, a_observation)),
                    "without a fresh chain check no act ran; the old fence still stands"
                );
                assert_eq!(
                    members[0].signing_delivery_deadline(now).unwrap(),
                    Some(e.deadline()),
                    "Checked cannot stop the owner before the new work gets its turn"
                );
                assert_eq!(consumed(&members[0]), 0, "intake alone spends no nonce");
                runnable = true;
                break;
            }
        }
        assert!(
            runnable,
            "the verified late root must make local signing work runnable"
        );

        // The host refreshes the chain; the act runs in the owner's ordinary turn.
        let mut reset = None;
        for _ in 0..30 {
            now = drive_fresh(&mut members[0], &wallet, &time, &[a, b]).0;
            let e = episode(&members[0], &a);
            if checked(&e.phase).is_none() {
                reset = Some(e);
                break;
            }
        }
        let e = reset.expect("a new local original must invalidate A's old read fence");
        assert!(
            matches!(e.phase, Phase::Sending | Phase::Reading { .. }),
            "{e:?}"
        );
        assert_eq!(
            (e.generation, e.started, e.expires),
            (before.generation, before.started, before.expires),
            "the fence resets without renewing or extending the window"
        );
        assert!(
            consumed(&members[0]) > 0,
            "the runnable work was the owner's signing in the late session"
        );
        assert!(members[0]
            .ledger
            .fixed_test_journal()
            .fixed_acts
            .acts
            .values()
            .any(|x| {
                x.txid == a.to_byte_array() && x.proposer == 1 && x.publication.is_some()
            }));
        assert_eq!(
            members[0].ledger.exact_authorization(&a).unwrap(),
            consent[&a]
        );
        assert_eq!(
            checked(&episode(&members[0], &b).phase),
            Some((b_outbound, b_observation)),
            "A's new work leaves B's fence alone"
        );

        // 4. The new originals get their own handoff and a new read, inside the
        //    same window. That read may finish, or end at its own time limit
        //    (decision 3: a slow read ends the read, not the window). The late
        //    root's fragments share one second, which this relay's pages cannot
        //    prove complete (tracked as R12), so either end is accepted here.
        let mut new_read = None;
        for _ in 0..120 {
            let e = episode(&members[0], &a);
            match e.phase {
                Phase::Checked {
                    outbound,
                    observation,
                    ..
                } if outbound != a_outbound => {
                    new_read = Some((outbound, observation));
                    break;
                }
                Phase::Reading {
                    outbound,
                    observation,
                    ..
                } if outbound != a_outbound => {
                    new_read = Some((outbound, observation));
                    if !e.reading(now) {
                        break;
                    }
                }
                _ => {}
            }
            now = drive_fresh(&mut members[0], &wallet, &time, &[a, b]).0;
        }
        let (a2_outbound, a2_observation) =
            new_read.expect("A reads again once its new originals are handed off");
        assert_ne!(
            a2_outbound, a_outbound,
            "the new read is pinned to the new outgoing set"
        );
        assert!(a2_observation > b_observation);
        assert_eq!(episode(&members[0], &a).expires, before.expires);
        assert_eq!(
            members[0].ledger.exact_authorization(&a).unwrap(),
            consent[&a]
        );
        assert_eq!(
            members[0].ledger.exact_authorization(&b).unwrap(),
            consent[&b]
        );
        assert_eq!(members[0].signing_delivery_deadline(now).unwrap(), None);
    }
}

// =============================================================================
// Finish-line plan §3.2 item 4: a valid signed flood at member level.
// ("Flood offers and approvals for payment A during payment B's delivery
// window. B's progress and deadline must not change." Tracker S1/S10 are to be
// re-stated against this test, plan §7.)
//
// "Valid signed": every flood message is sealed by a real roster member's seal
// key and published under that member's own publisher key (checked below with
// `open_wrap`), offers carry a correct owner Schnorr signature
// (`Offer::verify`, nonce_window.rs:139), and approvals are well-formed
// (`Approval::encode` shape rules, sign_protocol.rs:473-496). Only their
// signing content is useless. Bounds under test: `OBJECTS_PER_AUTHOR` and
// `OFFERS_PER_AUTHOR` = 8 pending per author (fixed_inbox.rs:34-35, enforced
// in `fixed_intake` :645-663 as `Intake::Full`, surfaced as
// `Refused.pending_capacity` pump.rs:492 and `Drive.pending_capacity`
// member.rs:574), the promoted-offer cache of 4 per author
// (`fixed_promote_offer`, fixed_inbox.rs:391), per-publisher open budget
// `MAX_OPENS_PER_PUBLISHER` = 16 (pump.rs:68, :395) and one inbox object per
// turn with author rotation (`fixed_progress_inbox`, fixed_session.rs:450-519).
//
// =============================================================================

/// Plan §3.2 item 4. Owner = seat 0 (proposer of A and B), attacker = seat 1,
/// honest approver of B = seat 2. FROST 2-of-3, one relay.
mod fixed_flood {
    use super::routed::*;
    use super::*;
    use crate::motion::nonce_window as window;
    use crate::motion::sign_protocol::{self, Approval, Contribution};
    use crate::socket::seams::StreamSigner as _;
    use crate::store::signing_delivery::{Phase, Stop, LIFETIME};

    /// One member's own message: sealed by its seal key, published under its
    /// own publisher key, exactly as its device would (build.rs:50).
    fn sealed_by(member: &mut Member, txid: Txid, body: Vec<u8>, at: u64) -> Vec<u8> {
        let payload = Payload::FixedSigning {
            wallet_id: member.identity.wallet_id,
            unsigned_txid: txid,
            body,
        };
        crate::envelope::build::build_wrap(
            &member.stream,
            &member.publisher,
            &member.seal,
            &payload,
            &member.identity.wallet_id,
            at,
            &mut member.runtime,
        )
        .unwrap()
        .event
    }

    /// A correctly owner-signed two-pair nonce offer for `proposer` with a
    /// fresh descriptor. Nothing backs it on the owner's device; the receiver
    /// cannot tell, which is the point.
    fn crafted_offer(owner: &Member, configuration: [u8; 32], proposer: u8, n: u16) -> Vec<u8> {
        let secp = Secp256k1::new();
        let point = |k: u16| {
            PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&scalar(k)).unwrap())
                .serialize()
        };
        let nonces = (0..2u16)
            .map(|j| {
                let mut pair = [0u8; 66];
                pair[..33].copy_from_slice(&point(3000 + 4 * n + 2 * j));
                pair[33..].copy_from_slice(&point(3001 + 4 * n + 2 * j));
                pair
            })
            .collect::<Vec<_>>();
        let mut offer = window::Offer {
            descriptor: window::Descriptor {
                scope: window::Scope {
                    wallet: owner.identity.wallet_id,
                    configuration,
                    owner: owner.seal.public().serialize(),
                    proposer,
                    scheme: window::Scheme::Frost,
                },
                installation: [0x5a; 32],
                generation: 1_000 + u64::from(n),
                salt: [0x33; 32],
                count: 2,
            },
            nonces,
            signature: [0; 64],
        };
        offer.signature = owner.seal.sign(&offer.commitment().unwrap()).unwrap();
        assert!(
            offer.verify(&offer.descriptor.scope),
            "a valid owner-signed offer"
        );
        sign_protocol::encode_offer(&offer).unwrap()
    }

    /// 48 authenticated messages from `attacker` about payment A (and its supply):
    /// - 16 fresh owner-signed offers for proposer 0 (twice the pending bound);
    /// - 16 approvals for A naming manifests nobody published (twice the bound);
    /// - 8 approvals for A's real manifest whose partials do not verify
    ///   (these are "expected" inputs and bypass the per-author quota);
    /// - 8 fresh outer envelopes around the attacker's one genuine offer.
    fn flood(
        members: &mut [Member],
        attacker: usize,
        a: Txid,
        manifest_a: [u8; 32],
        at: u64,
    ) -> Vec<Vec<u8>> {
        let configuration = members[attacker]
            .ledger
            .current_configuration_id()
            .unwrap()
            .unwrap();
        let mut events = Vec::new();
        for n in 0..16u16 {
            let body = crafted_offer(&members[attacker], configuration, 0, n);
            events.push(sealed_by(
                &mut members[attacker],
                Txid::all_zeros(),
                body,
                at,
            ));
        }
        for n in 0..16u8 {
            let body = Approval {
                manifest: [0xb0 ^ n; 32],
                author: attacker as u8,
                contributions: vec![Contribution {
                    group: 0b011,
                    partials: vec![[n + 1; 32]],
                }],
            }
            .encode()
            .unwrap();
            events.push(sealed_by(&mut members[attacker], a, body, at));
        }
        for n in 0..8u8 {
            let body = Approval {
                manifest: manifest_a,
                author: attacker as u8,
                contributions: vec![Contribution {
                    group: 0b011,
                    partials: vec![[0x40 + n; 32]],
                }],
            }
            .encode()
            .unwrap();
            events.push(sealed_by(&mut members[attacker], a, body, at));
        }
        let genuine = members[attacker]
            .ledger
            .owed_nonce_windows()
            .unwrap()
            .into_iter()
            .next()
            .expect("the attacker's own published window");
        let outer: Value = serde_json::from_slice(&genuine.event_json).unwrap();
        let seal = crate::envelope::open::open_wrap(
            &members[attacker].stream,
            &members[attacker].identity.wallet_id,
            outer["content"].as_str().unwrap(),
        )
        .unwrap()
        .seal_json;
        for _ in 0..8 {
            let m = &mut members[attacker];
            let minted = crate::envelope::build::wrap_retained_seal(
                &m.stream,
                &m.publisher,
                &m.identity.wallet_id,
                &seal,
                at,
                &mut m.runtime,
            )
            .unwrap();
            events.push(minted.event);
        }
        // Valid, not forged: each one opens as the attacker's authenticated seal.
        for event in &events {
            let outer: Value = serde_json::from_slice(event).unwrap();
            let opened = crate::envelope::open::open_wrap(
                &members[0].stream,
                &members[0].identity.wallet_id,
                outer["content"].as_str().unwrap(),
            )
            .unwrap();
            assert_eq!(opened.author, members[attacker].seal.public());
        }
        events
    }

    struct Outcome {
        /// Owner turns until B's completion was saved.
        turns: usize,
        read_steps: usize,
        /// Some turn refused intake because an author's pending bound was full.
        saw_capacity: bool,
    }

    fn run(with_flood: bool) -> Outcome {
        run_at_intake(with_flood, false)
    }

    fn run_at_intake(with_flood: bool, legacy_intake: bool) -> Outcome {
        let (mut members, _layouts, one, first) = setup();
        let mut other = one.0.clone();
        other.outpoint.txid = Txid::from_byte_array([233; 32]);
        let mut second = first.clone();
        second.unsigned_tx.input[0].previous_output = other.outpoint;
        let wallet = CrashWallet(vec![one.0.clone(), other]);
        supply(&mut members, 0, &[1, 2], &wallet);
        let routes = [Route::new(Behaviour::Honest)];
        let time = attach_routes(&mut members, &routes);
        if legacy_intake {
            // The same test-only 24-frame native batches used before the cap.
            members[0].courier.test_set_intake_limit(64);
        }
        let t0 = time.load(std::sync::atomic::Ordering::SeqCst);
        let mut ids = Vec::new();
        for psbt in [&first, &second] {
            let review = members[0]
                .review_payment_at(&wallet, &psbt.serialize(), "flood", t0)
                .unwrap();
            members[0]
                .commit_approval(&wallet, &Chain, &review, t0)
                .unwrap();
            ids.push(review.txid());
        }
        let (a, b) = (ids[0], ids[1]);
        let windows = [(a, episode(&members[0], &a)), (b, episode(&members[0], &b))];
        let consent_a = members[0].ledger.exact_authorization(&a).unwrap();
        let consent_b = members[0].ledger.exact_authorization(&b).unwrap();
        let manifest_a = members[0]
            .fixed_held_session(&wallet, &a)
            .unwrap()
            .unwrap()
            .id();

        // Seat 2 honestly approves B (receiving directly, as complete_fixed does).
        let proposal = payment_events(&members[0], b);
        absorb_events(&mut members[2], &wallet, &proposal);
        members[2]
            .fixed_test_finish_public_inbox(&wallet, NOW)
            .unwrap();
        let peer = members[2].review_motion(&wallet, &b).unwrap();
        members[2]
            .commit_approval(&wallet, &Chain, &peer, t0)
            .unwrap();
        let honest = owed_for(&members[2], &b);
        assert!(!honest.is_empty());
        // The flood reaches the relay first; the honest approval sits among it.
        if with_flood {
            for event in flood(&mut members, 1, a, manifest_a, t0) {
                routes[0].insert(&event);
            }
        }
        for row in &honest {
            routes[0].insert(&row.event_json);
        }

        let mut saw_capacity = false;
        let mut last_b: Option<Phase> = None;
        // B's completion turn. The run then continues for a bounded number of
        // turns, with every check above still applied, so the whole flood is
        // read whichever order the relay serves it in.
        let mut completed: Option<usize> = None;
        let read_start = members[0].courier.test_read_steps();
        let started = std::time::Instant::now();
        let mut completed_reads = None;
        let mut completion_micros = None;
        for turn in 1..=64usize {
            if completed.is_some_and(|at| turn > at + 16) {
                break;
            }
            let (now, drive) = drive_fresh(&mut members[0], &wallet, &time, &[a, b]);
            saw_capacity |= drive.pending_capacity > 0;
            // One author's pending intake stays within its own bounds. The +1 is
            // the single quota-exempt slot for A's real manifest (`fixed_input_expected`).
            let (objects, offers): (i64, i64) = members[0]
                .ledger
                .connection()
                .query_row(
                    "SELECT COALESCE(SUM(kind<>3),0),COALESCE(SUM(kind=3),0)
                     FROM fixed_inbox_slots WHERE author=1 AND state=0",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert!(
                objects <= 8 + 1 && offers <= 8,
                "attacker pending intake {objects} objects, {offers} offers"
            );
            let held = members[0]
                .ledger
                .fixed_held_offers()
                .unwrap()
                .into_iter()
                .filter(|(owner, _, _)| *owner == 1)
                .count();
            assert!(
                held <= 4,
                "the promoted-offer cache keeps at most four per author, got {held}"
            );
            // Neither window is renewed or extended by received traffic.
            for (txid, opened) in &windows {
                let e = episode(&members[0], txid);
                assert_eq!(
                    (e.generation, e.incarnation, e.started, e.expires),
                    (
                        opened.generation,
                        opened.incarnation,
                        opened.started,
                        opened.expires
                    ),
                    "traffic never renews or extends a delivery window"
                );
            }
            assert!(members[0]
                .signing_delivery_deadline(now)
                .unwrap()
                .is_none_or(|deadline| deadline <= t0 + LIFETIME));
            // A's traffic can never reset B's read fence (only B's own new
            // originals may, SIGNING_DELIVERY_EXECUTION rule 6).
            let phase = episode(&members[0], &b).phase;
            if matches!(last_b, Some(Phase::Reading { .. } | Phase::Checked { .. })) {
                assert_ne!(phase, Phase::Sending, "A's flood reset B's read fence");
            }
            last_b = Some(phase);
            if completed.is_none()
                && members[0]
                    .ledger
                    .fixed_payment(&b)
                    .unwrap()
                    .unwrap()
                    .completion
                    .is_some()
            {
                // Completion is settled into the episode inside the same turn
                // (`settle_signing_delivery_completions` runs first).
                let e = episode(&members[0], &b);
                assert!(
                    matches!(
                        e.phase,
                        Phase::Broadcasting { .. } | Phase::Stopped(Stop::Complete)
                    ),
                    "{e:?}"
                );
                completed = Some(turn);
                completed_reads = Some(members[0].courier.test_read_steps() - read_start);
                completion_micros = Some(started.elapsed().as_micros());
            }
            if completed.is_some() {
                assert!(
                    members[0]
                        .ledger
                        .fixed_payment(&a)
                        .unwrap()
                        .unwrap()
                        .completion
                        .is_none(),
                    "unverifiable approvals complete nothing"
                );
                assert_eq!(
                    members[0].ledger.exact_authorization(&a).unwrap(),
                    consent_a
                );
                assert_eq!(
                    members[0].ledger.exact_authorization(&b).unwrap(),
                    consent_b
                );
            }
        }
        let turns = completed.unwrap_or_else(|| {
            panic!("payment B did not complete within 64 owner turns (flood: {with_flood})")
        });
        let read_steps = completed_reads.unwrap();
        eprintln!("flood service: legacy_intake={legacy_intake} with_flood={with_flood} turns={turns} read_steps={read_steps} completion_us={}", completion_micros.unwrap());
        Outcome {
            turns,
            read_steps,
            saw_capacity,
        }
    }

    /// A member floods authenticated offers and approvals about payment A while
    /// payment B's delivery window is open. The flood hits the per-author
    /// bounds and stays inside them; B's window is never renewed, extended or
    /// reset by it; B still completes, within a small, stated margin of the
    /// same run without the flood; A is completed by none of it.
    #[test]
    fn a_valid_signed_flood_about_payment_a_neither_renews_nor_starves_payment_b() {
        // Keep the former 24-frame fixture and its eight-turn allowance as
        // a control. Smaller cooperative slices change the unit of a turn,
        // not the amount of extra relay work the flood is permitted to cause.
        let legacy_quiet = run_at_intake(false, true);
        let legacy_flood = run_at_intake(true, true);
        assert!(legacy_flood.saw_capacity);
        assert!(legacy_flood.turns <= legacy_quiet.turns + 8);

        let quiet = run(false);
        let flooded = run(true);
        assert!(
            flooded.saw_capacity,
            "the flood must actually reach the per-author intake bounds"
        );
        // Preserve the former maximum extra input work: 8 * 24 = 192.
        // Also bound owner turns after converting to the eight-frame slice;
        // the surrounding 64-turn cap and every original episode deadline
        // remain independent checks. Neither allowance is a native timing SLA.
        const EXTRA_INPUT_WORK: usize = 192;
        let extra_turns =
            EXTRA_INPUT_WORK.div_ceil(roundtable_core::runtime::turn::MAX_MESSAGES);
        assert!(
            flooded.read_steps <= quiet.read_steps + EXTRA_INPUT_WORK,
            "flood caused {} input steps versus {} without",
            flooded.read_steps,
            quiet.read_steps
        );
        assert!(
            flooded.turns <= quiet.turns + extra_turns,
            "B completed after {} bounded turns under the flood, {} without",
            flooded.turns,
            quiet.turns
        );
    }
}

// ---------------------------------------------------------------------------
// 8. FR19: a member that approves and never runs again.
// ---------------------------------------------------------------------------

/// The approve command with its in-action delivery, at member level: commit
/// the approval, then run turns while the member still has eligible signing
/// delivery work (the rule of bindings/bitcoin-mdk-mobile/src/roundtable_v3.rs
/// `deliver_owed_captured`, :1576: stop when `signing_delivery_deadline` is None). The binding
/// bounds that loop by 64 turns and a 12 s budget; here each turn is one
/// simulated second, so 12 turns stand for the budget. Returns the turns run
/// and the relay ids of every wrap the approval owed.
fn approve_then_drain(
    member: &mut Member,
    wallet: &Wallet,
    time: &Arc<std::sync::atomic::AtomicU64>,
    txid: Txid,
) -> (usize, Vec<String>) {
    let review = member.review_motion(wallet, &txid).unwrap();
    member
        .commit_approval(wallet, &Chain, &review, time.load(Ordering::SeqCst))
        .unwrap();
    let owed = member
        .ledger
        .owed()
        .unwrap()
        .into_iter()
        .filter(|r| r.txid == Some(txid))
        .map(|r| crate::socket::event::lower_hex(&r.event_id))
        .collect::<Vec<_>>();
    assert!(!owed.is_empty(), "the approval owes its originals");
    let mut turns = 0;
    while turns < 12
        && member
            .signing_delivery_deadline(time.load(Ordering::SeqCst))
            .unwrap()
            .is_some()
    {
        member.ledger.musig2_chain_checked(txid, true);
        drive(member, wallet, time);
        turns += 1;
    }
    (turns, owed)
}

/// Groups covered by this member's own saved approval originals for `txid`.
fn approval_groups(member: &Member, txid: &Txid) -> Vec<u32> {
    let mut groups = Vec::new();
    for artifact in member.ledger.retained_artifacts(txid).unwrap() {
        let opened = crate::envelope::open::open_seal(
            &member.stream,
            &member.identity.wallet_id,
            &artifact.seal_json,
        )
        .unwrap();
        if opened.author != member.seal.public() {
            continue;
        }
        if let Payload::FixedSigning { body, .. } = opened.payload {
            if let Ok(approval) = crate::motion::sign_protocol::Approval::decode(&body) {
                groups.extend(approval.selected());
            }
        }
    }
    groups.sort_unstable();
    groups
}

/// Tracker FR19 (AVAILABILITY_ISSUES.md:1332-1346), 2-of-3. After the proposer
/// published its manifest, seat 1 reads the payment and approves it. Its
/// approve command, including the delivery that command runs, is the last
/// thing seat 1 ever does. Its one approval already covers every group it is
/// in (fixed_session.rs:1517-1521), everything it owes reaches the relay
/// within that command, and the proposer completes the payment without seat 1
/// running again. Seat 2 takes no part.
#[test]
fn fr19_a_two_of_three_member_that_approves_and_never_runs_again_still_completes_the_payment() {
    let (mut members, _, wallet, psbt) = setup();
    let history = History::default();
    history.lock().unwrap().page_hints = true;
    let time = attach(&mut members, &history, &Arc::default());
    for signer in members.iter_mut().skip(1) {
        signer.fixed_publish_window(0, NOW).unwrap();
    }
    let owners = |m: &Member| {
        m.ledger
            .fixed_held_offers()
            .unwrap()
            .into_iter()
            .map(|(seat, _, _)| seat)
            .collect::<BTreeSet<_>>()
    };
    for _ in 0..48 {
        for m in &mut members {
            drive(m, &wallet, &time);
        }
        if owners(&members[0]).len() == 2 {
            break;
        }
    }
    assert_eq!(
        owners(&members[0]),
        BTreeSet::from([1u8, 2]),
        "fixture: the proposer holds both members' supply"
    );
    let review = members[0]
        .review_payment_at(&wallet, &psbt.serialize(), "FR19", NOW)
        .unwrap();
    let txid = review.txid();
    members[0]
        .commit_approval(&wallet, &Chain, &review, NOW)
        .unwrap();
    let session = members[0]
        .fixed_held_session(&wallet, &txid)
        .unwrap()
        .unwrap();
    let groups_of_1 = session
        .manifest()
        .groups
        .iter()
        .map(|g| g.mask)
        .filter(|mask| *mask & 0b010 != 0)
        .collect::<Vec<_>>();
    assert_eq!(
        groups_of_1,
        vec![0b011],
        "fixture: seat 1 shares one group with the proposer"
    );
    // The proposer's originals reach the relay.
    for _ in 0..24 {
        members[0].ledger.musig2_chain_checked(txid, true);
        drive(&mut members[0], &wallet, &time);
        if members[0]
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
        members[0]
            .ledger
            .owed()
            .unwrap()
            .iter()
            .all(|r| r.txid != Some(txid)),
        "the proposer's originals left"
    );
    // Seat 1 reads the payment.
    for _ in 0..24 {
        drive(&mut members[1], &wallet, &time);
        if members[1].ledger.motion(&txid).unwrap().is_some() {
            break;
        }
    }
    // Its approve command, with that command's delivery, is its last activity.
    let (turns, owed) = approve_then_drain(&mut members[1], &wallet, &time, txid);
    eprintln!("FR19 2-of-3: seat 1's approve-time delivery ran {turns} turns");
    assert_eq!(
        approval_groups(&members[1], &txid),
        groups_of_1,
        "its approval covers every group it is in"
    );
    {
        let history = history.lock().unwrap();
        for id in &owed {
            assert!(
                history.events.contains_key(id),
                "seat 1's original {id} reached the relay"
            );
        }
    }
    // Seat 1 never runs again. The proposer completes the payment.
    let mut complete = false;
    for _ in 0..48 {
        members[0].ledger.musig2_chain_checked(txid, true);
        drive(&mut members[0], &wallet, &time);
        if members[0]
            .ledger
            .fixed_payment(&txid)
            .unwrap()
            .is_some_and(|p| p.completion.is_some())
        {
            complete = true;
            break;
        }
    }
    assert!(complete, "the payment completes with seat 1 gone");
    let stored = members[0].ledger.motion(&txid).unwrap().unwrap();
    let held = members[0].frost_hold(&wallet, &stored.psbt, &txid).unwrap();
    assert!(held.complete());
    held.verify_final_transaction(&Member::extract_musig2_tx(&held.psbt).unwrap())
        .unwrap();
    assert_eq!(members[0].frost_status(&txid).unwrap().state, "complete");
    assert!(
        members[2].ledger.motion(&txid).unwrap().is_none(),
        "seat 2 took no part"
    );
}

/// Tracker FR19, 3-of-5 (its "fixed when" names both profiles). Seat 1 is in
/// three of the manifest's six groups. It approves, delivers within the
/// command and never runs again; seat 4 does the same later. Seat 1's single
/// approval already covers all three of its groups, so group {0,1,4}, not the
/// first group seat 1 is in, completes the payment at the proposer. Seats 2
/// and 3 take no part.
#[test]
fn fr19_a_three_of_five_member_that_approves_and_never_runs_again_leaves_its_part_for_every_group()
{
    let (mut members, _, wallet, psbt) = setup_threshold(3);
    let history = History::default();
    history.lock().unwrap().page_hints = true;
    let time = attach(&mut members, &history, &Arc::default());
    for signer in members.iter_mut().skip(1) {
        signer.fixed_publish_window(0, NOW).unwrap();
    }
    let owners = |m: &Member| {
        m.ledger
            .fixed_held_offers()
            .unwrap()
            .into_iter()
            .map(|(seat, _, _)| seat)
            .collect::<BTreeSet<_>>()
    };
    for _ in 0..48 {
        for m in &mut members {
            drive(m, &wallet, &time);
        }
        if owners(&members[0]).len() == 4 {
            break;
        }
    }
    assert_eq!(
        owners(&members[0]).len(),
        4,
        "fixture: the proposer holds every member's supply"
    );
    let review = members[0]
        .review_payment_at(&wallet, &psbt.serialize(), "FR19 3-of-5", NOW)
        .unwrap();
    let txid = review.txid();
    members[0]
        .commit_approval(&wallet, &Chain, &review, NOW)
        .unwrap();
    let session = members[0]
        .fixed_held_session(&wallet, &txid)
        .unwrap()
        .unwrap();
    assert_eq!(
        session.manifest().groups.len(),
        6,
        "fixture: every group containing the proposer"
    );
    for _ in 0..24 {
        members[0].ledger.musig2_chain_checked(txid, true);
        drive(&mut members[0], &wallet, &time);
        if members[0]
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
        members[0]
            .ledger
            .owed()
            .unwrap()
            .iter()
            .all(|r| r.txid != Some(txid)),
        "the proposer's originals left"
    );
    for seat in [1usize, 4] {
        // Eight relay frames per turn plus the manifest check: seats 1 and 4
        // were measured at 18 and 32 turns.
        for _ in 0..48 {
            drive(&mut members[seat], &wallet, &time);
            if members[seat].ledger.motion(&txid).unwrap().is_some() {
                break;
            }
        }
        let (turns, owed) = approve_then_drain(&mut members[seat], &wallet, &time, txid);
        eprintln!("FR19 3-of-5: seat {seat}'s approve-time delivery ran {turns} turns");
        let expected = session
            .manifest()
            .groups
            .iter()
            .map(|g| g.mask)
            .filter(|mask| *mask & (1u32 << seat) != 0)
            .collect::<Vec<_>>();
        assert_eq!(expected.len(), 3, "fixture: seat {seat} is in three groups");
        assert_eq!(
            approval_groups(&members[seat], &txid),
            expected,
            "seat {seat} covered every group it is in"
        );
        {
            // Never hold the relay's lock across a turn: its fake locks it too.
            let history = history.lock().unwrap();
            for id in &owed {
                assert!(
                    history.events.contains_key(id),
                    "seat {seat}'s original {id} reached the relay"
                );
            }
        }
    }
    // Seats 1 and 4 never run again. The proposer completes the payment.
    let mut complete = false;
    for _ in 0..48 {
        members[0].ledger.musig2_chain_checked(txid, true);
        drive(&mut members[0], &wallet, &time);
        if members[0]
            .ledger
            .fixed_payment(&txid)
            .unwrap()
            .is_some_and(|p| p.completion.is_some())
        {
            complete = true;
            break;
        }
    }
    assert!(complete, "the payment completes with seats 1 and 4 gone");
    let stored = members[0].ledger.motion(&txid).unwrap().unwrap();
    let held = members[0].frost_hold(&wallet, &stored.psbt, &txid).unwrap();
    assert!(held.complete());
    held.verify_final_transaction(&Member::extract_musig2_tx(&held.psbt).unwrap())
        .unwrap();
    for seat in [2usize, 3] {
        assert!(
            members[seat].ledger.motion(&txid).unwrap().is_none(),
            "seat {seat} took no part"
        );
    }
}

// ---------------------------------------------------------------------------
// 7. The reduction gate before Checked (real courier, one relay).
// ---------------------------------------------------------------------------

/// Plan §3.2 delivery edge "the reduction gate before Checked".
mod reduction_gate {
    use super::routed::*;
    use super::*;
    use crate::store::signing_delivery::Phase;
    use crate::table::member::PaymentDeliveryPhase as P;

    /// During the proposer's own post-send read, a complete approval from
    /// seat 1 arrives and waits unreduced in the fixed inbox. The read itself
    /// finishes on the real courier, yet no Checked record is written while
    /// the approval waits (signing_delivery.rs:254-265, the
    /// `signing_reduction_pending` check, signing_delivery_store.rs:313-324).
    /// The first ordinary turn that reduces it writes Checked for that same
    /// read, without renewing or extending the window. The approval is kept
    /// unreduced by withholding the wallet's coin view for those turns: the
    /// fixed inbox then waits for local facts (the S4 path,
    /// frost_session_tests.rs:2779).
    #[test]
    fn a_complete_peer_approval_waiting_in_the_inbox_holds_checked_until_it_is_reduced() {
        let (mut members, _layouts, wallet, psbt) = setup_threshold(3);
        supply(&mut members, 0, &[1, 2, 3, 4], &wallet);
        let routes = [Route::new(Behaviour::Honest)];
        for route in &routes {
            route.report_page_bounds();
        }
        let time = attach_routes(&mut members, &routes);
        let t0 = time.load(Ordering::SeqCst);
        let review = members[0]
            .review_payment_at(&wallet, &psbt.serialize(), "reduction gate", t0)
            .unwrap();
        let txid = review.txid();
        members[0]
            .commit_approval(&wallet, &Chain, &review, t0)
            .unwrap();
        let opened = episode(&members[0], &txid);
        let consent = members[0].ledger.exact_authorization(&txid).unwrap();
        // Seat 1 approves from a direct copy; its approval reaches the proposer
        // only by the direct delivery below, never from the relay.
        let proposal = payment_events(&members[0], txid);
        absorb_events(&mut members[1], &wallet, &proposal);
        members[1]
            .fixed_test_finish_public_inbox(&wallet, NOW)
            .unwrap();
        let peer = members[1].review_motion(&wallet, &txid).unwrap();
        members[1]
            .commit_approval(&wallet, &Chain, &peer, t0)
            .unwrap();
        let approval = own_approval_events(&mut members[1], &txid);
        assert_eq!(
            approval.len(),
            1,
            "one approval covers seat 1's three groups"
        );

        // 1. The proposer's own post-send read starts.
        let mut reading = None;
        for _ in 0..120 {
            drive_fresh(&mut members[0], &wallet, &time, &[txid]);
            match episode(&members[0], &txid).phase {
                Phase::Reading {
                    outbound,
                    observation,
                    ..
                } => {
                    reading = Some((outbound, observation));
                    break;
                }
                Phase::Checked { .. } => {
                    panic!("fixture: the read finished before the approval could wait for it")
                }
                _ => {}
            }
        }
        let (outbound, observation) = reading.expect("the proposer's post-send read starts");
        assert!(
            !members[0].ledger.signing_reduction_pending(&txid).unwrap(),
            "fixture: nothing complete waits in the inbox yet"
        );

        // 2. The complete approval arrives and waits, unreduced.
        absorb_events(&mut members[0], &wallet, &approval);
        assert!(members[0].ledger.signing_reduction_pending(&txid).unwrap());

        // 3. The read itself finishes; Checked is not written.
        let unsynced = CrashWallet(vec![]);
        assert!(matches!(
            members[0].fixed_held_sessions(&unsynced, &txid),
            Err(SpendError::UnknownInput)
        ));
        let mut now = t0;
        let mut finished = false;
        for _ in 0..40 {
            now = drive_fresh(&mut members[0], &unsynced, &time, &[txid]).0;
            let e = episode(&members[0], &txid);
            assert!(
                matches!(e.phase, Phase::Reading { outbound: o, observation: n, .. } if o == outbound && n == observation),
                "Checked while a complete approval waits unreduced: {e:?}"
            );
            assert!(members[0].ledger.signing_reduction_pending(&txid).unwrap());
            if members[0]
                .courier
                .observation_progress(observation)
                .is_some_and(|p| p.processed_routes.count_ones() >= 1)
            {
                finished = true;
                break;
            }
        }
        assert!(finished, "the read processed its one route");
        assert_eq!(
            members[0]
                .payment_delivery(&txid, now)
                .unwrap()
                .unwrap()
                .phase,
            P::Checking
        );

        // 4. An ordinary turn reduces the approval; only then is that read Checked.
        let mut checked = false;
        for _ in 0..4 {
            now = drive_fresh(&mut members[0], &wallet, &time, &[txid]).0;
            if let Phase::Checked {
                outbound: o,
                observation: n,
                ..
            } = episode(&members[0], &txid).phase
            {
                assert_eq!(
                    (o, n),
                    (outbound, observation),
                    "the same read, now checked"
                );
                checked = true;
                break;
            }
        }
        assert!(checked, "Checked follows once the approval is reduced");
        assert!(!members[0].ledger.signing_reduction_pending(&txid).unwrap());
        let state: i64 = members[0]
            .ledger
            .connection()
            .query_row(
                "SELECT state FROM fixed_inbox_slots WHERE txid=?1 AND kind=1 AND author=1",
                [txid.to_byte_array().as_slice()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(state, 1, "seat 1's approval was applied");
        assert_eq!(
            members[0]
                .payment_delivery(&txid, now)
                .unwrap()
                .unwrap()
                .phase,
            P::Checked
        );
        assert!(
            members[0]
                .ledger
                .fixed_payment(&txid)
                .unwrap()
                .unwrap()
                .completion
                .is_none(),
            "one approval of the two needed"
        );
        let e = episode(&members[0], &txid);
        assert_eq!(
            (e.generation, e.started, e.expires),
            (opened.generation, opened.started, opened.expires),
            "no renewal or extension"
        );
        assert_eq!(
            members[0].ledger.exact_authorization(&txid).unwrap(),
            consent
        );
    }
}
