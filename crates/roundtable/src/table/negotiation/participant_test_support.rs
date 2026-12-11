//! Shared negotiation fixtures, reusable by tests outside this crate.
//!
//! Every table here is formed by a real authenticated negotiation over an
//! in-process relay bus using a separate software account for each seat.
use super::*;
use crate::socket::seams::{Clock, Deadline, LinkError, LinkStep, RelayLink};
use crate::table::member::Member;
use bitcoin::{
    bip32::{DerivationPath, Xpriv},
    hashes::Hash,
    secp256k1::{Secp256k1, SecretKey},
};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
};

struct At(Arc<AtomicU64>);
impl Clock for At {
    fn now_unix(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}
/// The in-process relay every participant of one fixture publishes to.
#[derive(Default)]
pub(crate) struct Bus {
    events: BTreeMap<String, serde_json::Value>,
}
impl Bus {
    /// Every event the relay holds.
    #[cfg(test)]
    pub(crate) fn events(&self) -> Vec<serde_json::Value> {
        self.events.values().cloned().collect()
    }
}
struct Link {
    bus: Arc<Mutex<Bus>>,
    /// Each open request's filters: an event matches a request that any of them matches.
    subscriptions: BTreeMap<String, Vec<serde_json::Value>>,
    sent: BTreeSet<(String, String)>,
    initialized: BTreeSet<String>,
    incoming: VecDeque<Vec<u8>>,
}
impl RelayLink for Link {
    fn send(&mut self, bytes: &[u8], _: Deadline) -> Result<(), LinkError> {
        let v: serde_json::Value = serde_json::from_slice(bytes).unwrap();
        match v[0].as_str().unwrap() {
            "EVENT" => {
                let event = v[1].clone();
                let id = event["id"].as_str().unwrap().to_owned();
                self.bus.lock().unwrap().events.insert(id.clone(), event);
                self.incoming.push_back(
                    serde_json::to_vec(&serde_json::json!(["OK", id, true, ""])).unwrap(),
                );
            }
            "REQ" => {
                let sub = v[1].as_str().unwrap().to_owned();
                self.sent.retain(|(held, _)| *held != sub);
                self.initialized.remove(&sub);
                let filters = v.as_array().unwrap()[2..].to_vec();
                // Each filter's limit bounds its own initial page (NIP-01).
                let more = {
                    let bus = self.bus.lock().unwrap();
                    filters.iter().any(|f| {
                        f["limit"].as_u64().is_some_and(|limit| {
                            bus.events.values().filter(|e| matches(f, e)).count() > limit as usize
                        })
                    })
                };
                self.subscriptions.insert(sub.clone(), filters);
                self.emit();
                self.incoming.push_back(
                    serde_json::to_vec(&serde_json::json!([
                        "EOSE",
                        sub,
                        [if more { "more" } else { "finish" }]
                    ]))
                    .unwrap(),
                );
            }
            "CLOSE" => {
                let sub = v[1].as_str().unwrap();
                self.subscriptions.remove(sub);
                self.initialized.remove(sub);
                self.sent.retain(|(held, _)| held != sub);
            }
            _ => {}
        }
        Ok(())
    }
    fn step(&mut self, _: Deadline) -> Result<LinkStep, LinkError> {
        self.emit();
        Ok(self
            .incoming
            .pop_front()
            .map_or(LinkStep::Quiet, LinkStep::Message))
    }
}
/// Whether one NIP-01 filter matches an event.
fn matches(f: &serde_json::Value, event: &serde_json::Value) -> bool {
    f["authors"]
        .as_array()
        .is_none_or(|a| a.contains(&event["pubkey"]))
        && f["kinds"]
            .as_array()
            .is_none_or(|k| k.contains(&event["kind"]))
        && f["ids"]
            .as_array()
            .is_none_or(|ids| ids.contains(&event["id"]))
        && f["since"]
            .as_u64()
            .is_none_or(|since| event["created_at"].as_u64().unwrap() >= since)
        && f["until"]
            .as_u64()
            .is_none_or(|until| event["created_at"].as_u64().unwrap() <= until)
        && f["#c"].as_array().is_none_or(|slots| {
            event["tags"]
                .as_array()
                .is_some_and(|tags| tags.iter().any(|t| t[0] == "c" && slots.contains(&t[1])))
        })
}
impl Link {
    fn emit(&mut self) {
        let bus = self.bus.lock().unwrap();
        for (sub, filters) in &self.subscriptions {
            let initial = self.initialized.insert(sub.clone());
            let mut selected = BTreeMap::new();
            for f in filters {
                let mut events = bus
                    .events
                    .iter()
                    .filter(|(id, event)| {
                        !self.sent.contains(&(sub.clone(), (*id).clone())) && matches(f, event)
                    })
                    .collect::<Vec<_>>();
                events.sort_by(|(aid, a), (bid, b)| {
                    b["created_at"]
                        .as_u64()
                        .cmp(&a["created_at"].as_u64())
                        .then_with(|| aid.cmp(bid))
                });
                // A limit applies to the initial descending historical page.
                if initial {
                    if let Some(limit) = f["limit"].as_u64() {
                        events.truncate(limit as usize);
                    }
                }
                selected.extend(events.into_iter().map(|(id, e)| (id.clone(), e.clone())));
            }
            // Older unselected history cannot leak out as live events on the next step.
            for (id, event) in &bus.events {
                if filters.iter().any(|f| matches(f, event)) {
                    self.sent.insert((sub.clone(), id.clone()));
                }
            }
            let mut events = selected.into_iter().collect::<Vec<_>>();
            events.sort_by(|(aid, a), (bid, b)| {
                b["created_at"]
                    .as_u64()
                    .cmp(&a["created_at"].as_u64())
                    .then_with(|| aid.cmp(bid))
            });
            for (_, event) in events {
                self.incoming.push_back(
                    serde_json::to_vec(&serde_json::json!(["EVENT", sub, event])).unwrap(),
                );
            }
        }
    }
}
/// A deterministic participant identity key.
pub fn key(n: u8) -> SecretKey {
    SecretKey::from_slice(&[n; 32]).unwrap()
}
/// A deterministic software account at BIP-48 account `index`.
pub fn account_at(n: u8, index: u32) -> AccountKey {
    let secp = Secp256k1::new();
    let master = Xpriv::new_master(bitcoin::Network::Regtest, &[n; 32]).unwrap();
    let path: DerivationPath = format!("m/48h/1h/{index}h/2h").parse().unwrap();
    AccountKey::new(
        master.fingerprint(&secp),
        path.clone(),
        master.derive_priv(&secp, &path).unwrap(),
    )
}
/// A deterministic software account at BIP-48 account 0.
pub fn account(n: u8) -> AccountKey {
    account_at(n, 0)
}
/// The regtest chain every fixture negotiates against.
pub fn chain() -> Chain {
    let mut genesis = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest)
        .block_hash()
        .to_byte_array();
    genesis.reverse();
    Chain {
        network: 3,
        genesis,
        signet_challenge: vec![],
    }
}
/// A fresh empty store layout, named by `label`, under the temporary directory
/// (in a browser, under `/fixtures` in the page's private storage).
pub fn layout(label: &str) -> StoreLayout {
    #[cfg(not(target_arch = "wasm32"))]
    let dir = std::env::temp_dir().join(format!(
        "negotiation-participant-{label}-{}",
        std::process::id()
    ));
    #[cfg(target_arch = "wasm32")]
    let dir = std::path::Path::new("/fixtures").join(format!("negotiation-participant-{label}"));
    let _ = crate::os::fs::remove_dir_all(&dir);
    crate::os::fs::create_dir_all(&dir).unwrap();
    StoreLayout::beside(&dir, "table")
}
/// The founder setup a fixture starts from. Seat counts are overridden per table.
pub fn setup() -> Setup {
    Setup {
        wallet: [18; 32],
        chain: chain(),
        name: "Roundtable".into(),
        formation_routes: vec!["wss://negotiation.example/".into()],
        wallet_routes: vec!["wss://wallet.example/".into()],
        members: 2,
        threshold: 2,
        choice: Choice::P2wshHd,
        minimums: Minimums::default(),
        required_recipients: vec![4],
    }
}
/// A runtime whose links all reach one shared in-process relay. The runtime is
/// crate-private, so only tests inside this crate build their own participants.
pub(crate) fn runtime(bus: Arc<Mutex<Bus>>, now: Arc<AtomicU64>) -> Runtime {
    Runtime::new(At(now), OsEntropy, move |_, _| {
        Ok(RuntimeLink::new(Link {
            bus: bus.clone(),
            subscriptions: BTreeMap::new(),
            sent: BTreeSet::new(),
            initialized: BTreeSet::new(),
            incoming: VecDeque::new(),
        }))
    })
}

/// Keep already-formed wallet tests on an empty, in-process formation relay.
pub(crate) fn isolate_formation(participant: &mut Participant, at: u64) {
    participant.runtime = runtime(
        Arc::new(Mutex::new(Bus::default())),
        Arc::new(AtomicU64::new(at)),
    );
}

/// The software account seat `seat` holds when the builder chooses for it. Seed
/// 46 is the device's, so a software founder uses 45 and later seats go upward
/// from 47; no software seat ever offers the device's own account.
fn seat_account(seat: u8) -> AccountKey {
    account(if seat == 0 { 45 } else { 46 + seat })
}
/// The three stores one fixture seat owns.
pub struct TestLayouts {
    /// The founder's formation store.
    pub formation: StoreLayout,
    /// The founder's wallet store.
    pub wallet: StoreLayout,
    /// The founder's wallet registry store.
    pub registry: StoreLayout,
}
/// One negotiating table over a shared in-process relay, driven until the
/// founder holds a selected candidate every seat can act on, or the setup is
/// refused. No device admission and no approval have happened yet.
pub struct TestFormation {
    /// Seat 0.
    pub founder: Member,
    /// Seats 1 upward, in seat order.
    pub joiners: Vec<Member>,
    /// The founder's stores, for reopening it cold.
    pub layouts: TestLayouts,
    /// The clock every seat shares.
    pub now: Arc<AtomicU64>,
    /// The current tick.
    pub at: u64,
}
impl TestFormation {
    /// Negotiate one table whose seat accounts are `seats`, seat 0 founding it.
    pub fn new(threshold: u8, seats: Vec<AccountKey>) -> Self {
        Self::with_identities(
            threshold,
            seats
                .into_iter()
                .enumerate()
                .map(|(i, account)| {
                    (
                        if i == 0 {
                            key(43)
                        } else {
                            key(60 + (i as u8 - 1))
                        },
                        account,
                    )
                })
                .collect(),
        )
    }
    /// Negotiate one table whose seats hold the supplied coordination keys
    /// and accounts, seat 0 founding it.
    pub fn with_identities(threshold: u8, seats: Vec<(SecretKey, AccountKey)>) -> Self {
        Self::with_identities_and_choice(threshold, seats, Choice::P2wshHd)
    }
    /// Select a wallet choice for a real negotiated fixture. MuSig2 requires
    /// software accounts at every seat.
    pub fn with_identities_and_choice(
        threshold: u8,
        seats: Vec<(SecretKey, AccountKey)>,
        choice: Choice,
    ) -> Self {
        Self::with_optional_frost_hosts(threshold, seats, choice, None, None, 1_802_000_000)
    }
    /// Form a P2WSH table on a caller-controlled test clock.
    pub fn script_with_identities_at(
        threshold: u8,
        seats: Vec<(SecretKey, AccountKey)>,
        at: u64,
    ) -> Self {
        Self::with_optional_frost_hosts(threshold, seats, Choice::P2wshHd, None, None, at)
    }
    /// Negotiate FROST with synthetic per-seat host keys over the same offline bus.
    /// The caller approves the candidate and verifies recovery separately.
    pub fn with_frost_identities(
        threshold: u8,
        seats: Vec<(SecretKey, AccountKey, SecretKey)>,
    ) -> Self {
        let mut hosts = Vec::with_capacity(seats.len());
        let seats = seats
            .into_iter()
            .map(|(coordination, account, host)| {
                hosts.push(host);
                (coordination, account)
            })
            .collect();
        Self::with_optional_frost_hosts(
            threshold,
            seats,
            Choice::FrostTally,
            Some(hosts),
            None,
            1_802_000_000,
        )
    }
    /// Negotiate a Post-quantum table on regtest, each seat's keys held by its `custody`.
    pub fn with_p2mr(threshold: u8, custody: Vec<FixedP2mr>) -> Self {
        let seats = (0..custody.len() as u8)
            .map(|i| {
                (
                    if i == 0 { key(43) } else { key(60 + (i - 1)) },
                    seat_account(i),
                )
            })
            .collect();
        Self::with_optional_frost_hosts(
            threshold,
            seats,
            Choice::P2mrShrincs,
            None,
            Some(custody),
            1_802_000_000,
        )
    }
    fn with_optional_frost_hosts(
        threshold: u8,
        seats: Vec<(SecretKey, AccountKey)>,
        choice: Choice,
        frost_hosts: Option<Vec<SecretKey>>,
        p2mr: Option<Vec<FixedP2mr>>,
        start: u64,
    ) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let prefix = format!("formation-{}", NEXT.fetch_add(1, Ordering::Relaxed));
        let now = Arc::new(AtomicU64::new(start));
        let bus = Arc::new(Mutex::new(Bus::default()));
        let layouts = TestLayouts {
            formation: layout(&format!("{prefix}-f")),
            wallet: layout(&format!("{prefix}-fw")),
            registry: layout(&format!("{prefix}-fr")),
        };
        let mut seats = seats.into_iter();
        let (founder_key, own) = seats.next().expect("a founding seat");
        let peers = seats.collect::<Vec<_>>();
        let mut options = setup();
        options.members = peers.len() as u8 + 1;
        options.threshold = threshold;
        options.choice = choice;
        let mut founder =
            Participant::found(&layouts.formation, options, founder_key, own, start).unwrap();
        if let Some(hosts) = &frost_hosts {
            assert_eq!(hosts.len(), peers.len() + 1);
            founder.enable_frost(hosts[0], start).unwrap();
        }
        if let Some(custody) = &p2mr {
            assert_eq!(custody.len(), peers.len() + 1);
            founder.enable_p2mr(custody[0].clone(), start).unwrap();
        }
        founder.runtime = runtime(bus.clone(), now.clone());
        let invitations = (1..=peers.len() as u8)
            .map(|seat| founder.invitation(seat).unwrap())
            .collect::<Vec<_>>();
        let founder = Member::negotiate(
            &layouts.wallet,
            founder,
            layouts.registry.clone(),
            crate::Network::Regtest,
            start,
        )
        .unwrap();
        let joiners = peers
            .into_iter()
            .zip(invitations)
            .enumerate()
            .map(|(i, ((coordination, account), invitation))| {
                let seat = format!("{prefix}-j{i}");
                let mut joiner = Participant::join(
                    &layout(&seat),
                    invitation,
                    coordination,
                    Some(account),
                    chain(),
                    start,
                )
                .unwrap();
                if let Some(hosts) = &frost_hosts {
                    joiner.enable_frost(hosts[i + 1], start).unwrap();
                }
                if let Some(custody) = &p2mr {
                    joiner.enable_p2mr(custody[i + 1].clone(), start).unwrap();
                }
                joiner.runtime = runtime(bus.clone(), now.clone());
                Member::negotiate(
                    &layout(&format!("{seat}w")),
                    joiner,
                    layout(&format!("{seat}r")),
                    crate::Network::Regtest,
                    start,
                )
                .unwrap()
            })
            .collect();
        let mut table = Self {
            founder,
            joiners,
            layouts,
            now,
            at: start,
        };
        table.drive_until(200, |t| {
            let review = t.founder.negotiation_review(t.at).unwrap().unwrap();
            review.outcome != Outcome::Pending
                || (review.candidate.is_some()
                    && t.joiners.iter().all(|j| {
                        let r = j.negotiation_review(t.at).unwrap().unwrap();
                        // An external seat waits for its own device review, which
                        // only the caller performs, so a selected candidate is as
                        // far as this builder drives it.
                        r.admitted
                    }))
        });
        table
    }
    /// Advance every seat until `done`, or for `ticks`.
    pub fn drive_until(&mut self, ticks: u64, mut done: impl FnMut(&Self) -> bool) {
        for t in self.at..self.at + ticks {
            self.at = t;
            self.now.store(t, Ordering::Relaxed);
            self.founder.drive_negotiation(t).unwrap();
            for joiner in &mut self.joiners {
                joiner.drive_negotiation(t).unwrap();
            }
            if done(self) {
                return;
            }
        }
    }
    /// The founder's current review.
    pub fn review(&self) -> Review {
        self.founder.negotiation_review(self.at).unwrap().unwrap()
    }
    /// The selected candidate every seat is deciding on.
    pub fn candidate(&self) -> Id {
        self.review().candidate.expect("a selected candidate").id()
    }
    /// One seat, seat 0 being the founder.
    pub fn seat(&self, seat: u8) -> &Member {
        if seat == 0 {
            &self.founder
        } else {
            &self.joiners[seat as usize - 1]
        }
    }
    /// One seat, mutably.
    pub fn seat_mut(&mut self, seat: u8) -> &mut Member {
        if seat == 0 {
            &mut self.founder
        } else {
            &mut self.joiners[seat as usize - 1]
        }
    }
    /// Admit the selected candidate at every external seat, the way a completed
    /// device review does, then approve at every seat and drive until formed.
    pub fn form(&mut self) {
        let id = self.candidate();
        let at = self.at;
        for seat in 0..=self.joiners.len() as u8 {
            self.seat_mut(seat).approve_formation(id, at).unwrap();
        }
        self.drive_until(200, |t| {
            t.founder.is_formed() && t.joiners.iter().all(Member::is_formed)
        });
        assert!(
            self.founder.is_formed() && self.joiners.iter().all(Member::is_formed),
            "the fixture table did not form"
        );
    }
}
/// One negotiating table with `members` seats needing `threshold` approvals to
/// spend and a distinct software account for each seat.
pub fn software_formation(threshold: u8, members: u8) -> TestFormation {
    TestFormation::new(threshold, (0..members).map(seat_account).collect())
}

/// Test custody of a Post-quantum seat: real keys, generated once per test run for one fixed
/// setup and device id, and given out for any setup and device. Real keys cost seconds each.
///
/// The first device id it is asked for gets the seat's first key; a second, different device
/// id (a new device id after a rollback, say) gets the seat's second key, generated on first
/// use and shared by every test. Each clone starts with no device ids seen.
pub struct FixedP2mr {
    /// The static key.
    pub static_key: [u8; 49],
    /// The identity key.
    pub identity_key: [u8; 49],
    cache: Arc<Vec<u8>>,
    /// The account key the keys came from.
    account: [u8; 32],
    /// The setup and device id the keys were generated for.
    generated: ([u8; 32], [u8; 20]),
    /// Which fixture seat this is.
    seat: usize,
    /// Device ids asked for so far, in order: the first has the first key, the second the
    /// second key.
    seen: Arc<Mutex<Vec<[u8; 20]>>>,
}
impl Clone for FixedP2mr {
    fn clone(&self) -> Self {
        Self {
            static_key: self.static_key,
            identity_key: self.identity_key,
            cache: self.cache.clone(),
            account: self.account,
            generated: self.generated,
            seat: self.seat,
            seen: Arc::default(),
        }
    }
}
impl FixedP2mr {
    fn account(&self) -> roundtable_p2mr::AccountKey {
        roundtable_p2mr::AccountKey::from_bytes(self.account)
    }
    /// The static key's tree cache.
    pub fn cache_bytes(&self) -> Vec<u8> {
        self.cache.as_ref().clone()
    }
    /// The generation device id of the key `device` maps to, recording `device` if new.
    fn generation(
        &self,
        device: [u8; 20],
        record: bool,
    ) -> Result<[u8; 20], crate::wallet_signer::Refused> {
        let mut seen = self.seen.lock().unwrap();
        let index = match seen.iter().position(|d| *d == device) {
            Some(index) => index,
            None if record => {
                seen.push(device);
                seen.len() - 1
            }
            None => 0,
        };
        match index {
            0 => Ok(self.generated.1),
            1 | 2 => Ok(later_device(self.seat, index)),
            _ => Err(crate::wallet_signer::Refused),
        }
    }
    /// This seat's custody on a fresh installation restored from the same words, after the
    /// seat used `devices` (in order, the formation's first): those map to their keys, and
    /// the next device id asked for gets the next key.
    pub fn restored(&self, devices: &[[u8; 20]]) -> Self {
        let restored = self.clone();
        restored.seen.lock().unwrap().extend_from_slice(devices);
        restored
    }
}
/// The device id a fixture seat's `n`th key (1 or 2) is generated for.
fn later_device(seat: usize, n: usize) -> [u8; 20] {
    [0x80 + 0x10 * (n as u8 - 1) + seat as u8; 20]
}
/// A fixture seat's `n`th static key (1 or 2) and cache, generated once per test run.
fn later_key(seat: usize, n: usize) -> ([u8; 49], Arc<Vec<u8>>) {
    static KEYS: [[std::sync::OnceLock<([u8; 49], Arc<Vec<u8>>)>; 3]; 2] =
        [const { [const { std::sync::OnceLock::new() }; 3] }; 2];
    KEYS[n - 1][seat]
        .get_or_init(|| {
            let account = roundtable_p2mr::AccountKey::from_bytes([seat as u8 + 1; 32]);
            let key = account.static_key(
                &[0x50; 32],
                &roundtable_p2mr::DeviceId(later_device(seat, n)),
            );
            (*key.key().as_bytes(), Arc::new(key.cache_bytes()))
        })
        .clone()
}
impl crate::wallet_signer::p2mr::P2mrCustody for FixedP2mr {
    fn keys(
        &self,
        _: [u8; 32],
        device: [u8; 20],
    ) -> Result<crate::wallet_signer::p2mr::P2mrKeys, crate::wallet_signer::Refused> {
        let generation = self.generation(device, true)?;
        if generation == self.generated.1 {
            return Ok(crate::wallet_signer::p2mr::P2mrKeys {
                static_key: self.static_key,
                identity_key: self.identity_key,
                cache: self.cache.as_ref().clone(),
            });
        }
        let n = if generation == later_device(self.seat, 1) {
            1
        } else {
            2
        };
        let (static_key, cache) = later_key(self.seat, n);
        Ok(crate::wallet_signer::p2mr::P2mrKeys {
            static_key,
            identity_key: self.identity_key,
            cache: cache.as_ref().clone(),
        })
    }
    // Signs with the key it gave out for `device`, whatever setup it is asked for.
    fn sign(
        &self,
        _: [u8; 32],
        device: [u8; 20],
        cache: &[u8],
        sighash: &[u8; 32],
        path: roundtable_p2mr::SigningPath,
    ) -> Result<Vec<u8>, crate::wallet_signer::Refused> {
        let setup = self.generated.0;
        let device = self.generation(device, false)?;
        self.account().sign(setup, device, cache, sighash, path)
    }
    fn sign_stateless(
        &self,
        _: [u8; 32],
        device: [u8; 20],
        static_key: &[u8; 49],
        sighash: &[u8; 32],
    ) -> Result<Vec<u8>, crate::wallet_signer::Refused> {
        let device = self.generation(device, false)?;
        self.account()
            .sign_stateless(self.generated.0, device, static_key, sighash)
    }
    fn sign_device_record(
        &self,
        _: [u8; 32],
        record: &roundtable_p2mr::DeviceRecord,
    ) -> Result<Vec<u8>, crate::wallet_signer::Refused> {
        self.account().sign_device_record(self.generated.0, record)
    }
    fn seal_checkpoint(
        &self,
        setup: [u8; 32],
        seat: u8,
        device: [u8; 20],
        checkpoint: &roundtable_p2mr::Checkpoint,
        nonce: [u8; 12],
    ) -> Result<Vec<u8>, crate::wallet_signer::Refused> {
        self.account()
            .seal_checkpoint(setup, seat, device, checkpoint, nonce)
    }
    fn open_checkpoint(
        &self,
        setup: [u8; 32],
        seat: u8,
        device: [u8; 20],
        sealed: &[u8],
    ) -> Result<roundtable_p2mr::Checkpoint, crate::wallet_signer::Refused> {
        self.account().open_checkpoint(setup, seat, device, sealed)
    }
}
/// One of three fixed Post-quantum seat custodies, generated together on first use.
pub fn p2mr_custody(seat: usize) -> FixedP2mr {
    static KEYS: std::sync::OnceLock<Vec<FixedP2mr>> = std::sync::OnceLock::new();
    let custody = KEYS.get_or_init(|| {
        std::thread::scope(|scope| {
            let seats = (0..3u8)
                .map(|i| {
                    scope.spawn(move || {
                        let account = roundtable_p2mr::AccountKey::from_bytes([i + 1; 32]);
                        let setup = [0x50; 32];
                        let key = account.static_key(&setup, &roundtable_p2mr::DeviceId([i; 20]));
                        FixedP2mr {
                            static_key: *key.key().as_bytes(),
                            identity_key: *account.identity_key(&setup).key().as_bytes(),
                            cache: Arc::new(key.cache_bytes()),
                            account: [i + 1; 32],
                            generated: (setup, [i; 20]),
                            seat: usize::from(i),
                            seen: Arc::default(),
                        }
                    })
                })
                .collect::<Vec<_>>();
            seats.into_iter().map(|s| s.join().unwrap()).collect()
        })
    })[seat]
        .clone();
    custody
}

/// Restore a Post-quantum fixture seat on fresh stores from the table's public Agreement, as
/// the wallet does from the seat's recovery words and the table's recovery file, with
/// `custody` attached.
pub fn restore_p2mr_seat(seat: u8, agreement: &[u8], custody: FixedP2mr, at: u64) -> Member {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let archive = crate::table::negotiation::PublicArchive::decode(agreement)
        .unwrap()
        .into_wire();
    let coordination = if seat == 0 { key(43) } else { key(60 + (seat - 1)) };
    let mut participant = Participant::restore(
        &layout(&format!("p2mr-restored-{n}-f")),
        archive,
        seat,
        coordination,
        seat_account(seat),
        chain(),
        at,
    )
    .unwrap();
    participant.enable_p2mr(custody, at).unwrap();
    Member::negotiate(
        &layout(&format!("p2mr-restored-{n}-w")),
        participant,
        layout(&format!("p2mr-restored-{n}-r")),
        crate::Network::Regtest,
        at,
    )
    .unwrap()
}

/// Every authenticated refusal reason one seat holds, in the order recorded.
pub fn refusal_reasons(member: &Member) -> Vec<RejectReason> {
    member
        .negotiation_refusals()
        .unwrap()
        .iter()
        .flat_map(RefusalEvidence::originals)
        .filter_map(|w| match w {
            Wire::Reject { reason, .. } => Some(reason),
            _ => None,
        })
        .collect()
}

/// The same bounded truthful relay semantics, exposed for a socket fixture.
#[cfg(test)]
pub(crate) fn socket_fixture_link(bus: Arc<Mutex<Bus>>) -> impl RelayLink + Send {
    Link {
        bus,
        subscriptions: BTreeMap::new(),
        sent: BTreeSet::new(),
        initialized: BTreeSet::new(),
        incoming: VecDeque::new(),
    }
}
