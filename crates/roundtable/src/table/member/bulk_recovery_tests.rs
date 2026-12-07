//! Real signed proposals recovered through automatic generations only. The
//! relay deliberately serves no standing/history payloads during cold return,
//! so neither an archival cursor nor one recent page can satisfy this proof.
use super::*;
use crate::socket::{
    event,
    seams::{Deadline, LinkError, LinkStep, RelayLink},
};
use crate::table::seams::{BroadcastOutcome, ChainSnapshot, ChainView, ResolvedInput};
use bitcoin::{absolute, Amount, OutPoint, Psbt, Transaction, Txid};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex,
};

const MOTIONS: usize = 65;
#[derive(Clone)]
struct TestClock(Arc<AtomicU64>);
impl Clock for TestClock {
    fn now_unix(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}
struct Wallet(BTreeMap<OutPoint, ResolvedInput>);
impl WalletView for Wallet {
    fn resolve(&self, outpoint: &OutPoint) -> Option<ResolvedInput> {
        self.0.get(outpoint).cloned()
    }
}
struct Chain;
impl ChainView for Chain {
    fn observe(&self, _: &Txid) -> ChainSnapshot {
        ChainSnapshot {
            tip_height: 101,
            confirmations: 0,
            spender: None,
            spender_confirmations: None,
            is_fresh: true,
        }
    }
    fn inputs_actionable(&self, _: &[OutPoint]) -> bool {
        true
    }
    fn broadcast(&self, _: &Transaction) -> BroadcastOutcome {
        panic!("this proof creates no chain broadcast")
    }
}
#[derive(Clone)]
struct Stored {
    id: [u8; 32],
    author: XOnlyPublicKey,
    at: u64,
    raw: Vec<u8>,
}
impl Stored {
    fn parse(raw: &[u8]) -> Self {
        let text = std::str::from_utf8(raw).unwrap();
        let id = text.split_once("\"id\":\"").unwrap().1[..64]
            .parse::<sha256::Hash>()
            .unwrap()
            .to_byte_array();
        let author = text.split_once("\"pubkey\":\"").unwrap().1[..64]
            .parse()
            .unwrap();
        Self {
            id,
            author,
            at: number(text, "created_at").unwrap(),
            raw: raw.to_vec(),
        }
    }
}
#[derive(Default)]
struct Script {
    events: BTreeMap<[u8; 32], Stored>,
    publications: Vec<Stored>,
    current_requests: usize,
    recovery: bool,
    open: BTreeMap<usize, BTreeSet<String>>,
    next_connection: usize,
    connection_authors: BTreeMap<usize, BTreeSet<XOnlyPublicKey>>,
    maximum_open: usize,
}
struct Relay {
    connection: usize,
    script: Arc<Mutex<Script>>,
    incoming: VecDeque<Vec<u8>>,
}
fn number(text: &str, key: &str) -> Option<u64> {
    let rest = text.split_once(&format!("\"{key}\":"))?.1;
    rest[..rest.bytes().take_while(u8::is_ascii_digit).count()]
        .parse()
        .ok()
}
impl RelayLink for Relay {
    fn send(&mut self, bytes: &[u8], _: Deadline) -> Result<(), LinkError> {
        let text = std::str::from_utf8(bytes).unwrap();
        if text.starts_with("[\"EVENT\",") {
            let event = Stored::parse(&bytes[9..bytes.len() - 1]);
            self.incoming.push_back(
                format!("[\"OK\",\"{}\",true,\"\"]", event::lower_hex(&event.id)).into_bytes(),
            );
            let mut script = self.script.lock().unwrap();
            script.events.insert(event.id, event.clone());
            script.publications.push(event);
        } else if let Some(rest) = text.strip_prefix("[\"REQ\",\"") {
            let sub = &rest[..36];
            let request: serde_json::Value = serde_json::from_str(text).unwrap();
            let mut script = self.script.lock().unwrap();
            let count = {
                let open = script.open.entry(self.connection).or_default();
                open.insert(sub.into());
                open.len()
            };
            script.maximum_open = script.maximum_open.max(count);
            let mut selected = BTreeMap::new();
            for filter in &request.as_array().unwrap()[2..] {
                let authors: Vec<XOnlyPublicKey> = filter["authors"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().parse().unwrap())
                    .collect();
                script
                    .connection_authors
                    .entry(self.connection)
                    .or_default()
                    .extend(authors.iter().copied());
                let current = authors.len() == 1 && filter["until"].is_u64();
                if current {
                    script.current_requests += 1;
                }
                if script.recovery && !current {
                    continue;
                }
                let since = filter["since"].as_u64().unwrap_or(0);
                let until = filter["until"].as_u64().unwrap_or(u64::MAX);
                let cap = filter["limit"].as_u64().unwrap_or(256) as usize;
                let mut found: Vec<_> = script
                    .events
                    .values()
                    .filter(|e| {
                        authors.contains(&e.author)
                            && e.at >= since
                            && e.at <= until
                            && filter["ids"].as_array().is_none_or(|ids| {
                                ids.iter()
                                    .any(|id| id.as_str().unwrap() == event::lower_hex(&e.id))
                            })
                    })
                    .cloned()
                    .collect();
                found.sort_by_key(|e| (std::cmp::Reverse(e.at), e.id));
                for e in found
                    .into_iter()
                    .take(cap.min(if script.recovery { 7 } else { 256 }))
                {
                    selected.insert(e.id, e);
                }
            }
            let old_gap = script.recovery
                && selected.is_empty()
                && request.as_array().unwrap()[2..].iter().any(|f| {
                    f["until"].is_u64()
                        && f["limit"].as_u64().unwrap_or(0) > 1
                        && f["since"].as_u64().unwrap_or(u64::MAX) <= NOW + 1
                });
            for e in selected.into_values() {
                self.incoming.push_back(
                    format!(
                        "[\"EVENT\",\"{sub}\",{}]",
                        std::str::from_utf8(&e.raw).unwrap()
                    )
                    .into_bytes(),
                );
            }
            // Ordinary EOSE gives no operator-cap hint. The walker must still
            // descend through all older timestamps under the cap of seven.
            self.incoming.push_back(
                if old_gap {
                    format!("[\"EOSE\",\"{sub}\",[\"more\"]]")
                } else {
                    format!("[\"EOSE\",\"{sub}\"]")
                }
                .into_bytes(),
            );
        } else if let Some(rest) = text.strip_prefix("[\"CLOSE\",\"") {
            if let Some(open) = self.script.lock().unwrap().open.get_mut(&self.connection) {
                open.remove(&rest[..36]);
            }
        } else if text.starts_with("[\"AUTH\",") {
            panic!("fixture is anonymous; no invitation or readmission exchange is needed");
        }
        Ok(())
    }
    fn step(&mut self, _: Deadline) -> Result<LinkStep, LinkError> {
        Ok(self
            .incoming
            .pop_front()
            .map_or(LinkStep::Quiet, LinkStep::Message))
    }
}
impl Drop for Relay {
    fn drop(&mut self) {
        self.script.lock().unwrap().open.remove(&self.connection);
    }
}
/// Deterministic entropy, following the `Fixed` pattern the crash probe uses.
/// Event identifiers are hashes over minted bytes, so random entropy gives a
/// relay page a different order and a different truncation point on every run.
struct Fixed(u64);
impl Entropy for Fixed {
    fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
        for byte in bytes {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            *byte = (self.0 >> 33) as u8;
        }
        Some(())
    }
}
/// Turns a loop spends without any observable change before it gives up. It is
/// never a schedule: every drive loop below breaks on its own goal, and this
/// bound only decides when a stuck loop stops instead of spinning.
const IDLE_TURNS: usize = 256;
/// A loop that keeps making traffic without ever reaching its goal is a
/// livelock, not patience, and the idle bound alone would spin on it forever.
/// This ceiling is far above what any loop here needs — the widest of them took
/// about 1 600 turns when the bounds were fixed — so only a regression reaches
/// it, and reaching it fails the assertion after the loop rather than hanging.
const TURN_CEILING: u64 = 20_000;
/// A turn made progress when it moved a wrap in either direction, or when it
/// asked to be driven again at once.
fn progressed(drive: &Drive) -> bool {
    drive.arrivals > 0 || drive.published > 0 || drive.cooperative_yield
}
fn attach(member: &mut Member, clock: &TestClock, script: &Arc<Mutex<Script>>) {
    attach_with(member, clock, script, OsEntropy);
}
fn attach_with(
    member: &mut Member,
    clock: &TestClock,
    script: &Arc<Mutex<Script>>,
    entropy: impl Entropy + Send + 'static,
) {
    let script = Arc::clone(script);
    member.runtime = Runtime::new(clock.clone(), entropy, move |_, _| {
        let connection = {
            let mut state = script.lock().unwrap();
            let id = state.next_connection;
            state.next_connection += 1;
            id
        };
        Ok(RuntimeLink::new(Relay {
            connection,
            script: Arc::clone(&script),
            incoming: VecDeque::new(),
        }))
    });
}
fn drive(member: &mut Member, wallet: &Wallet, clock: &TestClock, now: u64) -> Drive {
    clock.0.store(now, Ordering::SeqCst);
    member.drive_once(wallet, clock, now).unwrap()
}
fn payments(member: &Member) -> (Wallet, Vec<Psbt>) {
    let (base_wallet, base) = super::recovery::payment(member);
    let coin = base_wallet.0.unwrap();
    let mut coins = BTreeMap::new();
    let payments = (0..MOTIONS)
        .map(|index| {
            let mut funding = Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: absolute::LockTime::ZERO,
                input: vec![bitcoin::TxIn::default()],
                output: vec![coin.txout.clone()],
            };
            funding.lock_time = absolute::LockTime::from_consensus(index as u32 + 1);
            let outpoint = OutPoint {
                txid: funding.compute_txid(),
                vout: 0,
            };
            let mut resolved = coin.clone();
            resolved.outpoint = outpoint;
            coins.insert(outpoint, resolved);
            let mut psbt = base.clone();
            psbt.unsigned_tx.input[0].previous_output = outpoint;
            psbt.unsigned_tx.output[0].value = Amount::from_sat(98_000 - index as u64);
            psbt
        })
        .collect();
    (Wallet(coins), payments)
}

#[test]
fn automatic_only_bulk_return_recovers_65_complete_motions_below_cap_with_no_other_member_running()
{
    let mut group = super::operating::OperatingGroup::new("automatic-bulk-return");
    let identity = group.alice.identity.clone();
    let address = group.alice.snapshot().address;
    let publishers = group.alice.publisher_roster();
    assert!(group.alice.ledger.motion_ids().unwrap().is_empty());
    drop(group.alice);

    let clock = TestClock(Arc::new(AtomicU64::new(NOW + 1)));
    let script = Arc::new(Mutex::new(Script::default()));
    attach_with(&mut group.founder, &clock, &script, Fixed(0x6265_6566));
    attach_with(&mut group.bob, &clock, &script, Fixed(0x626f_6221));
    let (wallet, payments) = payments(&group.founder);
    let mut expected = BTreeMap::new();
    let mut approved = BTreeSet::new();
    let mut now = NOW + 1;
    for (index, psbt) in payments.iter().enumerate() {
        let memo = format!("bulk invoice {index}");
        clock.0.store(now, Ordering::SeqCst);
        let review = group
            .founder
            .review_payment_at(&wallet, &psbt.serialize(), &memo, now)
            .unwrap();
        let txid = review.txid();
        group
            .founder
            .commit_approval(&wallet, &Chain, &review, now)
            .unwrap();
        expected.insert(txid, memo);
        // Keep authoring inside the 32 threshold-incomplete proposal ceiling.
        // Real peer approval completes each batch before the next is prepared.
        if (index + 1) % 16 == 0 || index + 1 == payments.len() {
            let (mut idle, started) = (0, now);
            while idle < IDLE_TURNS && now - started < TURN_CEILING {
                let founder = drive(&mut group.founder, &wallet, &clock, now);
                let bob = drive(&mut group.bob, &wallet, &clock, now);
                let mut acted = false;
                for id in group.bob.ledger.motion_ids().unwrap() {
                    if approved.insert(id) {
                        let review = group.bob.review_motion(&wallet, &id).unwrap();
                        let receipt = group
                            .bob
                            .commit_approval(&wallet, &Chain, &review, now)
                            .unwrap();
                        assert_eq!(receipt.signatures, 2);
                        acted = true;
                    }
                }
                now += 1;
                if expected.keys().all(|id| {
                    group
                        .founder
                        .ledger
                        .proposal_lifecycle(id)
                        .unwrap()
                        .is_some_and(|state| state.quorum_complete)
                }) {
                    break;
                }
                idle = if acted || progressed(&founder) || progressed(&bob) {
                    0
                } else {
                    idle + 1
                };
            }
            assert!(expected.keys().all(|id| group
                .founder
                .ledger
                .proposal_lifecycle(id)
                .unwrap()
                .is_some_and(|state| state.quorum_complete)));
        }
    }
    let (mut idle, started) = (0, now);
    while idle < IDLE_TURNS && now - started < TURN_CEILING {
        let founder = drive(&mut group.founder, &wallet, &clock, now);
        now += 1;
        if group.founder.ledger.owed().unwrap().is_empty() {
            break;
        }
        idle = if progressed(&founder) { 0 } else { idle + 1 };
    }
    assert!(group.founder.ledger.owed().unwrap().is_empty());
    drop(group.founder);
    let (mut idle, started) = (0, now);
    while idle < IDLE_TURNS && now - started < TURN_CEILING {
        let bob = drive(&mut group.bob, &wallet, &clock, now);
        let mut acted = false;
        for id in group.bob.ledger.motion_ids().unwrap() {
            if approved.insert(id) {
                let review = group.bob.review_motion(&wallet, &id).unwrap();
                let receipt = group
                    .bob
                    .commit_approval(&wallet, &Chain, &review, now)
                    .unwrap();
                assert_eq!(receipt.signatures, 2);
                acted = true;
            }
        }
        now += 1;
        if approved.len() == MOTIONS && group.bob.snapshot().work.pending_publications == 0 {
            break;
        }
        idle = if acted || progressed(&bob) {
            0
        } else {
            idle + 1
        };
    }
    assert_eq!(
        approved.len(),
        MOTIONS,
        "Bob never independently approved the complete original set"
    );
    assert_eq!(group.bob.snapshot().work.pending_publications, 0);
    let archived: BTreeMap<_, _> = expected
        .keys()
        .flat_map(|id| group.bob.ledger.retained_artifacts(id).unwrap())
        .map(|a| (a.logical_id, a))
        .collect();
    assert_eq!(archived.len(), MOTIONS * 2);
    let mut automatic = BTreeMap::new();
    // Simulate available execution under the production policy. One-minute
    // tokens and real 1MiB/hour accounting remain enabled; no refresh-now,
    // manual republication, schedule/database override, or fabricated PSBT.
    for _ in 0..200 {
        // Drain same-second network replies before moving the injected clock
        // to the next minute token. Skipping sixty seconds between individual
        // socket reads would manufacture repeated in-flight history timeouts.
        for _ in 0..16 {
            drive(&mut group.bob, &wallet, &clock, now);
            for receipt in group.bob.snapshot().maintenance.receipts {
                automatic.insert(receipt.event_id, receipt.logical_id);
            }
        }
        if automatic.values().copied().collect::<BTreeSet<_>>().len() == archived.len()
            && group.bob.snapshot().maintenance.pending_generations == 0
        {
            break;
        }
        now += 60;
    }
    assert_eq!(
        automatic.values().copied().collect::<BTreeSet<_>>().len(),
        archived.len(),
        "not all retained originals received an automatic generation"
    );
    let mut fresh: Vec<_> = script
        .lock()
        .unwrap()
        .events
        .values()
        .filter(|e| automatic.contains_key(&e.id))
        .cloned()
        .collect();
    fresh.sort_by_key(|e| (e.at, e.id));
    assert_eq!(
        fresh.iter().map(|e| e.at).collect::<BTreeSet<_>>().len(),
        fresh.len(),
        "automatic publisher minted two copies in one Unix second"
    );
    assert!(fresh
        .iter()
        .all(|e| e.author == group.bob.publisher_public()));
    assert!(fresh.len() >= MOTIONS * 2);
    assert!(
        fresh[..fresh.len() - 32]
            .iter()
            .any(|e| archived[&automatic[&e.id]].author != group.bob.seal.public()),
        "proposer evidence was not outside the newest page"
    );
    drop(group.bob);
    {
        let mut relay = script.lock().unwrap();
        relay.events = fresh.into_iter().map(|e| (e.id, e)).collect();
        relay.publications.clear();
        relay.open.clear();
        relay.maximum_open = 0;
        relay.recovery = true;
        relay.current_requests = 0;
    }
    let return_at = now + 1;
    let mut returning = super::operating::reopen_alice(&group.alice_layout, return_at);
    assert!(returning.ledger.motion_ids().unwrap().is_empty());
    attach_with(&mut returning, &clock, &script, Fixed(0x616c_6963));
    let mut gap = false;
    let mut reopened = false;
    let mut turn = 0;
    let mut idle = 0;
    let mut rows_seen = 0;
    while idle < IDLE_TURNS && turn < TURN_CEILING {
        let at = return_at + turn;
        turn += 1;
        let step = drive(&mut returning, &wallet, &clock, at);
        gap |= returning.snapshot().work.unresolved_history > 0;
        if !reopened && returning.ledger.motion_ids().unwrap().len() >= 20 {
            drop(returning);
            returning = super::operating::reopen_alice(&group.alice_layout, at);
            script.lock().unwrap().open.clear();
            // A second constant, not the one this member started with: a real
            // restart never replays the entropy stream it already spent, and a
            // replay could mint identical bytes in two sessions.
            attach_with(&mut returning, &clock, &script, Fixed(0x616c_6964));
            reopened = true;
        }
        let rows = returning.motions(&wallet, &Chain).unwrap();
        if rows.len() == MOTIONS
            && rows
                .iter()
                .all(|m| m.signatures == 2 && expected.get(&m.header.txid) == Some(&m.header.memo))
        {
            break;
        }
        idle = if progressed(&step) || rows.len() != rows_seen {
            0
        } else {
            idle + 1
        };
        rows_seen = rows.len();
    }
    let rows = returning.motions(&wallet, &Chain).unwrap();
    assert_eq!(rows.len(), MOTIONS, "one row per original transaction");
    assert!(rows.iter().all(|m| m.signatures == 2 && !m.signed_by_me));
    for motion in &rows {
        assert!(!returning.ledger.has_signing_intent(&motion.header.txid));
        assert_eq!(expected.get(&motion.header.txid), Some(&motion.header.memo));
        assert_eq!(motion.header.proposer_slot, 0);
    }
    assert!(gap, "fixture did not preserve its old archival gap");
    assert!(
        reopened,
        "partial recovery never crossed a retained-device restart"
    );
    assert!(script.lock().unwrap().current_requests > 32);
    assert!(
        script.lock().unwrap().maximum_open <= 3,
        "subscription bound is per physical relay connection"
    );
    let publisher_set: BTreeSet<_> = publishers.iter().copied().collect();
    for authors in script.lock().unwrap().connection_authors.values() {
        assert!(
            authors.is_subset(&publisher_set),
            "wallet queries must use only the negotiated roster"
        );
    }
    assert_eq!(returning.publisher_roster(), publishers);
    assert_eq!(returning.snapshot().address, address);
    for coin in wallet.0.keys() {
        assert!(returning.ledger.latch().unwrap().holder(coin).is_none());
    }
    // A reader may start its own bounded refresh during this lengthy recovery,
    // but it must not create another F1/signature/formation action.
    assert_eq!(returning.snapshot().work.pending_publications, 0);
    for event in &script.lock().unwrap().publications {
        assert!(publisher_set.contains(&event.author));
        let opened = crate::envelope::open::open_minted_wrap(
            &returning.stream,
            &identity.wallet_id,
            &event::Minted {
                id: event.id,
                event: event.raw.clone(),
            },
        )
        .unwrap();
        assert!(archived.contains_key(&opened.logical_id));
        assert_ne!(opened.author, returning.seal.public());
    }
    let recovered: BTreeSet<_> = expected
        .keys()
        .flat_map(|id| returning.ledger.retained_artifacts(id).unwrap())
        .map(|a| a.logical_id)
        .collect();
    assert!(recovered.is_subset(&archived.keys().copied().collect()));
    assert!(expected.keys().all(|txid| !returning.ledger.retained_artifacts(txid).unwrap().is_empty()),
        "every recovered proposal retains an authentic carrier for its independently verified quorum");
}

#[test]
fn failed_payment_ack_retries_the_exact_durable_wrap() {
    let (mut member, _) = super::operating::restore_seat("payment-ack-rollback", 0);
    let (wallet, psbt) = super::recovery::payment(&member);
    let now = NOW + 1;
    let clock = TestClock(Arc::new(AtomicU64::new(now)));
    let script = Arc::new(Mutex::new(Script::default()));
    attach(&mut member, &clock, &script);
    let review = member
        .review_payment_at(&wallet, &psbt.serialize(), "ack rollback", now)
        .unwrap();
    let signed = member
        .commit_approval(&wallet, &Chain, &review, now)
        .unwrap();
    let id = signed.event_id.unwrap();
    let owed = |member: &Member| {
        member
            .ledger
            .owed()
            .unwrap()
            .into_iter()
            .find(|r| r.event_id == id)
    };
    let original = owed(&member).unwrap();
    let artifacts = member.ledger.retained_artifacts(&review.txid()).unwrap();
    assert_eq!(artifacts.len(), 1);
    let txid = review.txid();
    let authorization = member.ledger.exact_authorization(&txid).unwrap().unwrap();
    let signed_psbt = member.ledger.motion(&txid).unwrap().unwrap().psbt;
    assert_eq!(signed.signatures, 1);
    member
        .ledger
        .connection()
        .execute_batch(&format!(
            "CREATE TEMP TRIGGER fail_payment_ack BEFORE DELETE ON outbox
         WHEN OLD.event_id = X'{}' BEGIN SELECT RAISE(ABORT, 'lost acknowledgement'); END;",
            event::lower_hex(&id)
        ))
        .unwrap();
    let mut failed_at_ack = None;
    for offset in 1..32 {
        let at = now + offset;
        clock.0.store(at, Ordering::SeqCst);
        match member.drive_once(&wallet, &clock, at) {
            Ok(_) => {}
            Err(DriveError::Ledger(LedgerError::Io)) => {
                failed_at_ack = Some(at);
                break;
            }
            Err(error) => panic!("unexpected drive error {error:?}"),
        }
    }
    let failed_at_ack =
        failed_at_ack.expect("relay acknowledgement must reach the failing transaction");
    assert_eq!(owed(&member), Some(original.clone()));
    assert!(!member.snapshot().reopen_required);
    let copies = || {
        script
            .lock()
            .unwrap()
            .publications
            .iter()
            .filter(|e| e.id == id)
            .map(|e| e.raw.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(copies(), vec![original.event_json.clone()]);
    member
        .ledger
        .connection()
        .execute_batch("DROP TRIGGER fail_payment_ack")
        .unwrap();
    for offset in 1..32 {
        let at = failed_at_ack + offset;
        clock.0.store(at, Ordering::SeqCst);
        member.drive_once(&wallet, &clock, at).unwrap();
        if owed(&member).is_none() {
            break;
        }
    }
    assert!(owed(&member).is_none());
    assert_eq!(
        copies(),
        vec![original.event_json.clone(), original.event_json]
    );
    assert_eq!(
        member.ledger.retained_artifacts(&review.txid()).unwrap(),
        artifacts
    );
    assert_eq!(
        member.ledger.exact_authorization(&txid).unwrap(),
        Some(authorization)
    );
    assert_eq!(
        member.ledger.motion(&txid).unwrap().unwrap().psbt,
        signed_psbt
    );
}

#[test]
fn member_maintenance_has_one_enqueue_barrier_no_idle_fsync_and_expiry_preserves_original_work() {
    use crate::socket::outbox::PublicationPurpose;
    let mut group = super::operating::OperatingGroup::new("maintenance-drive-barriers");
    // A previous build could leave its optional formation packet table in the
    // same database. Its rows must never reserve an operating wallet slot.
    let db = group.alice.ledger.connection();
    let obsolete: usize = db.query_row(
        "SELECT count(*) FROM sqlite_schema WHERE name IN ('formation_delivery_packet','formation_delivery_attempts')",
        [], |row| row.get(0),
    ).unwrap();
    assert_eq!(obsolete, 0);
    db.execute_batch(
        "CREATE TABLE formation_delivery_packet(id INTEGER PRIMARY KEY); INSERT INTO formation_delivery_packet VALUES(1);",
    ).unwrap();
    assert_eq!(group.alice.snapshot().maintenance.pending_generations, 0);
    let (base_wallet, psbt) = super::recovery::payment(&group.alice);
    let coin = base_wallet.0.unwrap();
    let wallet = Wallet(BTreeMap::from([(coin.outpoint, coin)]));
    let clock = TestClock(Arc::new(AtomicU64::new(NOW + 1)));
    let script = Arc::new(Mutex::new(Script::default()));
    attach(&mut group.alice, &clock, &script);
    let review = group
        .alice
        .review_payment(&wallet, &psbt.serialize(), "scheduled original")
        .unwrap();
    let txid = review.txid();
    let signed = group
        .alice
        .commit_approval(&wallet, &Chain, &review, NOW + 1)
        .unwrap();
    let original_id = signed.event_id.unwrap();
    // Establish an ordinary lane and send the original, stopping before its
    // queued receipt is read. The original remains a real owed obligation.
    for _ in 0..8 {
        drive(&mut group.alice, &wallet, &clock, NOW + 2);
        if script
            .lock()
            .unwrap()
            .publications
            .iter()
            .any(|e| e.id == original_id)
        {
            break;
        }
    }
    assert!(group
        .alice
        .ledger
        .owed()
        .unwrap()
        .iter()
        .any(|row| row.event_id == original_id));
    let archived = group.alice.ledger.retained_artifacts(&txid).unwrap();
    assert_eq!(archived.len(), 1);
    let signing_log = std::fs::read(&group.alice_layout.log).unwrap();
    let barriers = group.alice.ledger.barriers();
    let before = barriers.count();
    let due = NOW + 122;
    clock.0.store(due, Ordering::SeqCst);
    group.alice.drive_maintenance(due).unwrap();
    assert_eq!(
        barriers.count(),
        before + 1,
        "enqueue and all credits must share one barrier"
    );
    let maintenance: Vec<_> = group
        .alice
        .ledger
        .owed()
        .unwrap()
        .into_iter()
        .filter(|r| {
            matches!(
                group.alice.ledger.publication_purpose(&r.event_id).unwrap(),
                PublicationPurpose::Maintenance { .. }
            )
        })
        .collect();
    assert_eq!(maintenance.len(), 1);
    let opened = crate::envelope::open::open_minted_wrap(
        &group.alice.stream,
        &group.alice.identity.wallet_id,
        &event::Minted {
            id: maintenance[0].event_id,
            event: maintenance[0].event_json.clone(),
        },
    )
    .unwrap();
    assert_eq!(opened.logical_id, archived[0].logical_id);
    assert_eq!(opened.seal_json, archived[0].seal_json);
    group.alice.drive_maintenance(due).unwrap();
    group.alice.drive_maintenance(due + 1).unwrap();
    assert_eq!(
        barriers.count(),
        before + 1,
        "idle and same-second service may not fsync or reserve again"
    );
    assert_eq!(
        std::fs::read(&group.alice_layout.log).unwrap(),
        signing_log,
        "maintenance created a signing intention"
    );
    let expires = due + crate::table::republication::LIFETIME;
    clock.0.store(expires, Ordering::SeqCst);
    group.alice.drive_maintenance(expires).unwrap();
    assert_eq!(
        barriers.count(),
        before + 2,
        "retirement must use one maintenance transaction"
    );
    let owed = group.alice.ledger.owed().unwrap();
    assert_eq!(owed.len(), 1);
    assert_eq!(owed[0].event_id, original_id);
    assert_eq!(
        owed[0].relay_ok_mask, 0,
        "expiry manufactured an original receipt"
    );
    assert_eq!(
        group.alice.ledger.retained_artifacts(&txid).unwrap(),
        archived
    );
    assert_eq!(std::fs::read(&group.alice_layout.log).unwrap(), signing_log);
    assert!(group.alice.ledger.has_signing_intent(&txid));
    assert_eq!(group.alice.snapshot().work.pending_publications, 1);
    assert_eq!(group.alice.snapshot().work.pending_maintenance, 0);
}

#[test]
fn member_due_fanout_accumulates_credit_ahead_of_retries_but_allows_first_delivery() {
    use crate::socket::outbox::{PublicationState, PublicationUpdate, Rejection};
    use crate::store::orderings::CommitBatch;
    use crate::table::republication::BYTE_SCALE;
    for first_attempt in [false, true] {
        let label = if first_attempt {
            "fanout-first-delivery"
        } else {
            "fanout-retry-fence"
        };
        let mut group = super::operating::OperatingGroup::new(label);
        let clock = TestClock(Arc::new(AtomicU64::new(NOW + 1)));
        let script = Arc::new(Mutex::new(Script::default()));
        attach(&mut group.alice, &clock, &script);
        let (wallet, payments) = payments(&group.alice);
        for psbt in payments.iter().take(2) {
            let review = group
                .alice
                .review_payment(&wallet, &psbt.serialize(), "fanout fence")
                .unwrap();
            group
                .alice
                .commit_approval(&wallet, &Chain, &review, NOW + 1)
                .unwrap();
        }
        for _ in 0..6 {
            drive(&mut group.alice, &wallet, &clock, NOW + 2);
        }
        let due = NOW + 122;
        clock.0.store(due, Ordering::SeqCst);
        group.alice.drive_maintenance(due).unwrap();
        let pending = group.alice.snapshot().maintenance.receipts[0].event_id;
        let next = due + 1;
        let state = PublicationState::Pending {
            not_before: next,
            failures: u32::from(!first_attempt),
            reason: (!first_attempt).then_some(Rejection::Transient),
        };
        // Deterministic pending-attempt/credit fixtures exercise the policy
        // decision without a long real outage. The bulk acceptance above does
        // not override schedules, token balances, or generation deadlines.
        group
            .alice
            .courier
            .apply_maintenance_gate(0, state)
            .unwrap();
        let updates = [PublicationUpdate {
            event_id: pending,
            relay: 0,
            state,
        }];
        group
            .alice
            .ledger
            .commit_inbound(CommitBatch {
                updates: &updates,
                ..Default::default()
            })
            .unwrap();
        group
            .alice
            .ledger
            .connection()
            .execute(
                "UPDATE maintenance_meta SET credit_at=?1,byte_credit=?2 WHERE singleton=1",
                rusqlite::params![next, 20_000u64 * BYTE_SCALE],
            )
            .unwrap();
        clock.0.store(next, Ordering::SeqCst);
        let before = group.alice.ledger.barriers().count();
        let view = group.alice.ledger.maintenance_view(next).unwrap();
        assert!(
            view.artifact.is_some(),
            "second retained artifact must be due"
        );
        let candidates = group.alice.courier.maintenance_candidates(next);
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].first_attempt, first_attempt);
        assert!(candidates[0].usable);
        let encoded = candidates[0].encoded_bytes as u64;
        assert!(encoded < 20_000);
        let wake = group
            .alice
            .maintenance_status(next)
            .unwrap()
            .next_action_at
            .unwrap();
        if first_attempt {
            assert_eq!(wake, next);
        } else {
            assert!(
                wake > next,
                "blocked refill must not suggest immediate service"
            );
        }
        group.alice.drive_maintenance(next).unwrap();
        assert_eq!(
            group.alice.snapshot().maintenance.generated,
            1,
            "insufficient initial fanout credits minted a generation"
        );
        assert_eq!(
            group.alice.ledger.barriers().count(),
            before + u64::from(first_attempt)
        );
        let after = group
            .alice
            .ledger
            .maintenance_view(next)
            .unwrap()
            .credits
            .bytes;
        assert_eq!(
            after,
            (20_000 - u64::from(first_attempt) * encoded) * BYTE_SCALE
        );
        assert_eq!(group.alice.courier.maintenance_candidates(next).is_empty(),first_attempt,
            "a withheld retry must stay ungranted; a paid first delivery must have exactly one permit");
    }
}
