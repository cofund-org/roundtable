//! A formed Post-quantum table proposes, approves, signs, exchanges signatures, finalizes and
//! broadcasts, with the SHRINCS state exchange failing closed (`docs/post-quantum-multisig.md`
//! §4). Seats form in-process; messages travel as real wraps through the table pump.
use super::*;
use crate::addressing::TableStream;
use crate::socket::courier::Progress;
use crate::socket::event::{admit, Window};
use crate::table::member::p2mr_spend::{MAX_OPEN_PROPOSALS_PER_MEMBER, PROPOSAL_LIFETIME_SECONDS};
use crate::table::negotiation::test_support as fixture;
use crate::table::nonce_marker::{install_for_this_thread, MemoryMarker};
use crate::table::p2mr_relays::CheckpointSlot;
use crate::table::p2mr_state::{
    checkpoint_address, CheckpointRelays, Fallback, Held, MemoryRelays, ProposalState,
};
use crate::table::p2mr_wire::Signatures;
use crate::table::pump::{absorb, Absorbing, Turn};
use crate::table::seams::{BroadcastOutcome, ChainSnapshot, ChainView, ResolvedInput, WalletView};
use crate::wallet_signer::p2mr::P2mrCustody as _;
use bitcoin::absolute::LockTime;
use bitcoin::hashes::Hash as _;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, Sequence, Transaction, TxIn, TxOut, Txid};
use roundtable_p2mr::signing::{
    signature_position, STATEFUL_SIGNATURE_SIZE, STATELESS_SIGNATURE_SIZE,
};
use roundtable_p2mr::{weight, Checkpoint, Coordinates, Counter, DeviceId, Keychain, P2mrKey};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

/// The table's coins, as every member's wallet resolves them.
#[derive(Default, Clone)]
struct Coins(BTreeMap<OutPoint, TxOut>);

impl WalletView for Coins {
    fn resolve(&self, outpoint: &OutPoint) -> Option<ResolvedInput> {
        self.0.get(outpoint).map(|txout| ResolvedInput {
            outpoint: *outpoint,
            txout: txout.clone(),
            keychain: roundtable_core::spend_verification::script::Keychain::External,
            derivation_index: 0,
        })
    }
}

/// A fresh chain where every coin is confirmed and unspent, which keeps what it is sent and
/// confirms what it is told to.
#[derive(Default)]
struct Chain {
    sent: Mutex<Vec<Transaction>>,
    confirmed: Mutex<std::collections::BTreeSet<Txid>>,
    /// The live minimum fee rate, if not the default relay minimum (1 sat/vB).
    minimum: Option<u64>,
}

impl ChainView for Chain {
    fn observe(&self, txid: &Txid) -> ChainSnapshot {
        ChainSnapshot {
            tip_height: 200,
            confirmations: u32::from(self.confirmed.lock().unwrap().contains(txid)),
            spender: None,
            spender_confirmations: None,
            is_fresh: true,
        }
    }
    fn inputs_actionable(&self, _: &[OutPoint]) -> bool {
        true
    }
    fn broadcast(&self, transaction: &Transaction) -> BroadcastOutcome {
        self.sent.lock().unwrap().push(transaction.clone());
        BroadcastOutcome::Accepted
    }
    fn minimum_fee_rate_sat_per_kvb(&self) -> u64 {
        self.minimum.unwrap_or(1_000)
    }
    fn transaction(&self, txid: &Txid) -> Option<Transaction> {
        self.sent
            .lock()
            .unwrap()
            .iter()
            .find(|tx| tx.compute_txid() == *txid)
            .cloned()
    }
}

struct Table {
    seats: Vec<Member>,
    coins: Coins,
    chain: Chain,
    at: u64,
}

fn receive(lane: u8, position: u32) -> Coordinates {
    Coordinates {
        keychain: Keychain::Receive,
        lane,
        position,
    }
}

fn change(lane: u8, position: u32) -> Coordinates {
    Coordinates {
        keychain: Keychain::Change,
        lane,
        position,
    }
}

/// A formed 2-of-3 table, funded with `coins` confirmed coins at lane 0's receive address.
fn formed(coins: u8) -> Table {
    let mut formation =
        fixture::TestFormation::with_p2mr(2, (0..3).map(fixture::p2mr_custody).collect());
    formation.form();
    let at = formation.at;
    let mut seats = vec![formation.founder];
    seats.extend(formation.joiners);
    let address = seats[0]
        .p2mr_table()
        .unwrap()
        .address(receive(0, 0))
        .unwrap();
    let mut funded = Coins::default();
    for i in 0..coins {
        funded.0.insert(
            OutPoint::new(Txid::from_byte_array([0xa0 + i; 32]), u32::from(i)),
            TxOut {
                value: Amount::from_sat(100_000),
                script_pubkey: address.script_pubkey(),
            },
        );
    }
    Table {
        seats,
        coins: funded,
        chain: Chain::default(),
        at,
    }
}

/// A payment by `proposer` of one coin: `amount` to a P2MR recipient and the rest, less a
/// 10,000 sat fee, to change in the proposer's change lane.
fn request(table: &Table, proposer: u8, coin: usize, amount: u64) -> P2mrPaymentRequest {
    let (outpoint, prevout) = table.coins.0.iter().nth(coin).unwrap();
    let p2mr = table.seats[0].p2mr_table().unwrap();
    let recipient = p2mr.address(receive(2, 7)).unwrap().script_pubkey();
    let change_script = p2mr.address(change(proposer, 0)).unwrap().script_pubkey();
    P2mrPaymentRequest {
        transaction: Transaction {
            version: Version::TWO,
            lock_time: LockTime::from_height(200).unwrap(),
            input: vec![TxIn {
                previous_output: *outpoint,
                sequence: Sequence(0xffff_fffd),
                ..TxIn::default()
            }],
            output: vec![
                TxOut {
                    value: Amount::from_sat(amount),
                    script_pubkey: recipient,
                },
                TxOut {
                    value: prevout.value - Amount::from_sat(amount + 10_000),
                    script_pubkey: change_script,
                },
            ],
        },
        inputs: vec![receive(0, 0)],
        change: vec![(1, change(proposer, 0))],
    }
}

/// Deliver `events` published by `from` to the member `to`, through the table pump.
fn deliver(table: &mut Table, from: usize, to: usize, events: &[Vec<u8>]) -> Turn {
    let now = table.at;
    let publisher = table.seats[from].publisher.public();
    let member = &mut table.seats[to];
    member.ensure_p2mr_store().unwrap();
    let mut addressing = TableStream::participants(publisher, member.publisher_roster()).unwrap();
    // As the table's courier: state checkpoints share the stream under a `c` tag.
    addressing.enable_tally_index();
    let admitted = events
        .iter()
        .map(|event| {
            admit(
                event,
                &addressing,
                Window {
                    table_created: member.identity.table_created,
                    backdate_margin: 7_200,
                    now,
                },
            )
            .unwrap()
        })
        .collect();
    let roster: Vec<_> = member
        .joins
        .iter()
        .map(|(slot, (author, _))| (*slot, *author))
        .collect();
    let configuration = member.negotiated_configuration();
    absorb(
        &mut member.ledger,
        &Absorbing {
            negotiated: configuration.as_ref(),
            relay_list_hash: None,
            relay_count: 0,
            stream: &member.stream,
            wallet_id: &member.identity.wallet_id,
            plane: Plane::Table,
            policy: member.operating_policy.as_ref(),
            wallet: &table.coins,
            roster: &roster,
            p2mr: member.p2mr.store_ref(),
            context: Some(&member.context),
            my_slot: Some(member.identity.my_slot),
            own_account: None,
        },
        Progress {
            observed_at: now,
            admitted,
            ..Progress::default()
        },
    )
    .unwrap()
}

/// Every wrap `from` sent for `txid` not yet in `skip`, delivered to every other seat.
fn deliver_all(table: &mut Table, from: usize, txid: &Txid, skip: usize) -> usize {
    let events: Vec<Vec<u8>> = table.seats[from]
        .p2mr_wraps(txid)
        .unwrap()
        .into_iter()
        .skip(skip)
        .map(|(_, event)| event)
        .collect();
    for to in 0..table.seats.len() {
        if to != from {
            deliver(table, from, to, &events);
        }
    }
    events.len()
}

fn approve(table: &mut Table, seat: usize, txid: &Txid) -> P2mrApproval {
    let Table {
        seats,
        coins,
        chain,
        at,
        ..
    } = table;
    seats[seat].p2mr_approve(coins, chain, txid, *at).unwrap()
}

/// This seat's device id and setup id, as its formation snapshot holds them.
fn signing_identity(member: &Member) -> ([u8; 32], [u8; 20]) {
    let (_, setup, binding, _) = member
        .negotiation
        .as_ref()
        .unwrap()
        .participant
        .p2mr_signing()
        .unwrap()
        .unwrap();
    let crate::table::negotiation::KeyBinding::P2mr { device, .. } = binding else {
        panic!("a P2MR binding");
    };
    (setup, device)
}

fn marker() -> MemoryMarker {
    let marker = MemoryMarker::default();
    install_for_this_thread(Arc::new(marker.clone()));
    marker
}

#[test]
fn a_two_of_three_table_pays_with_one_stateful_and_one_stateless_signer() {
    let _marker = marker();
    let mut table = formed(2);
    // Seat 0 reaches every relay; seat 1's second relay never answers.
    let relays = Arc::new(MemoryRelays::new(2));
    table.seats[0].set_p2mr_checkpoint_relays(Some(relays.clone()));
    let partial = Arc::new(MemoryRelays::new(2));
    partial.set_down(1, true);
    table.seats[1].set_p2mr_checkpoint_relays(Some(partial));

    // Seat 1 proposes; every other seat admits the stamped proposal through the pump.
    let paid = request(&table, 1, 0, 40_000);
    let txid = {
        let Table {
            seats,
            coins,
            chain,
            at,
            ..
        } = &mut table;
        seats[1]
            .p2mr_propose(coins, chain, &paid, "rent", *at)
            .unwrap()
    };
    assert_eq!(table.seats[1].p2mr_wraps(&txid).unwrap().len(), 1);
    deliver_all(&mut table, 1, &txid, 0);
    for seat in [0, 2] {
        assert_eq!(table.seats[seat].p2mr_proposals().unwrap(), vec![txid]);
        let review = {
            let Table { seats, coins, .. } = &mut table;
            seats[seat].p2mr_review(coins, &txid).unwrap()
        };
        assert_eq!(review.transaction().compute_txid(), txid);
    }

    // Seat 0 signs statefully at its first position; seat 1 signs statelessly.
    let first = approve(&mut table, 0, &txid);
    assert_eq!(first.positions, vec![Some(0)]);
    assert_eq!(first.fallback, None);
    assert_eq!(first.signatures[0].len(), STATEFUL_SIGNATURE_SIZE);
    assert_eq!(signature_position(&first.signatures[0]), Some(0));
    // Every relay holds the checkpoint that burned the position.
    let (setup, device) = signing_identity(&table.seats[0]);
    let address = checkpoint_address(&setup, 0, &device);
    for relay in 0..2 {
        let held = relays.held(relay, &address);
        assert_eq!(held.len(), 1);
        let checkpoint = fixture::p2mr_custody(0)
            .open_checkpoint(setup, 0, device, &held[0])
            .unwrap();
        assert_eq!(
            checkpoint.entries,
            vec![(DeviceId(device), Counter::Issued(1))]
        );
    }
    let second = approve(&mut table, 1, &txid);
    assert_eq!(second.positions, vec![None]);
    assert_eq!(second.fallback, Some(Fallback::Relay));
    assert_eq!(second.signatures[0].len(), STATELESS_SIGNATURE_SIZE);

    // Each seat's signatures reach the others, verified before they are kept.
    deliver_all(&mut table, 0, &txid, 0);
    deliver_all(&mut table, 1, &txid, 1);
    for seat in 0..3 {
        let held = table.seats[seat].p2mr_signatures(&txid).unwrap();
        assert_eq!(
            held,
            vec![
                (0, 0, first.signatures[0].clone()),
                (0, 1, second.signatures[0].clone())
            ],
            "seat {seat}"
        );
    }

    // A seat that signed nothing finalizes with the predicted weight and broadcasts.
    let finalized = {
        let Table { seats, coins, .. } = &mut table;
        seats[2].p2mr_finalize(coins, &txid).unwrap().unwrap()
    };
    let predicted = weight::transaction_weight(
        &[weight::input_weight(
            3,
            &[STATEFUL_SIGNATURE_SIZE, STATELESS_SIGNATURE_SIZE],
        )],
        2,
    );
    assert_eq!(finalized.weight().to_wu(), predicted);
    assert_eq!(finalized.compute_txid(), txid);
    let sent = {
        let Table {
            seats,
            coins,
            chain,
            ..
        } = &mut table;
        seats[2].p2mr_broadcast(coins, chain, &txid).unwrap()
    };
    assert_eq!(sent.sent, crate::motion::broadcast::Sent::Accepted);
    assert_eq!(sent.transaction, finalized);
    assert_eq!(sent.weight_wu, predicted);
    assert_eq!(sent.fee_sat, 10_000);
    assert_eq!(table.chain.sent.lock().unwrap().len(), 1);

    // A retry of the same approval returns the same bytes and sends nothing new.
    let wraps = table.seats[0].p2mr_wraps(&txid).unwrap().len();
    let again = approve(&mut table, 0, &txid);
    assert_eq!(again.signatures, first.signatures);
    assert_eq!(again.positions, vec![Some(0)]);
    assert_eq!(table.seats[0].p2mr_wraps(&txid).unwrap().len(), wraps);
    // Lost before it was stored, the signature is made again at its reserved position, with
    // the same bytes.
    table.seats[0]
        .p2mr
        .store_ref()
        .unwrap()
        .forget_signatures(&txid, 0)
        .unwrap();
    let remade = approve(&mut table, 0, &txid);
    assert_eq!(remade.positions, vec![Some(0)]);
    assert_eq!(remade.signatures, first.signatures);

    // Another payment never reuses a position.
    let next = request(&table, 1, 1, 30_000);
    let other = {
        let Table {
            seats,
            coins,
            chain,
            at,
            ..
        } = &mut table;
        seats[1].p2mr_propose(coins, chain, &next, "", *at).unwrap()
    };
    deliver_all(&mut table, 1, &other, 0);
    let later = approve(&mut table, 0, &other);
    assert_eq!(later.positions, vec![Some(1)]);
    assert_eq!(signature_position(&later.signatures[0]), Some(1));
    let reserved = table.seats[0]
        .p2mr
        .store_ref()
        .unwrap()
        .reservations(&device)
        .unwrap();
    assert_eq!(
        reserved,
        vec![(0, txid, 0), (1, other, 0)],
        "one position per message"
    );
}

#[test]
fn a_peer_signature_that_does_not_verify_is_refused() {
    let _marker = marker();
    let mut table = formed(1);
    table.seats[1].set_p2mr_checkpoint_relays(None);
    let paid = request(&table, 1, 0, 40_000);
    let txid = {
        let Table {
            seats,
            coins,
            chain,
            at,
            ..
        } = &mut table;
        seats[1].p2mr_propose(coins, chain, &paid, "", *at).unwrap()
    };
    deliver_all(&mut table, 1, &txid, 0);
    // Without relays seat 1 signs statelessly, and says why.
    let honest = approve(&mut table, 1, &txid);
    assert_eq!(honest.fallback, Some(Fallback::NoRelays));
    let wallet_id = table.seats[2].identity.wallet_id;
    let now = table.at;
    let forged = |seat: u8, signature: Vec<u8>| -> Vec<Vec<u8>> {
        Signatures {
            seat,
            signatures: vec![signature],
        }
        .fragments()
        .unwrap()
    };
    let mut events = Vec::new();
    for fragment in [
        // Garbage in seat 2's name.
        forged(2, vec![1; STATEFUL_SIGNATURE_SIZE]),
        // Seat 1's valid signature, relabelled as seat 2's: it does not verify under seat 2's key.
        forged(2, honest.signatures[0].clone()),
        // Seat 2 speaking for seat 1.
        forged(1, honest.signatures[0].clone()),
    ]
    .into_iter()
    .flatten()
    {
        let payload = Payload::P2mrSignatures {
            wallet_id,
            unsigned_txid: txid,
            fragment,
        };
        events.push(table.seats[2].mint(&payload, now).unwrap().event);
    }
    let turn = deliver(&mut table, 2, 0, &events);
    assert_eq!(turn.refused.p2mr, 3);
    assert_eq!(turn.p2mr_arrivals, 0);
    assert!(table.seats[0].p2mr_signatures(&txid).unwrap().is_empty());
    // The genuine signatures are kept.
    let genuine = table.seats[1]
        .p2mr_wraps(&txid)
        .unwrap()
        .into_iter()
        .skip(1)
        .map(|(_, event)| event)
        .collect::<Vec<_>>();
    let turn = deliver(&mut table, 1, 0, &genuine);
    assert_eq!(turn.p2mr_arrivals, 1);
    assert_eq!(
        table.seats[0].p2mr_signatures(&txid).unwrap(),
        vec![(0, 1, honest.signatures[0].clone())]
    );
    // One signature is not enough to finalize a 2-of-3 spend.
    let Table { seats, coins, .. } = &mut table;
    assert_eq!(seats[0].p2mr_finalize(coins, &txid).unwrap(), None);
}

#[test]
fn a_checkpoint_not_on_the_journaled_chain_forces_stateless_signing_for_good() {
    let marker = marker();
    let mut table = formed(2);
    let relays = Arc::new(MemoryRelays::new(2));
    table.seats[0].set_p2mr_checkpoint_relays(Some(relays.clone()));
    let paid = request(&table, 1, 0, 40_000);
    let txid = {
        let Table {
            seats,
            coins,
            chain,
            at,
            ..
        } = &mut table;
        seats[1].p2mr_propose(coins, chain, &paid, "", *at).unwrap()
    };
    deliver_all(&mut table, 1, &txid, 0);
    assert_eq!(approve(&mut table, 0, &txid).positions, vec![Some(0)]);

    // Another installation with this device id's state wrote a checkpoint ahead of the
    // journal: a clone, or a rolled-back table folder.
    let (setup, device) = signing_identity(&table.seats[0]);
    let ahead = Checkpoint {
        installation_nonce: [9; 16],
        sequence: 2,
        predecessor: [0; 32],
        entries: vec![(DeviceId(device), Counter::Issued(5))],
    };
    let sealed = fixture::p2mr_custody(0)
        .seal_checkpoint(setup, 0, device, &ahead, [3; 12])
        .unwrap();
    relays.insert(
        1,
        checkpoint_address(&setup, 0, &device),
        sealed,
        table.at + 100,
    );

    let next = request(&table, 1, 1, 30_000);
    let other = {
        let Table {
            seats,
            coins,
            chain,
            at,
            ..
        } = &mut table;
        seats[1].p2mr_propose(coins, chain, &next, "", *at).unwrap()
    };
    deliver_all(&mut table, 1, &other, 0);
    let after = approve(&mut table, 0, &other);
    assert_eq!(after.positions, vec![None]);
    assert_eq!(after.fallback, Some(Fallback::Rollback));
    assert_eq!(after.signatures[0].len(), STATELESS_SIGNATURE_SIZE);
    let store = table.seats[0].p2mr.store_ref().unwrap();
    assert!(store.rolled_back(&device).unwrap());
    // No position was reserved after the rollback was seen, and the marker did not move.
    assert_eq!(store.reservations(&device).unwrap().len(), 1);
    let key = roundtable_core::runtime::nonce_allocation::p2mr_state_key(
        table.seats[0].ledger.history_identity(),
        &device,
    );
    assert_eq!(marker.get(key), Some(1));
    // Even with the relays clean again, the key never signs statefully.
    let clean = Arc::new(MemoryRelays::new(1));
    table.seats[0].set_p2mr_checkpoint_relays(Some(clean.clone() as Arc<dyn CheckpointRelays>));
    let Table { seats, .. } = &mut table;
    seats[0]
        .p2mr
        .store_ref()
        .unwrap()
        .forget_signatures(&other, 0)
        .unwrap();
    let retried = approve(&mut table, 0, &other);
    assert_eq!(retried.positions, vec![None]);
    assert_eq!(retried.fallback, Some(Fallback::Rollback));
}

#[test]
fn a_marker_ahead_of_the_journal_forces_stateless_signing() {
    let marker = marker();
    let mut table = formed(1);
    let relays = Arc::new(MemoryRelays::new(1));
    table.seats[0].set_p2mr_checkpoint_relays(Some(relays));
    // The table's folder was restored from before positions the marker already counts.
    let (_, device) = signing_identity(&table.seats[0]);
    let key = roundtable_core::runtime::nonce_allocation::p2mr_state_key(
        table.seats[0].ledger.history_identity(),
        &device,
    );
    marker.set(key, Some(4));
    let paid = request(&table, 1, 0, 40_000);
    let txid = {
        let Table {
            seats,
            coins,
            chain,
            at,
            ..
        } = &mut table;
        seats[1].p2mr_propose(coins, chain, &paid, "", *at).unwrap()
    };
    deliver_all(&mut table, 1, &txid, 0);
    let approval = approve(&mut table, 0, &txid);
    assert_eq!(approval.positions, vec![None]);
    assert_eq!(approval.fallback, Some(Fallback::Rollback));
    assert_eq!(marker.get(key), Some(4));
}

/// A clock fixed at one time.
struct At(u64);

impl crate::socket::seams::Clock for At {
    fn now_unix(&self) -> u64 {
        self.0
    }
}

/// Every seat reaches one in-process relay bus through its own runtime, as it reaches the
/// table's relays in the product: its courier and its checkpoint exchanges alike.
fn on_bus(table: &mut Table) -> Arc<Mutex<fixture::Bus>> {
    let bus = Arc::new(Mutex::new(fixture::Bus::default()));
    let now = Arc::new(std::sync::atomic::AtomicU64::new(table.at));
    for seat in &mut table.seats {
        seat.runtime = fixture::runtime(bus.clone(), now.clone());
    }
    bus
}

/// One real drive turn for every seat, in seat order.
fn drive(table: &mut Table) {
    let Table {
        seats, coins, at, ..
    } = table;
    for seat in seats.iter_mut() {
        seat.drive_once(coins, &At(*at), *at).unwrap();
    }
}

fn propose(table: &mut Table, proposer: usize, paid: &P2mrPaymentRequest) -> Txid {
    let Table {
        seats,
        coins,
        chain,
        at,
        ..
    } = table;
    seats[proposer]
        .p2mr_propose(coins, chain, paid, "", *at)
        .unwrap()
}

#[test]
fn a_two_of_three_table_pays_in_real_turns_with_stateful_signatures_over_its_relays() {
    let _marker = marker();
    let mut table = formed(1);
    let bus = on_bus(&mut table);

    // Seat 1 proposes; the table's courier carries the proposal to every seat.
    let paid = request(&table, 1, 0, 40_000);
    let txid = propose(&mut table, 1, &paid);
    // Turns are bounded by time as well as work, so a loaded machine may need more of them.
    for _ in 0..60 {
        drive(&mut table);
        if [0, 2]
            .iter()
            .all(|seat| table.seats[*seat].p2mr_proposals().unwrap() == vec![txid])
        {
            break;
        }
    }
    for seat in [0, 2] {
        assert_eq!(table.seats[seat].p2mr_proposals().unwrap(), vec![txid]);
    }

    // Seats 0 and 1 approve. Consent is journaled; signing runs in later turns, through the
    // state exchange on the table's own relays.
    for seat in [0, 1] {
        let approval = approve(&mut table, seat, &txid);
        assert!(approval.pending, "seat {seat}");
        assert!(approval.signatures.is_empty());
        assert!(table.seats[seat].p2mr_signing_pending(&txid).unwrap());
    }
    for _ in 0..60 {
        drive(&mut table);
        if (0..3).all(|seat| table.seats[seat].p2mr_signatures(&txid).unwrap().len() == 2) {
            break;
        }
    }
    let held = table.seats[2].p2mr_signatures(&txid).unwrap();
    assert_eq!(
        held.iter().map(|(_, seat, _)| *seat).collect::<Vec<_>>(),
        [0, 1]
    );
    for (_, _, signature) in &held {
        // Both stateful, each at its key's first position.
        assert_eq!(signature.len(), STATEFUL_SIGNATURE_SIZE);
        assert_eq!(signature_position(signature), Some(0));
    }
    assert!(!table.seats[0].p2mr_signing_pending(&txid).unwrap());

    // Each signer's checkpoint is on the relay at its slot: one ordinary table event under the
    // slot's `c` tag, as Tally's exchange leaves its own, read back as the newest.
    for seat in [0u8, 1] {
        let member = &table.seats[usize::from(seat)];
        let (setup, device) = signing_identity(member);
        let address = checkpoint_address(&setup, seat, &device);
        let tag = crate::socket::event::lower_hex(&address);
        let events: Vec<_> = bus
            .lock()
            .unwrap()
            .events()
            .into_iter()
            .filter(|event| event["tags"][0][1] == tag.as_str())
            .collect();
        assert_eq!(events.len(), 1, "seat {seat}");
        assert_eq!(events[0]["kind"], crate::ROUNDTABLE_KIND);
        assert_eq!(events[0]["tags"], serde_json::json!([["c", tag]]));
        let slot = CheckpointSlot::new(
            member.stream.clone(),
            member.identity.wallet_id,
            member.seal.public(),
            member.publisher.public(),
            address,
        );
        let held = slot
            .open(
                &serde_json::to_vec(&events[0]).unwrap(),
                Window {
                    table_created: member.identity.table_created,
                    backdate_margin: 7_200,
                    now: table.at,
                },
            )
            .unwrap();
        let checkpoint = fixture::p2mr_custody(usize::from(seat))
            .open_checkpoint(setup, seat, device, &held.sealed)
            .unwrap();
        assert_eq!(checkpoint.sequence, 1);
        assert_eq!(
            checkpoint.entries,
            vec![(DeviceId(device), Counter::Issued(1))]
        );
        assert_eq!(events[0]["created_at"], table.at);
    }

    // Seat 2, which signed nothing, finalizes and broadcasts.
    let predicted = weight::transaction_weight(
        &[weight::input_weight(
            3,
            &[STATEFUL_SIGNATURE_SIZE, STATEFUL_SIGNATURE_SIZE],
        )],
        2,
    );
    let sent = {
        let Table {
            seats,
            coins,
            chain,
            ..
        } = &mut table;
        seats[2].p2mr_broadcast(coins, chain, &txid).unwrap()
    };
    assert_eq!(sent.sent, crate::motion::broadcast::Sent::Accepted);
    assert_eq!(sent.weight_wu, predicted);

    // Once confirmed, the payment is settled in every seat's listing.
    table.chain.confirmed.lock().unwrap().insert(txid);
    for seat in 0..3 {
        let Table {
            seats, chain, at, ..
        } = &mut table;
        let statuses = seats[seat].p2mr_proposal_statuses(chain, *at).unwrap();
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, ProposalState::Settled);
        assert_eq!(statuses[0].signers, vec![0, 1]);
        assert_eq!(statuses[0].approved, seat != 2);
        assert_eq!(statuses[0].broadcast, seat == 2);
        assert!(!statuses[0].signing);
    }

    // Every wrap every relay took is owed no more, and is not handed out again.
    drive(&mut table);
    for seat in 0..3 {
        let owed = table.seats[seat].p2mr.store_ref().unwrap().owed().unwrap();
        assert!(owed.is_empty(), "seat {seat} still owes {}", owed.len());
    }
}

#[test]
fn a_checkpoint_on_the_tables_ordinary_subscription_is_neither_a_fault_nor_a_decode_error() {
    let mut table = formed(0);
    let (setup, device) = signing_identity(&table.seats[0]);
    let address = checkpoint_address(&setup, 0, &device);
    let checkpoint = Checkpoint {
        installation_nonce: [1; 16],
        sequence: 1,
        predecessor: [0; 32],
        entries: vec![(DeviceId(device), Counter::Issued(1))],
    };
    let held = Held {
        sealed: fixture::p2mr_custody(0)
            .seal_checkpoint(setup, 0, device, &checkpoint, [3; 12])
            .unwrap(),
        created_at: table.at,
    };
    let event = {
        let member = &mut table.seats[0];
        let slot = CheckpointSlot::new(
            member.stream.clone(),
            member.identity.wallet_id,
            member.seal.public(),
            member.publisher.public(),
            address,
        );
        slot.event(&member.publisher, &member.seal, &held, &mut member.runtime)
            .unwrap()
    };
    let now = table.at;
    let window = |member: &Member| Window {
        table_created: member.identity.table_created,
        backdate_margin: 7_200,
        now,
    };
    for seat in 0..3 {
        // Every seat's table courier admits it, so a page carrying it stays whole.
        let member = &table.seats[seat];
        assert!(admit(&event.event, member.courier.addressing(), window(member)).is_ok());
        // Its intake opens it and passes over it: nothing refused, nothing malformed, and
        // the event is seen, so the cursor moves past it.
        let turn = deliver(&mut table, 0, seat, &[event.event.clone()]);
        assert_eq!(
            turn.unopened,
            crate::table::pump::Unopened::default(),
            "seat {seat}"
        );
        assert_eq!(
            turn.refused,
            crate::table::pump::Refused::default(),
            "seat {seat}"
        );
        assert_eq!(turn.p2mr_arrivals, 0);
        let id = event.id;
        assert!(table.seats[seat].ledger.seen(&id).unwrap(), "seat {seat}");
        // Delivered again, it is history already seen.
        let again = deliver(&mut table, 0, seat, &[event.event.clone()]);
        assert_eq!(again.redelivered, 1);
    }
}

/// A payment by `proposer` of the coin at `outpoint`, held at `at`.
fn request_at(
    table: &Table,
    proposer: u8,
    outpoint: OutPoint,
    at: Coordinates,
    amount: u64,
) -> P2mrPaymentRequest {
    let prevout = table.coins.0[&outpoint].clone();
    let p2mr = table.seats[0].p2mr_table().unwrap();
    let recipient = p2mr.address(receive(2, 7)).unwrap().script_pubkey();
    let change_script = p2mr.address(change(proposer, 0)).unwrap().script_pubkey();
    P2mrPaymentRequest {
        transaction: Transaction {
            version: Version::TWO,
            lock_time: LockTime::from_height(200).unwrap(),
            input: vec![TxIn {
                previous_output: outpoint,
                sequence: Sequence(0xffff_fffd),
                ..TxIn::default()
            }],
            output: vec![
                TxOut {
                    value: Amount::from_sat(amount),
                    script_pubkey: recipient,
                },
                TxOut {
                    value: prevout.value - Amount::from_sat(amount + 10_000),
                    script_pubkey: change_script,
                },
            ],
        },
        inputs: vec![at],
        change: vec![(1, change(proposer, 0))],
    }
}

/// Every device-record wrap `from` sent, delivered to every other seat, whose tables then
/// take the records in, as a receive turn does.
fn deliver_records(table: &mut Table, from: usize) {
    deliver_all(table, from, &Txid::all_zeros(), 0);
    for seat in &mut table.seats {
        seat.p2mr_refresh_table().unwrap();
    }
}

#[test]
fn a_rolled_back_device_announces_a_new_key_and_signs_statefully_with_it() {
    use crate::table::p2mr_devices::NewDevice;
    let marker = marker();
    let mut table = formed(2);
    let relays = Arc::new(MemoryRelays::new(2));
    table.seats[0].set_p2mr_checkpoint_relays(Some(relays.clone()));
    // The table's folder was restored from before positions the marker already counts.
    let (setup, old_device) = signing_identity(&table.seats[0]);
    let history = table.seats[0].ledger.history_identity();
    marker.set(
        roundtable_core::runtime::nonce_allocation::p2mr_state_key(history, &old_device),
        Some(4),
    );
    let paid = request(&table, 1, 0, 40_000);
    let first = propose(&mut table, 1, &paid);
    deliver_all(&mut table, 1, &first, 0);
    let approval = approve(&mut table, 0, &first);
    assert_eq!(approval.fallback, Some(Fallback::Rollback));
    let status = table.seats[0].p2mr_device_status().unwrap();
    assert_eq!(status.record_wanted, Some(NewDevice::Rollback));
    assert!(status.sweep_wanted);

    // The next turn's upkeep draws a new device id, derives its key, and announces it.
    let at = table.at;
    table.seats[0].p2mr_maintain_devices(at).unwrap();
    let status = table.seats[0].p2mr_device_status().unwrap();
    assert_eq!(status.record_wanted, None);
    assert_eq!(status.accepted.len(), 1);
    let record = status.accepted[0].clone();
    assert_eq!((record.seat, record.epoch, record.own), (0, 1, true));
    assert_ne!(record.device, old_device);
    // Beyond every position in use: the shown receive address (lane 0, position 0) and the
    // first payment's change (lane 1, position 0).
    let starts = |receive, change| roundtable_p2mr::LaneStarts { receive, change };
    assert_eq!(
        record.starts,
        vec![starts(1, 0), starts(0, 1), starts(0, 0)]
    );
    assert!(!record.far_ahead);
    // The custody's second device id gets its second key.
    let custody = fixture::p2mr_custody(0);
    custody.keys(setup, old_device).unwrap();
    let new_key =
        P2mrKey::from_slice(&custody.keys(setup, record.device).unwrap().static_key).unwrap();

    // Every member accepts the record, and every member's table moves the receive address to
    // the new key's start, keeping the old address's script.
    deliver_records(&mut table, 0);
    let moved = table.seats[0]
        .p2mr_table()
        .unwrap()
        .address(receive(0, 1))
        .unwrap();
    for seat in 0..3 {
        let member = &table.seats[seat];
        let status = member.p2mr.store_ref().unwrap().device_status(setup);
        assert_eq!(status.unwrap().accepted.len(), 1, "seat {seat}");
        let p2mr = member.p2mr_table().unwrap();
        assert_eq!(p2mr.address(receive(0, 1)).unwrap(), moved);
        assert_eq!(p2mr.static_key(0, receive(0, 1)).unwrap(), new_key);
        assert_ne!(p2mr.static_key(0, receive(0, 0)).unwrap(), new_key);
        assert_eq!(
            member.snapshot().address,
            Some(moved.address(bitcoin::Network::Regtest.into()).to_string())
        );
    }

    // A coin at the new address: the new key signs statefully from its first position.
    let fresh = OutPoint::new(Txid::from_byte_array([0xb0; 32]), 0);
    table.coins.0.insert(
        fresh,
        TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: moved.script_pubkey(),
        },
    );
    let paid = request_at(&table, 1, fresh, receive(0, 1), 30_000);
    let second = propose(&mut table, 1, &paid);
    deliver_all(&mut table, 1, &second, 0);
    let signed = approve(&mut table, 0, &second);
    assert_eq!(signed.positions, vec![Some(0)]);
    assert_eq!(signed.fallback, None);
    assert_eq!(signed.signatures[0].len(), STATEFUL_SIGNATURE_SIZE);
    let sighash = {
        let Table { seats, coins, .. } = &mut table;
        seats[0]
            .p2mr_review(coins, &second)
            .unwrap()
            .sighash(0)
            .unwrap()
    };
    assert!(roundtable_p2mr::signing::verify(
        &new_key,
        &sighash,
        &signed.signatures[0]
    ));

    // A coin still at the old address is signed by the old key, statelessly.
    let old = *table.coins.0.keys().nth(1).unwrap();
    let paid = request_at(&table, 1, old, receive(0, 0), 20_000);
    let third = propose(&mut table, 1, &paid);
    deliver_all(&mut table, 1, &third, 0);
    let signed = approve(&mut table, 0, &third);
    assert_eq!(signed.positions, vec![None]);
    assert_eq!(signed.fallback, Some(Fallback::NotOwnDevice));
    assert_eq!(signed.signatures[0].len(), STATELESS_SIGNATURE_SIZE);

    // The sweep stays wanted until it is proposed.
    assert!(table.seats[0].p2mr_device_status().unwrap().sweep_wanted);
    table.seats[0].p2mr_clear_sweep_wanted().unwrap();
    assert!(!table.seats[0].p2mr_device_status().unwrap().sweep_wanted);
}

/// The signature hash of a held proposal's first input, as `seat` reviews it.
fn first_sighash(table: &mut Table, seat: usize, txid: &Txid) -> [u8; 32] {
    let Table { seats, coins, .. } = table;
    seats[seat]
        .p2mr_review(coins, txid)
        .unwrap()
        .sighash(0)
        .unwrap()
}

/// A confirmed coin of `value` at `at`, which every member's wallet resolves.
fn fund(table: &mut Table, tag: u8, at: Coordinates) -> OutPoint {
    let script = table.seats[1]
        .p2mr_table()
        .unwrap()
        .address(at)
        .unwrap()
        .script_pubkey();
    let outpoint = OutPoint::new(Txid::from_byte_array([tag; 32]), 0);
    table.coins.0.insert(
        outpoint,
        TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: script,
        },
    );
    outpoint
}

#[test]
fn a_restored_seat_signs_old_coins_statelessly_and_new_coins_statefully_with_a_new_key() {
    use crate::table::p2mr_devices::NewDevice;
    let _marker = marker();
    let mut table = formed(1);
    let (setup, formation_device) = signing_identity(&table.seats[0]);
    let formation_key = table.seats[1]
        .p2mr_table()
        .unwrap()
        .static_key(0, receive(0, 0))
        .unwrap();

    // Before it is lost, seat 0's installation announces a second key, from lane 0's receive
    // position 1; every member accepts it.
    let at = table.at;
    let first = table.seats[0]
        .p2mr_publish_device_record(NewDevice::Exhaustion, at)
        .unwrap();
    assert_eq!((first.seat, first.epoch), (0, 1));
    deliver_records(&mut table, 0);
    let second_key = table.seats[1]
        .p2mr_table()
        .unwrap()
        .static_key(0, receive(0, 1))
        .unwrap();
    assert_ne!(second_key, formation_key);
    let old_coin = *table.coins.0.keys().next().unwrap();
    let second_coin = fund(&mut table, 0xc1, receive(0, 1));

    // The recovery file: the public Agreement and every device record.
    let agreement = table.seats[1].public_agreement().unwrap().unwrap();
    let records = table.seats[1].p2mr_device_record_bytes().unwrap();
    assert_eq!(records.len(), 1);
    let address_before = table.seats[1].snapshot().address;

    // Seat 0's device is lost. Its words and the file restore it on a fresh installation.
    let custody = fixture::p2mr_custody(0).restored(&[formation_device, first.device]);
    let mut restored = fixture::restore_p2mr_seat(0, &agreement, custody, at);
    restored.p2mr_note_restored().unwrap();
    assert_eq!(restored.p2mr_import_records(&records).unwrap(), 1);
    // Its own seat's record from before the restore is its history: no alarm, not read-only.
    let status = restored.p2mr_device_status().unwrap();
    assert_eq!(
        status
            .accepted
            .iter()
            .map(|r| (r.seat, r.epoch, r.device))
            .collect::<Vec<_>>(),
        vec![(0, 1, first.device)]
    );
    assert!(status.compromised.is_empty());
    assert!(!status.read_only);
    assert_eq!(status.record_wanted, Some(NewDevice::Restore));
    // It rebuilt the same table as every other member: keys, addresses and receive address.
    for position in 0..3 {
        assert_eq!(
            restored.p2mr_table().unwrap().address(receive(0, position)),
            table.seats[1]
                .p2mr_table()
                .unwrap()
                .address(receive(0, position)),
        );
    }
    assert_eq!(restored.snapshot().address, address_before);
    table.seats[0] = restored;
    let relays = Arc::new(MemoryRelays::new(2));
    table.seats[0].set_p2mr_checkpoint_relays(Some(relays.clone()));

    // Before its new record, every key it holds signs statelessly, the newest included.
    let paid = request_at(&table, 1, second_coin, receive(0, 1), 30_000);
    let txid = propose(&mut table, 1, &paid);
    deliver_all(&mut table, 1, &txid, 0);
    let signed = approve(&mut table, 0, &txid);
    assert_eq!(signed.positions, vec![None]);
    assert_eq!(signed.fallback, Some(Fallback::NotOwnDevice));
    assert_eq!(signed.signatures[0].len(), STATELESS_SIGNATURE_SIZE);
    let sighash = first_sighash(&mut table, 0, &txid);
    assert!(roundtable_p2mr::signing::verify(
        &second_key,
        &sighash,
        &signed.signatures[0]
    ));
    // Its signatures reach the others, who verify and keep them.
    deliver_all(&mut table, 0, &txid, 0);
    assert!(table.seats[1]
        .p2mr_signatures(&txid)
        .unwrap()
        .iter()
        .any(|(_, seat, _)| *seat == 0));

    // No new record before the wallet has read the chain.
    let at = table.at;
    table.seats[0].p2mr_maintain_devices(at).unwrap();
    assert_eq!(
        table.seats[0].p2mr_device_status().unwrap().record_wanted,
        Some(NewDevice::Restore)
    );
    assert!(!table.seats[0].p2mr_signs_statefully().unwrap());
    // The chain read reports every position in use, here the coins' and a change output of
    // seat 2's lane; the new key starts beyond each, and beyond the shown receive address.
    table.seats[0]
        .p2mr_note_used_positions(&[receive(0, 0), receive(0, 1), change(2, 5)])
        .unwrap();
    table.seats[0].p2mr_maintain_devices(at).unwrap();
    let status = table.seats[0].p2mr_device_status().unwrap();
    assert_eq!(status.record_wanted, None);
    let record = status.accepted.last().unwrap().clone();
    assert_eq!((record.seat, record.epoch, record.own), (0, 2, true));
    assert!(![formation_device, first.device].contains(&record.device));
    assert_eq!(record.starts[0].receive, 2);
    assert_eq!(record.starts[2].change, 6);
    assert!(table.seats[0].p2mr_signs_statefully().unwrap());

    // Every other member accepts the new record, raises no alarm, and moves the receive
    // address to the new key's start.
    deliver_records(&mut table, 0);
    let moved = table.seats[0]
        .p2mr_table()
        .unwrap()
        .address(receive(0, 2))
        .unwrap();
    let new_key = table.seats[0]
        .p2mr_table()
        .unwrap()
        .static_key(0, receive(0, 2))
        .unwrap();
    assert!(![formation_key, second_key].contains(&new_key));
    for seat in 1..3 {
        let status = table.seats[seat].p2mr_device_status().unwrap();
        assert_eq!(status.accepted.len(), 2, "seat {seat}");
        assert!(status.compromised.is_empty(), "seat {seat}");
        let p2mr = table.seats[seat].p2mr_table().unwrap();
        assert_eq!(p2mr.static_key(0, receive(0, 2)).unwrap(), new_key);
        assert_eq!(
            table.seats[seat].snapshot().address,
            Some(moved.address(bitcoin::Network::Regtest.into()).to_string())
        );
    }

    // A coin from before the restore, at the formation key: signed statelessly.
    let paid = request_at(&table, 1, old_coin, receive(0, 0), 20_000);
    let txid = propose(&mut table, 1, &paid);
    deliver_all(&mut table, 1, &txid, 0);
    let signed = approve(&mut table, 0, &txid);
    assert_eq!(signed.positions, vec![None]);
    assert_eq!(signed.signatures[0].len(), STATELESS_SIGNATURE_SIZE);
    let sighash = first_sighash(&mut table, 0, &txid);
    assert!(roundtable_p2mr::signing::verify(
        &formation_key,
        &sighash,
        &signed.signatures[0]
    ));

    // A coin received at the new address: the new key signs statefully from position 0.
    let fresh = fund(&mut table, 0xc2, receive(0, 2));
    let paid = request_at(&table, 1, fresh, receive(0, 2), 30_000);
    let txid = propose(&mut table, 1, &paid);
    deliver_all(&mut table, 1, &txid, 0);
    let signed = approve(&mut table, 0, &txid);
    assert_eq!(signed.positions, vec![Some(0)]);
    assert_eq!(signed.fallback, None);
    assert_eq!(signed.signatures[0].len(), STATEFUL_SIGNATURE_SIZE);
    let sighash = first_sighash(&mut table, 0, &txid);
    assert!(roundtable_p2mr::signing::verify(
        &new_key,
        &sighash,
        &signed.signatures[0]
    ));
    // Its checkpoint is at the new device id's address on every relay.
    let address = checkpoint_address(&setup, 0, &record.device);
    for relay in 0..2 {
        assert_eq!(relays.held(relay, &address).len(), 1);
    }
    // The other members verify and keep the stateful signature too.
    deliver_all(&mut table, 0, &txid, 0);
    assert!(table.seats[2]
        .p2mr_signatures(&txid)
        .unwrap()
        .iter()
        .any(|(_, seat, sig)| *seat == 0 && sig.len() == STATEFUL_SIGNATURE_SIZE));
}

#[test]
fn device_records_wait_for_their_epoch_conflict_and_raise_the_compromised_words_alarm() {
    use crate::table::p2mr_devices::Compromise;
    use roundtable_p2mr::{DeviceRecord, LaneStarts};
    let _marker = marker();
    let mut table = formed(1);
    let (setup, _) = signing_identity(&table.seats[0]);
    // Records with well-formed keys no one can sign with: enough for the table's rules.
    let record = |seat: u8, epoch: u32, tag: u8, start: u32| DeviceRecord {
        setup_id: setup,
        seat,
        epoch,
        device: DeviceId([tag; 20]),
        static_key: P2mrKey::from_slice(&[[1u8].as_slice(), &[tag; 48]].concat()).unwrap(),
        starts: vec![
            LaneStarts {
                receive: start,
                change: 0,
            };
            3
        ],
    };
    let signed = |signer: usize, record: &DeviceRecord| {
        fixture::p2mr_custody(signer)
            .sign_device_record(setup, record)
            .unwrap()
    };
    // Seat 1 carries records to seat 0.
    let carry = |table: &mut Table, records: Vec<Vec<u8>>| -> Turn {
        let wallet_id = table.seats[1].identity.wallet_id;
        let now = table.at;
        let events = records
            .into_iter()
            .map(|record| {
                let payload = Payload::P2mrDeviceRecord { wallet_id, record };
                table.seats[1].mint(&payload, now).unwrap().event
            })
            .collect::<Vec<_>>();
        let turn = deliver(table, 1, 0, &events);
        table.seats[0].p2mr_refresh_table().unwrap();
        turn
    };

    // Seat 2's epoch 2 arrives before its epoch 1: it waits, then both are accepted.
    let one = record(2, 1, 0x21, 100);
    let two = record(2, 2, 0x22, 100);
    let turn = carry(&mut table, vec![signed(2, &two)]);
    assert_eq!((turn.p2mr_arrivals, turn.refused.p2mr), (0, 0));
    let turn = carry(&mut table, vec![signed(2, &one)]);
    assert_eq!(turn.p2mr_arrivals, 1);
    let status = table.seats[0].p2mr_device_status().unwrap();
    assert_eq!(
        status
            .accepted
            .iter()
            .map(|r| (r.seat, r.epoch, r.own))
            .collect::<Vec<_>>(),
        [(2, 1, false), (2, 2, false)]
    );
    // Far beyond any position in use: a warning, not a rejection.
    assert!(status.accepted.iter().all(|r| r.far_ahead));
    assert!(status.compromised.is_empty());
    // Seat 2's newest key is used from lane 0's receive position 100, where the address now is.
    let p2mr = table.seats[0].p2mr_table().unwrap();
    assert_eq!(p2mr.static_key(2, receive(0, 100)).unwrap(), two.static_key);
    assert_ne!(p2mr.static_key(2, receive(0, 99)).unwrap(), two.static_key);

    // A record signed by another seat's identity key, or for an epoch that skips one, is
    // refused or waits; neither is accepted.
    let turn = carry(
        &mut table,
        vec![
            signed(1, &record(2, 3, 0x25, 100)),
            signed(2, &record(2, 4, 0x26, 100)),
        ],
    );
    assert_eq!((turn.p2mr_arrivals, turn.refused.p2mr), (0, 1));

    // A second, different record for seat 2's epoch 1: both are kept, and seat 2's words may
    // be compromised.
    let turn = carry(&mut table, vec![signed(2, &record(2, 1, 0x23, 100))]);
    assert_eq!(turn.p2mr_arrivals, 1);
    let status = table.seats[0].p2mr_device_status().unwrap();
    assert_eq!(status.conflicts, vec![(2, 1)]);
    assert_eq!(
        status.compromised,
        vec![(2, Compromise::ConflictingRecords)]
    );
    assert!(!status.read_only);

    // A record for seat 0's own seat that this installation did not write: seat 0's words may
    // be compromised, and this installation becomes read-only for the table.
    let turn = carry(&mut table, vec![signed(0, &record(0, 1, 0x24, 0))]);
    assert_eq!(turn.p2mr_arrivals, 1);
    let status = table.seats[0].p2mr_device_status().unwrap();
    assert_eq!(
        status.compromised,
        vec![
            (0, Compromise::ForeignRecord),
            (2, Compromise::ConflictingRecords)
        ]
    );
    assert!(status.read_only);
    // It no longer signs or announces keys for this table.
    let txid = Txid::all_zeros();
    let Table {
        seats,
        coins,
        chain,
        at,
        ..
    } = &mut table;
    assert!(matches!(
        seats[0].p2mr_approve(coins, chain, &txid, *at),
        Err(SpendError::Signing)
    ));
    assert!(matches!(
        seats[0].p2mr_publish_device_record(crate::table::p2mr_devices::NewDevice::Restore, *at),
        Err(SpendError::Signing)
    ));
    // Seat 2, which never received these records, sees no alarm.
    assert!(seats[2]
        .p2mr_device_status()
        .unwrap()
        .compromised
        .is_empty());
}

#[test]
fn proposals_are_capped_per_member_and_close_by_decline_and_expiry() {
    let _marker = marker();
    let mut table = formed(2);
    table.seats[1].set_p2mr_checkpoint_relays(None);
    let paid = request(&table, 1, 0, 40_000);
    let txid = propose(&mut table, 1, &paid);
    deliver_all(&mut table, 1, &txid, 0);

    // Seat 0 holds as many open proposals of seat 1 as it may: the next one is refused.
    let filler = |n: u8| {
        (
            Txid::from_byte_array([n; 32]),
            crate::table::p2mr_state::StoredProposal {
                proposer: 1,
                memo: String::new(),
                psbt: vec![n],
                origin: Vec::new(),
                admitted_at: 0,
            },
        )
    };
    for n in 1..MAX_OPEN_PROPOSALS_PER_MEMBER as u8 {
        let (id, stored) = filler(n);
        let store = table.seats[0].p2mr.store_ref().unwrap();
        store.put_proposal(&id, &stored).unwrap();
    }
    let paid = request(&table, 1, 1, 30_000);
    let over = propose(&mut table, 1, &paid);
    let events: Vec<Vec<u8>> = table.seats[1]
        .p2mr_wraps(&over)
        .unwrap()
        .into_iter()
        .map(|(_, event)| event)
        .collect();
    let turn = deliver(&mut table, 1, 0, &events);
    assert_eq!(turn.refused.p2mr, 1);
    assert_eq!(table.seats[0].p2mr_proposals().unwrap().len(), 32);
    // Its proposer is capped the same way.
    for n in 2..MAX_OPEN_PROPOSALS_PER_MEMBER as u8 {
        let (id, stored) = filler(n);
        let store = table.seats[1].p2mr.store_ref().unwrap();
        store.put_proposal(&id, &stored).unwrap();
    }
    let paid = request(&table, 1, 1, 20_000);
    let Table {
        seats,
        coins,
        chain,
        at,
        ..
    } = &mut table;
    assert!(matches!(
        seats[1].p2mr_propose(coins, chain, &paid, "", *at),
        Err(SpendError::ProposalLimit)
    ));

    // Seat 2 declines the first proposal: it closes there, and cannot then be approved.
    seats[2].p2mr_decline(&txid, *at).unwrap();
    assert!(seats[2].p2mr_approve(coins, chain, &txid, *at).is_err());
    let statuses = seats[2].p2mr_proposal_statuses(chain, *at).unwrap();
    assert_eq!(statuses[0].state, ProposalState::Declined);
    assert_eq!(statuses[0].closed_at, Some(*at));
    // Seat 1 approved it and cannot decline it; left open, it expires.
    let approval = seats[1].p2mr_approve(coins, chain, &txid, *at).unwrap();
    assert_eq!(approval.fallback, Some(Fallback::NoRelays));
    assert!(seats[1].p2mr_decline(&txid, *at).is_err());
    let later = *at + PROPOSAL_LIFETIME_SECONDS;
    let statuses = seats[1].p2mr_proposal_statuses(chain, later).unwrap();
    let first = statuses.iter().find(|s| s.txid == txid).unwrap();
    assert_eq!(first.state, ProposalState::Expired);
    assert_eq!(first.closed_at, Some(later));
    assert!(first.approved);
    assert_eq!(first.signers, vec![1]);
    // A closed proposal's wraps are owed no more.
    let store = seats[1].p2mr.store_ref().unwrap();
    let sent: Vec<[u8; 32]> = store
        .wraps(&txid)
        .unwrap()
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    assert!(store
        .owed()
        .unwrap()
        .iter()
        .all(|(id, _, _)| !sent.contains(id)));
}

/// On a network whose live minimum is below the default relay minimum (Shrincsnet's is
/// 0.1 sat/vB), a payment priced at it is shown to its proposer and admitted by a member
/// that noted the minimum on a chain read. A member that has not read one yet holds it,
/// rather than refusing it, and admits it once its wallet notes the minimum.
#[test]
fn a_proposal_priced_at_a_minimum_below_one_sat_per_vbyte_is_shown_and_admitted() {
    let _marker = marker();
    let mut table = formed(1);
    table.chain.minimum = Some(100);
    // One input, two P2MR outputs: a fee above the floor at 0.1 sat/vB and below it at 1.
    let worst = weight::fixed_weight(1, 2)
        + 2 * weight::P2MR_OUTPUT_WEIGHT
        + weight::worst_case_input_weight(2, 3);
    let fee = 2 * weight::fee_floor(100, worst);
    assert!(fee < weight::fee_floor(1_000, worst));
    let mut paid = request(&table, 1, 0, 40_000);
    paid.transaction.output[1].value = Amount::from_sat(100_000 - 40_000 - fee);

    let txid = propose(&mut table, 1, &paid);
    // The proposer's own review shows it, whatever chain the caller has at hand.
    let review = {
        let Table { seats, coins, .. } = &mut table;
        seats[1].p2mr_review(coins, &txid).unwrap()
    };
    assert_eq!(review.fee_sat(), fee);

    // Seat 0 read the chain first; seat 2 never did.
    table.seats[0].p2mr_note_minimum_fee_rate(100).unwrap();
    let events: Vec<Vec<u8>> = table.seats[1]
        .p2mr_wraps(&txid)
        .unwrap()
        .into_iter()
        .map(|(_, event)| event)
        .collect();
    assert_eq!(deliver(&mut table, 1, 0, &events).refused.p2mr, 0);
    assert_eq!(deliver(&mut table, 1, 2, &events).refused.p2mr, 0);
    assert_eq!(table.seats[0].p2mr_proposals().unwrap(), vec![txid]);
    assert!(table.seats[2].p2mr_proposals().unwrap().is_empty());
    assert_eq!(
        table.seats[2].p2mr.store_ref().unwrap().held_proposals().unwrap(),
        vec![txid]
    );
    // It is listed as held, with its proposer, for the page to show and to ask a wallet read.
    let held = table.seats[2].p2mr_held_proposals().unwrap();
    assert_eq!(
        held.iter()
            .map(|(id, by, _)| (*id, *by))
            .collect::<Vec<_>>(),
        vec![(txid, 1)]
    );
    assert!(table.seats[0].p2mr_held_proposals().unwrap().is_empty());
    // A redelivery is a duplicate, not a second hold.
    assert_eq!(deliver(&mut table, 1, 2, &events).redelivered, 1);
    // Until seat 2 reads the minimum, a retry keeps holding it.
    let at = table.at;
    {
        let Table { seats, coins, .. } = &mut table;
        seats[2].p2mr_retry_held(coins, at).unwrap();
    }
    assert!(table.seats[2].p2mr_proposals().unwrap().is_empty());
    // Its next wallet refresh notes the minimum; the next turn's retry admits it.
    table.seats[2].p2mr_note_minimum_fee_rate(100).unwrap();
    {
        let Table { seats, coins, .. } = &mut table;
        seats[2].p2mr_retry_held(coins, at).unwrap();
    }
    assert_eq!(table.seats[2].p2mr_proposals().unwrap(), vec![txid]);
    assert!(table.seats[2].p2mr_held_proposals().unwrap().is_empty());
    assert!(table.seats[2]
        .p2mr
        .store_ref()
        .unwrap()
        .held_proposals()
        .unwrap()
        .is_empty());
    let shown = {
        let Table { seats, coins, .. } = &mut table;
        seats[0].p2mr_review(coins, &txid).unwrap()
    };
    assert_eq!(shown.transaction().compute_txid(), txid);
    // Approving reviews it again at the live minimum.
    table.seats[0].set_p2mr_checkpoint_relays(None);
    let approval = approve(&mut table, 0, &txid);
    assert_eq!(approval.signatures.len(), 1);
}

#[path = "p2mr_monkey_tests.rs"]
mod monkey;
