//! Missing relay history is independent of retained participant credentials.

use super::*;
use crate::socket::seams::{Deadline, LinkError, LinkStep, RelayLink};
use crate::table::seams::{BroadcastOutcome, ChainSnapshot, ChainView, ResolvedInput};
use bitcoin::{
    absolute, transaction, Amount, OutPoint, Psbt, ScriptBuf, Sequence, Transaction, TxIn, TxOut,
    Witness,
};
use std::collections::{BTreeSet, VecDeque};
use std::sync::{Arc, Mutex};

struct TestClock;
impl Clock for TestClock {
    fn now_unix(&self) -> u64 {
        NOW + 180
    }
}

pub(super) struct Wallet(pub(super) Option<ResolvedInput>);
impl WalletView for Wallet {
    fn resolve(&self, outpoint: &OutPoint) -> Option<ResolvedInput> {
        self.0
            .as_ref()
            .filter(|coin| coin.outpoint == *outpoint)
            .cloned()
    }
}
struct Chain;
impl ChainView for Chain {
    fn observe(&self, _: &bitcoin::Txid) -> ChainSnapshot {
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
        panic!("this test never broadcasts");
    }
}

#[derive(Default)]
pub(super) struct Script {
    now: u64,
    pub(super) history: Vec<Vec<u8>>,
    publications: Vec<Vec<u8>>,
    pause_responses: bool,
}
struct ScriptClock(Arc<Mutex<Script>>);
impl Clock for ScriptClock {
    fn now_unix(&self) -> u64 {
        self.0.lock().unwrap().now
    }
}
struct Relay {
    script: Arc<Mutex<Script>>,
    incoming: VecDeque<Vec<u8>>,
    pending_requests: Vec<serde_json::Value>,
    subscriptions: std::collections::BTreeMap<String, Vec<serde_json::Value>>,
    observed_history: BTreeSet<String>,
}
impl RelayLink for Relay {
    fn send(&mut self, bytes: &[u8], _: Deadline) -> Result<(), LinkError> {
        let text = std::str::from_utf8(bytes).unwrap();
        if text.starts_with("[\"AUTH\",") || text.starts_with("[\"EVENT\",") {
            let start = text.find("\"id\":\"").unwrap() + 6;
            let id = &text[start..start + 64];
            self.incoming
                .push_back(format!(r#"["OK","{id}",true,""]"#).into_bytes());
            if text.starts_with("[\"EVENT\",") {
                self.script
                    .lock()
                    .unwrap()
                    .publications
                    .push(bytes.to_vec());
            }
        } else if let Some(rest) = text.strip_prefix("[\"REQ\",\"") {
            let _ = rest;
            let request: serde_json::Value = serde_json::from_str(text).unwrap();
            self.subscriptions.insert(
                request[1].as_str().unwrap().to_owned(),
                request.as_array().unwrap()[2..].to_vec(),
            );
            self.pending_requests.push(request);
        } else if text.starts_with("[\"CLOSE\",") {
            let message: serde_json::Value = serde_json::from_str(text).unwrap();
            self.subscriptions.remove(message[1].as_str().unwrap());
        }
        Ok(())
    }
    fn step(&mut self, _: Deadline) -> Result<LinkStep, LinkError> {
        let script = self.script.lock().unwrap();
        if !script.pause_responses {
            for raw in &script.history {
                let e: serde_json::Value = serde_json::from_slice(raw).unwrap();
                if self
                    .observed_history
                    .insert(e["id"].as_str().unwrap().to_owned())
                {
                    for (subscription, filters) in &self.subscriptions {
                        if filters.iter().any(|f| {
                            f["authors"]
                                .as_array()
                                .is_none_or(|v| v.contains(&e["pubkey"]))
                                && f["ids"].as_array().is_none_or(|v| v.contains(&e["id"]))
                                && e["created_at"].as_u64().unwrap()
                                    >= f["since"].as_u64().unwrap_or(0)
                                && e["created_at"].as_u64().unwrap()
                                    <= f["until"].as_u64().unwrap_or(u64::MAX)
                        }) {
                            self.incoming.push_back(
                                format!(r#"["EVENT","{subscription}",{e}]"#).into_bytes(),
                            );
                        }
                    }
                }
            }
            for request in self.pending_requests.drain(..) {
                let subscription = request[1].as_str().unwrap();
                let mut selected = std::collections::BTreeMap::new();
                for filter in &request.as_array().unwrap()[2..] {
                    let mut matches: Vec<serde_json::Value> = script
                        .history
                        .iter()
                        .map(|e| serde_json::from_slice(e).unwrap())
                        .filter(|e: &serde_json::Value| {
                            filter["authors"]
                                .as_array()
                                .is_none_or(|v| v.contains(&e["pubkey"]))
                                && filter["ids"]
                                    .as_array()
                                    .is_none_or(|v| v.contains(&e["id"]))
                                && e["created_at"].as_u64().unwrap()
                                    >= filter["since"].as_u64().unwrap_or(0)
                                && e["created_at"].as_u64().unwrap()
                                    <= filter["until"].as_u64().unwrap_or(u64::MAX)
                        })
                        .collect();
                    matches.sort_by_key(|e| {
                        (
                            std::cmp::Reverse(e["created_at"].as_u64().unwrap()),
                            e["id"].as_str().unwrap().to_owned(),
                        )
                    });
                    matches.truncate(filter["limit"].as_u64().unwrap_or(u64::MAX) as usize);
                    for e in matches {
                        selected.insert(e["id"].as_str().unwrap().to_owned(), e);
                    }
                }
                for e in selected.into_values() {
                    self.incoming
                        .push_back(format!(r#"["EVENT","{subscription}",{e}]"#).into_bytes());
                }
                self.incoming
                    .push_back(format!(r#"["EOSE","{subscription}"]"#).into_bytes());
            }
        }
        drop(script);
        Ok(self
            .incoming
            .pop_front()
            .map_or(LinkStep::Quiet, LinkStep::Message))
    }
}

pub(super) fn attach(member: &mut Member, history: Vec<Vec<u8>>) -> Arc<Mutex<Script>> {
    let script = Arc::new(Mutex::new(Script {
        now: NOW + 180,
        history,
        ..Script::default()
    }));
    let captured = Arc::clone(&script);
    member.runtime = Runtime::new(ScriptClock(Arc::clone(&script)), OsEntropy, move |_, _| {
        Ok(RuntimeLink::new(Relay {
            script: Arc::clone(&captured),
            incoming: VecDeque::new(),
            pending_requests: Vec::new(),
            subscriptions: Default::default(),
            observed_history: captured
                .lock()
                .unwrap()
                .history
                .iter()
                .map(|raw| {
                    let e: serde_json::Value = serde_json::from_slice(raw).unwrap();
                    e["id"].as_str().unwrap().to_owned()
                })
                .collect(),
        }))
    });
    script
}

pub(super) fn payment(member: &Member) -> (Wallet, Psbt) {
    let profile = member.policy().unwrap();
    let txout = TxOut {
        value: Amount::from_sat(100_000),
        script_pubkey: profile.script_pubkey(Keychain::External, 0).unwrap(),
    };
    let funding = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn::default()],
        output: vec![txout.clone()],
    };
    let coin = OutPoint {
        txid: funding.compute_txid(),
        vout: 0,
    };
    let unsigned = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: coin,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(98_000),
            script_pubkey: profile.script_pubkey(Keychain::External, 1).unwrap(),
        }],
    };
    let mut psbt = Psbt::from_unsigned_tx(unsigned).unwrap();
    psbt.inputs[0].witness_utxo = Some(txout.clone());
    psbt.inputs[0].witness_script = Some(profile.witness_script(Keychain::External, 0).unwrap());
    let relative = DerivationPath::from_str("m/0/0").unwrap();
    for seed in [4, 7, 9] {
        let cosigner = account(seed).cosigner();
        let derived = cosigner
            .account_xpub()
            .derive_pub(&Secp256k1::new(), &relative)
            .unwrap();
        let mut full = cosigner.account_derivation().as_ref().to_vec();
        full.extend(relative.as_ref());
        psbt.inputs[0].bip32_derivation.insert(
            derived.public_key,
            (cosigner.master_fingerprint(), DerivationPath::from(full)),
        );
    }
    (
        Wallet(Some(ResolvedInput {
            outpoint: coin,
            txout,
            keychain: Keychain::External,
            derivation_index: 0,
        })),
        psbt,
    )
}

/// A proposal as its proposer sends it: stamped, which is the only way a
/// device that does not hold the payment will take it in.
pub(super) fn proposal_from(
    member: &Member,
    txid: bitcoin::Txid,
    memo: &str,
    psbt: Vec<u8>,
    now: u64,
) -> Payload {
    let header = crate::motion::header::Header {
        txid,
        memo: memo.into(),
        proposer_slot: member.identity.my_slot,
        replaces: None,
    };
    let stamp = crate::table::proposal_lifecycle::OriginStamp::sign_for_profile(
        &member.context,
        &header,
        member.identity.my_slot,
        now,
        &member.seal.secret,
        member.ledger.current_configuration_id().unwrap().or(Some(member.context.commitment())),
    )
    .unwrap();
    Payload::PsbtWithTerms {
        wallet_id: member.identity.wallet_id,
        unsigned_txid: txid,
        proposer_slot: header.proposer_slot,
        memo: header.memo,
        replaces: None,
        psbt,
        origin_stamp: stamp.encode(),
    }
}

#[test]
fn a_cold_return_reads_current_republications_after_history_and_helpers_are_gone() {
    let mut group = super::operating::OperatingGroup::new("independent-cold-return");
    let certified = group.alice.publisher_roster();
    let address = group.alice.snapshot().address;
    let draft = group.alice.formation.draft();
    assert!(group.alice.ledger.motion_ids().unwrap().is_empty());
    // Returning Alice's retained state predates all application messages.
    drop(group.alice);

    let (wallet, psbt) = payment(&group.founder);
    let review = group
        .founder
        .review_payment(&wallet, &psbt.serialize(), "original invoice")
        .unwrap();
    let txid = review.txid();
    let receipt = group
        .founder
        .commit_approval(&wallet, &Chain, &review, NOW + 1)
        .unwrap();
    let proposal = group
        .founder
        .ledger
        .owed()
        .unwrap()
        .into_iter()
        .find(|row| Some(row.event_id) == receipt.event_id)
        .unwrap();
    attach(&mut group.bob, vec![proposal.event_json]);
    for _ in 0..12 {
        group.bob.drive_once(&wallet, &TestClock, NOW + 2).unwrap();
        if group.bob.ledger.motion(&txid).unwrap().is_some() {
            break;
        }
    }
    let review = group.bob.review_motion(&wallet, &txid).unwrap();
    let signed = group
        .bob
        .commit_approval(&wallet, &Chain, &review, NOW + 3)
        .unwrap();
    assert_eq!(signed.signatures, 2);
    let old_ids: BTreeSet<_> = group
        .bob
        .ledger
        .owed()
        .unwrap()
        .iter()
        .map(|row| row.event_id)
        .collect();
    let mut archived = group.bob.ledger.retained_artifacts(&txid).unwrap();
    archived.sort_by_key(|artifact| artifact.logical_id);
    assert_eq!(archived.len(), 2);
    assert_eq!(group.bob.republish_motion(&txid, NOW + 4).unwrap(), 2);
    let mut fresh: Vec<_> = group
        .bob
        .ledger
        .owed()
        .unwrap()
        .into_iter()
        .filter(|row| !old_ids.contains(&row.event_id))
        .map(|row| crate::socket::event::Minted {
            id: row.event_id,
            event: row.event_json,
        })
        .collect();
    assert_eq!(fresh.len(), 2);
    // Always exercise the harder order: merged signatures before the retained
    // original proposal whose seal authenticates its memo and proposer.
    fresh.sort_by_key(|minted| {
        crate::envelope::open::open_minted_wrap(
            &group.bob.stream,
            &group.bob.identity.wallet_id,
            minted,
        )
        .unwrap()
        .author
            != group.bob.seal.public()
    });
    let fresh = fresh.into_iter().map(|minted| minted.event).collect();
    // The relay now serves only these fresh envelopes: no formation, no
    // original proposal envelope and no intervening signature envelope.
    drop(group.founder);
    drop(group.bob);

    let mut returning = super::operating::reopen_alice(&group.alice_layout, NOW + 5);
    assert_eq!(returning.plane, Plane::Table);
    assert_eq!(returning.publisher_roster(), certified);
    let relay = attach(&mut returning, fresh);
    for tick in 0..40 {
        relay.lock().unwrap().now = NOW + 5 + tick;
        returning
            .drive_once(&wallet, &TestClock, NOW + 5 + tick)
            .unwrap();
        if returning
            .motions(&wallet, &Chain)
            .unwrap()
            .first()
            .is_some_and(|motion| {
                motion.signatures == 2 && motion.header.memo == "original invoice"
            })
        {
            break;
        }
    }
    let motions = returning.motions(&wallet, &Chain).unwrap();
    assert_eq!(motions.len(), 1);
    assert_eq!(motions[0].signatures, 2);
    assert!(!motions[0].signed_by_me);
    let stored = returning.ledger.motion(&txid).unwrap().unwrap();
    assert_eq!(stored.header.memo, "original invoice");
    assert_eq!(stored.header.proposer_slot, 0);
    let mut received = returning.ledger.retained_artifacts(&txid).unwrap();
    received.sort_by_key(|artifact| artifact.logical_id);
    assert!(!received.is_empty());
    assert!(
        received.iter().all(|artifact| archived.contains(artifact)),
        "recovery retains exact authenticated seals, while redundant history can be omitted"
    );
    assert_eq!(
        bitcoin::Psbt::deserialize(&stored.psbt).unwrap().inputs[0]
            .partial_sigs
            .len(),
        2,
        "the complete independent signature union survives reordered forwarding"
    );
    assert_eq!(returning.formation.draft(), draft);
    assert_eq!(returning.snapshot().address, address);
    assert_eq!(returning.publisher_roster(), certified);
    assert!(returning
        .ledger
        .latch()
        .unwrap()
        .holder(&wallet.0.as_ref().unwrap().outpoint)
        .is_none());
    assert!(!returning.ledger.has_signing_intent(&txid));
    // A retained reader may refresh an already authenticated artifact while
    // recovering. It must never create another JOIN or Bitcoin approval.
    let addressing = TableStream::participants(returning.publisher_public(), certified).unwrap();
    for publication in &relay.lock().unwrap().publications {
        let event = &publication[9..publication.len() - 1];
        let admitted = crate::socket::event::admit(
            event,
            &addressing,
            Window {
                table_created: returning.identity.table_created,
                backdate_margin: BACKDATE_MARGIN,
                now: NOW + 180,
            },
        )
        .unwrap();
        let opened = crate::envelope::open::open_minted_wrap(
            &returning.stream,
            &returning.identity.wallet_id,
            &crate::socket::event::Minted {
                id: admitted.id,
                event: event.to_vec(),
            },
        )
        .unwrap();
        assert!(matches!(opened.payload, Payload::PsbtWithTerms { .. }));
        assert_ne!(opened.author, returning.seal.public());
        assert!(archived
            .iter()
            .any(|artifact| artifact.logical_id == opened.logical_id
                && artifact.seal_json == opened.seal_json));
    }
}

#[test]
fn pending_capacity_holds_the_cursor_until_a_later_backfill_replays_the_range() {
    use crate::motion::header::Header;
    use crate::store::orderings::{Sighting, MAX_PENDING_MOTIONS_PER_MEMBER};

    let mut group = super::operating::OperatingGroup::new("capacity-replay");
    let (wallet, base) = payment(&group.founder);
    let mut existing = Vec::new();
    for number in 0..MAX_PENDING_MOTIONS_PER_MEMBER {
        let mut psbt = base.clone();
        psbt.unsigned_tx.output[0].value = Amount::from_sat(98_000 - number as u64);
        let txid = psbt.unsigned_tx.compute_txid();
        existing.push((
            Header {
                txid,
                memo: String::new(),
                proposer_slot: 0,
                replaces: None,
            },
            psbt.serialize(),
        ));
    }
    let sightings: Vec<_> = existing
        .iter()
        .map(|(header, psbt)| Sighting {
            header,
            psbt,
            signing_complete: false,
        })
        .collect();
    group
        .alice
        .ledger
        .commit_inbound(crate::store::orderings::CommitBatch {
            sighted: &sightings,
            ..Default::default()
        })
        .unwrap();
    for (header, _) in &existing {
        let stamp = crate::table::proposal_lifecycle::OriginStamp::sign_for_profile(
            &group.founder.context,
            header,
            group.founder.identity.my_slot,
            NOW,
            &group.founder.seal.secret,
            group.founder.ledger.current_configuration_id().unwrap(),
        )
        .unwrap();
        group
            .alice
            .ledger
            .pin_proposal_origin(
                &header.txid,
                &crate::store::proposals::OriginTerms {
                    proof: stamp.encode(),
                    terms_id: stamp.terms_id(),
                    header_digest: stamp.header_digest(),
                },
            )
            .unwrap();
    }
    assert_eq!(
        group.alice.ledger.pending_peer_motions(0).unwrap(),
        MAX_PENDING_MOTIONS_PER_MEMBER
    );

    let mut deferred = base;
    deferred.unsigned_tx.output[0].value = Amount::from_sat(96_000);
    let txid = deferred.unsigned_tx.compute_txid();
    let minted = group
        .founder
        .mint(
            &proposal_from(
                &group.founder,
                txid,
                "deferred invoice",
                deferred.serialize(),
                NOW + 1,
            ),
            NOW + 1,
        )
        .unwrap();
    let relay = attach(&mut group.alice, vec![minted.event]);
    relay.lock().unwrap().now = NOW + 1;
    let cursor = group.alice.ledger.cursor(Plane::Table).unwrap();
    for _ in 0..12 {
        if group
            .alice
            .drive_once(&wallet, &TestClock, NOW + 1)
            .unwrap()
            .pending_capacity
            > 0
        {
            break;
        }
    }
    assert_eq!(group.alice.receive_retry_at, Some(NOW + 31));
    assert!(group.alice.ledger.motion(&txid).unwrap().is_none());
    for offset in [2, 3, 10, 20] {
        relay.lock().unwrap().now = NOW + offset;
        group
            .alice
            .drive_once(&wallet, &TestClock, NOW + offset)
            .unwrap();
        assert_eq!(
            group.alice.ledger.cursor(Plane::Table).unwrap(),
            cursor,
            "an empty subsequent turn cannot leap past deferred messages"
        );
    }
    // The timed retry issues a fresh range request. Until its response arrives,
    // neither older coverage nor a recent-message subscription proves it read.
    relay.lock().unwrap().pause_responses = true;
    for _ in 0..3 {
        relay.lock().unwrap().now = NOW + 31;
        group
            .alice
            .drive_once(&wallet, &TestClock, NOW + 31)
            .unwrap();
        assert_eq!(group.alice.ledger.cursor(Plane::Table).unwrap(), cursor);
    }
    let review = group
        .alice
        .review_motion(&wallet, &existing[0].0.txid)
        .unwrap();
    group
        .alice
        .commit_approval(&wallet, &Chain, &review, NOW + 32)
        .unwrap();
    assert_eq!(
        group.alice.ledger.pending_peer_motions(0).unwrap(),
        MAX_PENDING_MOTIONS_PER_MEMBER - 1
    );
    relay.lock().unwrap().pause_responses = false;
    for _ in 0..12 {
        relay.lock().unwrap().now = NOW + 33;
        group
            .alice
            .drive_once(&wallet, &TestClock, NOW + 33)
            .unwrap();
        if group.alice.ledger.motion(&txid).unwrap().is_some() {
            break;
        }
    }
    assert_eq!(
        group
            .alice
            .ledger
            .motion(&txid)
            .unwrap()
            .unwrap()
            .header
            .memo,
        "deferred invoice"
    );
    assert_eq!(
        group.alice.ledger.pending_peer_motions(0).unwrap(),
        MAX_PENDING_MOTIONS_PER_MEMBER
    );
    assert!(group.alice.receive_retry_at.is_none());
}

#[test]
fn newly_resolved_inputs_recover_deferred_work_without_losing_the_cursor_barrier() {
    let mut group = super::operating::OperatingGroup::new("input-resolution-replay");
    let (wallet, psbt) = payment(&group.founder);
    let txid = psbt.unsigned_tx.compute_txid();
    let minted = group
        .founder
        .mint(
            &proposal_from(
                &group.founder,
                txid,
                "awaiting input sync",
                psbt.serialize(),
                NOW + 1,
            ),
            NOW + 1,
        )
        .unwrap();
    let relay = attach(&mut group.alice, vec![minted.event]);
    relay.lock().unwrap().now = NOW + 1;
    let cursor = group.alice.ledger.cursor(Plane::Table).unwrap();
    for _ in 0..12 {
        relay.lock().unwrap().now = NOW + 1;
        group
            .alice
            .drive_once(&Wallet(None), &TestClock, NOW + 1)
            .unwrap();
        if group.alice.receive_retry_at.is_some() {
            break;
        }
    }
    assert_eq!(group.alice.receive_retry_at, Some(NOW + 6));
    assert!(group.alice.ledger.motion(&txid).unwrap().is_none());
    for _ in 0..3 {
        relay.lock().unwrap().now = NOW + 2;
        group
            .alice
            .drive_once(&Wallet(None), &TestClock, NOW + 2)
            .unwrap();
        assert_eq!(group.alice.ledger.cursor(Plane::Table).unwrap(), cursor);
    }
    for _ in 0..12 {
        relay.lock().unwrap().now = NOW + 6;
        group
            .alice
            .drive_once(&wallet, &TestClock, NOW + 6)
            .unwrap();
        if group.alice.ledger.motion(&txid).unwrap().is_some() {
            break;
        }
    }
    assert_eq!(
        group
            .alice
            .ledger
            .motion(&txid)
            .unwrap()
            .unwrap()
            .header
            .memo,
        "awaiting input sync"
    );
    assert!(group.alice.receive_retry_at.is_none());
}

fn observer_at_capacity_accepts_complete_evidence(already_pending: bool, label: &str) {
    use crate::motion::header::Header;
    use crate::store::orderings::{Sighting, MAX_PENDING_MOTIONS_PER_MEMBER};

    let mut group = super::operating::OperatingGroup::new(label);
    let (wallet, base) = payment(&group.founder);
    let mut pending = Vec::new();
    for number in 0..MAX_PENDING_MOTIONS_PER_MEMBER {
        let mut psbt = base.clone();
        psbt.unsigned_tx.output[0].value = Amount::from_sat(98_000 - number as u64);
        pending.push((
            Header {
                txid: psbt.unsigned_tx.compute_txid(),
                memo: String::new(),
                proposer_slot: 0,
                replaces: None,
            },
            psbt.serialize(),
        ));
    }
    let sightings: Vec<_> = pending
        .iter()
        .map(|(header, psbt)| Sighting {
            header,
            psbt,
            signing_complete: false,
        })
        .collect();
    group
        .alice
        .ledger
        .commit_inbound(crate::store::orderings::CommitBatch {
            sighted: &sightings,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(
        group.alice.ledger.pending_peer_motions(0).unwrap(),
        MAX_PENDING_MOTIONS_PER_MEMBER
    );

    let mut target = base.clone();
    if !already_pending {
        target.unsigned_tx.output[0].value = Amount::from_sat(96_000);
    }
    let review = group
        .founder
        .review_payment(&wallet, &target.serialize(), "")
        .unwrap();
    let txid = review.txid();
    let receipt = group
        .founder
        .commit_approval(&wallet, &Chain, &review, NOW + 1)
        .unwrap();
    let first = group
        .founder
        .ledger
        .owed()
        .unwrap()
        .into_iter()
        .find(|row| Some(row.event_id) == receipt.event_id)
        .unwrap();
    attach(&mut group.bob, vec![first.event_json]);
    for _ in 0..12 {
        group.bob.drive_once(&wallet, &TestClock, NOW + 2).unwrap();
        if group.bob.ledger.motion(&txid).unwrap().is_some() {
            break;
        }
    }
    let review = group.bob.review_motion(&wallet, &txid).unwrap();
    let complete = group
        .bob
        .commit_approval(&wallet, &Chain, &review, NOW + 3)
        .unwrap();
    assert_eq!(complete.signatures, 2);
    let completed_psbt = group.bob.ledger.motion(&txid).unwrap().unwrap().psbt;
    // The same original member whose pending allowance is full publishes the
    // independently verifiable complete PSBT; another member's quota cannot
    // accidentally make this test pass.
    let complete = group
        .founder
        .mint(
            &proposal_from(&group.founder, txid, "", completed_psbt, NOW + 3),
            NOW + 3,
        )
        .unwrap();
    let mut next = base;
    next.unsigned_tx.output[0].value = Amount::from_sat(95_000);
    let next_txid = next.unsigned_tx.compute_txid();
    let next = group
        .founder
        .mint(
            &proposal_from(
                &group.founder,
                next_txid,
                "next pending invoice",
                next.serialize(),
                NOW + 4,
            ),
            NOW + 4,
        )
        .unwrap();
    let relay = attach(&mut group.alice, vec![complete.event, next.event]);
    for offset in [5, 6, 35, 36] {
        relay.lock().unwrap().now = NOW + offset;
        for _ in 0..4 {
            group
                .alice
                .drive_once(&wallet, &TestClock, NOW + offset)
                .unwrap();
        }
    }
    let complete = group
        .alice
        .motions(&wallet, &Chain)
        .unwrap()
        .into_iter()
        .find(|motion| motion.header.txid == txid)
        .unwrap();
    assert_eq!(
        complete.signatures, 2,
        "verified complete work is admitted at capacity"
    );
    assert!(!complete.signed_by_me);
    assert!(group
        .alice
        .ledger
        .motion(&txid)
        .unwrap()
        .unwrap()
        .broadcast_attempted_at
        .is_none());
    assert_eq!(
        group.alice.ledger.pending_peer_motions(0).unwrap(),
        MAX_PENDING_MOTIONS_PER_MEMBER
    );
    assert_eq!(group.alice.ledger.motion(&next_txid).unwrap().is_some(), already_pending,
        "completion of an existing pending motion frees exactly one slot; new complete work consumes none");
    assert!(group
        .alice
        .ledger
        .latch()
        .unwrap()
        .holder(&wallet.0.as_ref().unwrap().outpoint)
        .is_none());
    assert_eq!(
        group.alice.ledger.motion_ids().unwrap().len(),
        MAX_PENDING_MOTIONS_PER_MEMBER + 1
    );
}

#[test]
fn observer_accepts_a_new_threshold_complete_motion_even_when_pending_intake_is_full() {
    observer_at_capacity_accepts_complete_evidence(false, "observer-complete-at-capacity");
}

#[test]
fn observer_completion_frees_pending_capacity_without_local_signing_or_broadcast() {
    observer_at_capacity_accepts_complete_evidence(true, "observer-completion-frees-capacity");
}

#[test]
fn unrelated_publisher_budget_does_not_inherit_unknown_input_delay() {
    use crate::{
        addressing::TableStream,
        envelope::payload::Payload,
        socket::{
            courier::Progress,
            event::{admit, Window},
        },
        table::pump::{absorb, Absorbing},
    };
    let mut group = super::operating::OperatingGroup::new("per-publisher-retry");
    let (_, psbt) = payment(&group.founder);
    let txid = psbt.unsigned_tx.compute_txid();
    let proposal = group
        .founder
        .mint(
            &proposal_from(
                &group.founder,
                txid,
                "unknown coin",
                psbt.serialize(),
                NOW + 1,
            ),
            NOW + 1,
        )
        .unwrap();
    let proposal_id = proposal.id;
    let mut raw = vec![(group.founder.publisher.public(), proposal.event)];
    let mut other_ids = Vec::new();
    for n in 0..32u8 {
        let minted = group
            .bob
            .mint(
                &Payload::FixedSigning {
                    wallet_id: group.bob.identity.wallet_id,
                    unsigned_txid: txid,
                    body: crate::motion::sign_protocol::Approval {
                        manifest: [n + 1; 32],
                        author: 2,
                        contributions: vec![crate::motion::sign_protocol::Contribution {
                            group: 7,
                            partials: vec![[n + 1; 32]],
                        }],
                    }
                    .encode()
                    .unwrap(),
                },
                NOW + 1,
            )
            .unwrap();
        other_ids.push(minted.id);
        raw.push((group.bob.publisher.public(), minted.event));
    }
    let admitted = raw
        .iter()
        .map(|(publisher, raw)| {
            admit(
                raw,
                &TableStream::participants(*publisher, vec![*publisher]).unwrap(),
                Window {
                    table_created: group.alice.identity.table_created,
                    backdate_margin: 7200,
                    now: NOW + 1,
                },
            )
            .unwrap()
        })
        .collect();
    let roster: Vec<_> = group
        .alice
        .joins
        .iter()
        .map(|(slot, (author, _))| (*slot, *author))
        .collect();
    let negotiated = group.alice.negotiated_configuration();
    let receiver = &mut group.alice;
    let turn = absorb(
        &mut receiver.ledger,
        &Absorbing {
            negotiated: negotiated.as_ref(),
            stream: &receiver.stream,
            wallet_id: &receiver.identity.wallet_id,
            plane: Plane::Table,
            policy: receiver.operating_policy.as_ref(),
            wallet: &Wallet(None),
            roster: &roster,
            p2mr: None,
            context: Some(&receiver.context),
            my_slot: Some(receiver.identity.my_slot),
            own_account: Some(receiver.account.cosigner().account_xpub()),
            relay_list_hash: Some(receiver.relay_list_hash),
            relay_count: receiver.relays.len() as u8,
        },
        Progress {
            observed_at: NOW + 1,
            admitted,
            proposed_cursor: Some(NOW + 1),
            ..Progress::default()
        },
    )
    .unwrap();
    assert_eq!(turn.refused.unknown_input, 1);
    assert_eq!(turn.refused.pending_capacity, 0);
    assert_eq!(turn.budget_deferred, 16);
    assert!(!receiver.ledger.seen(&proposal_id).unwrap());
    let owed: Vec<_> = other_ids
        .into_iter()
        .filter(|id| !receiver.ledger.seen(id).unwrap() && !receiver.ledger.rejected(id))
        .collect();
    assert_eq!(owed.len(), 16);
    assert_eq!(turn.retries.for_ids([proposal_id]), NOW + 6);
    assert_eq!(turn.retries.for_ids(owed), NOW + 2);
    assert_eq!(turn.retries.pending_at(turn.budget_deferred), Some(NOW + 6));
    assert!(turn.committed_cursor.is_none());
    assert!(receiver.ledger.motion(&txid).unwrap().is_none());
}
