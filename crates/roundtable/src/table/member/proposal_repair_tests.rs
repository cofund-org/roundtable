//! Compact proof repair through native Members.
use super::recovery::{payment, Wallet};
use super::*;
use crate::envelope::open::open_seal;
use crate::socket::courier::Progress;
use crate::socket::event::{admit, Window};
use crate::table::negotiation::{test_support as fixture, Participant};
use crate::table::proposal_lifecycle::DeclineStatement;
use bitcoin::hashes::Hash as _;

pub(super) fn ingest(member: &mut Member, wallet: &Wallet, payload: &Payload, now: u64) {
    let event = control_event(member, payload, now);
    absorb_control_event(member, wallet, &event, now);
}

fn control_event(member: &mut Member, payload: &Payload, now: u64) -> Vec<u8> {
    build_wrap(
        &member.stream,
        &member.publisher,
        &member.seal,
        payload,
        &member.identity.wallet_id,
        now,
        &mut member.runtime,
    )
    .unwrap()
    .event
}

fn absorb_control_event(
    member: &mut Member,
    wallet: &Wallet,
    event: &[u8],
    now: u64,
) -> crate::table::pump::Turn {
    let admitted = admit(
        event,
        &TableStream::participants(member.publisher.public(), member.publisher_roster()).unwrap(),
        Window {
            table_created: member.identity.table_created,
            backdate_margin: 7_200,
            now,
        },
    )
    .unwrap();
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

            wallet,
            roster: &roster,
            p2mr: None,
            context: Some(&member.context),
            my_slot: Some(member.identity.my_slot),
            own_account: Some(member.account.cosigner().account_xpub()),
        },
        Progress {
            observed_at: now,
            admitted: vec![admitted],
            ..Progress::default()
        },
    )
    .unwrap()
}

struct ScriptTable {
    founder: Member,
    alice: Member,
    bob: Member,
    at: u64,
    layouts: fixture::TestLayouts,
}

fn formed_script_table() -> ScriptTable {
    let mut table = fixture::TestFormation::with_identities(
        2,
        vec![
            (fixture::key(41), fixture::account(51)),
            (fixture::key(42), fixture::account(52)),
            (fixture::key(43), fixture::account(53)),
        ],
    );
    table.form();
    let [alice, bob] = table
        .joiners
        .try_into()
        .unwrap_or_else(|_| panic!("expected two joiners"));
    ScriptTable {
        founder: table.founder,
        alice,
        bob,
        at: table.at,
        layouts: table.layouts,
    }
}

#[test]
fn a_held_review_can_decline_after_another_seats_decline_arrives() {
    let mut group = formed_script_table();
    let now = group.at;
    let (wallet, psbt) = payment(&group.alice);
    let prepared = group
        .alice
        .review_payment_at(&wallet, &psbt.serialize(), "open review", now)
        .unwrap();
    let txid = prepared.txid();
    let origin = group
        .alice
        .ledger
        .proposal_lifecycle(&txid)
        .unwrap()
        .unwrap()
        .origin
        .unwrap();
    let wallet_id = group.founder.identity.wallet_id;
    ingest(
        &mut group.founder,
        &wallet,
        &Payload::PsbtWithTerms {
            wallet_id,
            unsigned_txid: txid,
            proposer_slot: 1,
            memo: prepared.header().memo.clone(),
            replaces: None,
            psbt: psbt.serialize(),
            origin_stamp: origin.proof.clone(),
        },
        now,
    );
    let held = group.founder.review_motion(&wallet, &txid).unwrap();
    let peer = DeclineStatement::sign(&group.bob.context, txid, 2, &group.bob.seal.secret).unwrap();
    ingest(
        &mut group.founder,
        &wallet,
        &Payload::ProposalLifecycle {
            wallet_id,
            unsigned_txid: txid,
            origin_stamp: Some(origin.proof),
            declines: vec![peer.encode()],
        },
        now + 1,
    );
    let updated = group
        .founder
        .ledger
        .proposal_lifecycle(&txid)
        .unwrap()
        .unwrap();
    assert_ne!(held.lifecycle_generation, updated.generation);
    assert!(!updated.closed() && updated.declines.len() == 1);
    let completed = group
        .founder
        .decline_motion(&wallet, &held, [39; 32], now + 2)
        .unwrap();
    assert!(completed.local_declined && completed.closed_by_declines);
}

#[test]
fn promoted_orphan_controls_get_one_carrier_and_keep_operational_retry_window() {
    let mut group = formed_script_table();
    let now = group.at;
    let (wallet, psbt) = payment(&group.alice);
    struct TestClock(u64);
    impl Clock for TestClock {
        fn now_unix(&self) -> u64 {
            self.0
        }
    }
    super::recovery::attach(&mut group.founder, Vec::new());
    for _ in 0..4 {
        group
            .founder
            .drive_once(&wallet, &TestClock(now + 180), now + 180)
            .unwrap();
        if group.founder.courier.maintenance_usable_relays() != 0 {
            break;
        }
    }
    assert_ne!(group.founder.courier.maintenance_usable_relays(), 0);
    let review = group
        .alice
        .review_payment_at(&wallet, &psbt.serialize(), "one original carrier", now)
        .unwrap();
    let txid = review.txid();
    assert!(
        group
            .alice
            .ledger
            .proposal_control_repair_candidates(1)
            .unwrap()
            .is_empty(),
        "private preparation cannot leak through proof repair"
    );
    let header = group.alice.ledger.motion(&txid).unwrap().unwrap().header;
    let origin = group
        .alice
        .ledger
        .proposal_lifecycle(&txid)
        .unwrap()
        .unwrap()
        .origin
        .unwrap();
    let declines = vec![
        DeclineStatement::sign(&group.alice.context, txid, 1, &group.alice.seal.secret)
            .unwrap()
            .encode(),
        DeclineStatement::sign(&group.bob.context, txid, 2, &group.bob.seal.secret)
            .unwrap()
            .encode(),
    ];
    let controls = Payload::ProposalLifecycle {
        wallet_id: group.founder.identity.wallet_id,
        unsigned_txid: txid,
        origin_stamp: Some(origin.proof.clone()),
        declines: declines.clone(),
    };
    ingest(&mut group.founder, &wallet, &controls, now);
    assert!(group.founder.ledger.motion(&txid).unwrap().is_none());
    let payload = Payload::PsbtWithTerms {
        wallet_id: group.founder.identity.wallet_id,
        unsigned_txid: txid,
        proposer_slot: 1,
        memo: header.memo.clone(),
        replaces: None,
        psbt: psbt.serialize(),
        origin_stamp: origin.proof.clone(),
    };
    ingest(&mut group.founder, &wallet, &payload, now + 1);
    assert!(
        group
            .founder
            .ledger
            .proposal_lifecycle(&txid)
            .unwrap()
            .unwrap()
            .closed_by_declines
    );
    group
        .founder
        .ledger
        .set_maintenance_context(group.founder.publisher.public().serialize(), now + 1);
    group
        .founder
        .repair_proposal_control_carrier(now + 1)
        .unwrap();
    let artifacts = group.founder.ledger.retained_artifacts(&txid).unwrap();
    assert_eq!(artifacts.len(), 2, "ordinary PSBT and one compact carrier");
    let compact = artifacts
        .iter()
        .find(|artifact| {
            matches!(
                open_seal(
                    &group.founder.stream,
                    &group.founder.identity.wallet_id,
                    &artifact.seal_json
                )
                .unwrap()
                .payload,
                Payload::ProposalLifecycle { .. }
            )
        })
        .unwrap();
    let Payload::ProposalLifecycle {
        origin_stamp,
        declines: recovered,
        ..
    } = open_seal(
        &group.founder.stream,
        &group.founder.identity.wallet_id,
        &compact.seal_json,
    )
    .unwrap()
    .payload
    else {
        unreachable!()
    };
    assert_eq!(origin_stamp.as_ref(), Some(&origin.proof));
    assert_eq!(recovered, declines);
    group
        .founder
        .repair_proposal_control_carrier(now + 2)
        .unwrap();
    assert_eq!(
        group
            .founder
            .ledger
            .retained_artifacts(&txid)
            .unwrap()
            .len(),
        2,
        "clock ticks and duplicate recovery do not mint additional carriers"
    );
    group.founder.ledger.connection().execute(
        "UPDATE proposal_state SET generation=generation+3,quorum_complete=1,observed_broadcast=1 WHERE txid=?1",
        [txid.to_byte_array().as_slice()],
    ).unwrap();
    group
        .founder
        .repair_proposal_control_carrier(now + 3)
        .unwrap();
    assert_eq!(
        group
            .founder
            .ledger
            .retained_artifacts(&txid)
            .unwrap()
            .len(),
        2,
        "quorum, F4 and observed-chain revisions add no new compact decision"
    );
    // A day later the compact proof still repairs. Its network retry window
    // stays bounded without putting a deadline on the payment itself.
    let late = now + 24 * 60 * 60;
    group
        .founder
        .ledger
        .set_maintenance_context(group.founder.publisher.public().serialize(), late);
    let view = group
        .founder
        .ledger
        .maintenance_view_for(late, 255)
        .unwrap();
    assert_eq!(
        view.artifact.unwrap().logical_id,
        compact.logical_id,
        "closed coordination repairs compact proofs, not ordinary PSBTs"
    );
    group.founder.drive_maintenance(late).unwrap();
    let generation = group
        .founder
        .ledger
        .connection()
        .query_row(
            "SELECT expires_at FROM maintenance_generations WHERE outcome='pending'",
            [],
            |row| row.get::<_, u64>(0),
        )
        .unwrap();
    assert_eq!(
        generation,
        late + crate::table::republication::LIFETIME,
        "each publication generation retains its operational fifteen-minute retry window"
    );
    group.founder.maintain_proposals(late + 1).unwrap();
    assert!(group
        .founder
        .ledger
        .proposal_control_repair_candidates(1)
        .unwrap()
        .is_empty());
    assert_eq!(
        group
            .founder
            .ledger
            .retained_artifacts(&txid)
            .unwrap()
            .len(),
        2
    );
}

struct SpendableChain;
impl crate::table::seams::ChainView for SpendableChain {
    fn observe(&self, _: &bitcoin::Txid) -> crate::table::seams::ChainSnapshot {
        crate::table::seams::ChainSnapshot {
            tip_height: 101,
            confirmations: 0,
            spender: None,
            spender_confirmations: None,
            is_fresh: true,
        }
    }
    fn inputs_actionable(&self, _: &[bitcoin::OutPoint]) -> bool {
        true
    }
    fn broadcast(&self, _: &bitcoin::Transaction) -> crate::table::seams::BroadcastOutcome {
        panic!("arming and reviewing do not invoke the backend")
    }
}

#[test]
fn native_decline_and_nonsigner_broadcast_guards_preserve_late_bitcoin_evidence() {
    for decline_first in [false, true] {
        let mut group = formed_script_table();
        let now = group.at;
        let (wallet, psbt) = payment(&group.founder);
        let review = group
            .founder
            .review_payment_at(&wallet, &psbt.serialize(), "explicit native actions", now)
            .unwrap();
        let txid = review.txid();
        let stored = group.founder.ledger.motion(&txid).unwrap().unwrap();
        let payload = group
            .founder
            .proposal_payload(&stored.header, &stored.psbt)
            .unwrap();
        ingest(&mut group.alice, &wallet, &payload, now);
        if decline_first {
            let prior_decline =
                DeclineStatement::sign(&group.bob.context, txid, 2, &group.bob.seal.secret)
                    .unwrap();
            let proof = Payload::ProposalLifecycle {
                wallet_id: group.alice.identity.wallet_id,
                unsigned_txid: txid,
                origin_stamp: None,
                declines: vec![prior_decline.encode()],
            };
            ingest(&mut group.alice, &wallet, &proof, now);
        }
        let alice_review = group.alice.review_motion(&wallet, &txid).unwrap();
        if decline_first {
            let state = group
                .alice
                .decline_motion(&wallet, &alice_review, [0x41; 32], now)
                .unwrap();
            assert!(state.local_declined);
            assert!(state.closed_by_declines);
            let episode = group
                .alice
                .ledger
                .signing_delivery_episode(&txid)
                .unwrap()
                .unwrap();
            assert_eq!(
                episode.action,
                crate::store::signing_delivery::Action::Decline
            );
            assert_eq!(
                group.alice.signing_delivery_deadline(now).unwrap(),
                Some(episode.expires)
            );
            let local_carrier = group
                .alice
                .ledger
                .retained_artifacts(&txid)
                .unwrap()
                .into_iter()
                .filter(|artifact| artifact.author == group.alice.seal.public())
                .map(|artifact| {
                    open_seal(
                        &group.alice.stream,
                        &group.alice.identity.wallet_id,
                        &artifact.seal_json,
                    )
                    .unwrap()
                    .payload
                })
                .find_map(|payload| match payload {
                    Payload::ProposalLifecycle { declines, .. } => Some(declines),
                    _ => None,
                })
                .unwrap();
            assert_eq!(
                local_carrier.len(),
                2,
                "one local carrier includes previously known and new refusal proofs"
            );
            let proof_count = group.alice.ledger.retained_artifacts(&txid).unwrap().len();
            group
                .alice
                .repair_proposal_control_carrier(now + 1)
                .unwrap();
            assert_eq!(
                group.alice.ledger.retained_artifacts(&txid).unwrap().len(),
                proof_count,
                "the already retained complete Decline carrier needs no second logical seal"
            );
            group
                .alice
                .decline_motion(&wallet, &alice_review, [0x41; 32], now + 1)
                .unwrap();
            assert_eq!(
                group.alice.ledger.retained_artifacts(&txid).unwrap().len(),
                proof_count
            );
            assert!(matches!(
                group
                    .alice
                    .commit_approval(&wallet, &SpendableChain, &alice_review, now + 1),
                Err(SpendError::Store(LedgerError::ProposalClosed))
            ));
            assert!(group
                .alice
                .ledger
                .exact_authorization(&txid)
                .unwrap()
                .is_none());
        }
        group
            .founder
            .commit_approval(&wallet, &SpendableChain, &review, now)
            .unwrap();
        let stored = group.founder.ledger.motion(&txid).unwrap().unwrap();
        let payload = group
            .founder
            .proposal_payload(&stored.header, &stored.psbt)
            .unwrap();
        ingest(&mut group.bob, &wallet, &payload, now + 1);
        let bob_review = group.bob.review_motion(&wallet, &txid).unwrap();
        group
            .bob
            .commit_approval(&wallet, &SpendableChain, &bob_review, now + 1)
            .unwrap();
        let stored = group.bob.ledger.motion(&txid).unwrap().unwrap();
        let payload = group
            .bob
            .proposal_payload(&stored.header, &stored.psbt)
            .unwrap();
        ingest(&mut group.alice, &wallet, &payload, now + 2);
        let state = group
            .alice
            .ledger
            .proposal_lifecycle(&txid)
            .unwrap()
            .unwrap();
        assert!(state.quorum_complete);
        assert!(!state.own_cells);
        assert_eq!(state.local_declined, decline_first);
        assert!(!group.alice.proposal_decline_eligible(&txid).unwrap());
        if !decline_first {
            assert_eq!(
                group
                    .alice
                    .commit_approval(&wallet, &SpendableChain, &alice_review, now + 2)
                    .unwrap_err(),
                SpendError::ReviewChanged,
                "a quorum that arrives during review cannot create an unnecessary signature"
            );
        }
        let armed = group
            .alice
            .arm_broadcast(&wallet, &SpendableChain, &txid, now + 2)
            .unwrap();
        assert_eq!(armed.is_some(), !decline_first);
        assert!(
            group
                .alice
                .ledger
                .exact_authorization(&txid)
                .unwrap()
                .is_none(),
            "a nonsigner's broadcast attempt cannot manufacture signature approval"
        );
        if !decline_first {
            assert!(group
                .alice
                .ledger
                .motion(&txid)
                .unwrap()
                .unwrap()
                .broadcast_attempted_at
                .is_some());
        }
        if !decline_first {
            group
                .alice
                .observe_proposal_chain(&txid, alice_review.inputs(), &ConfirmedConflict)
                .unwrap();
            assert!(
                group
                    .alice
                    .ledger
                    .proposal_lifecycle(&txid)
                    .unwrap()
                    .unwrap()
                    .dispatch_paused
            );
            group
                .alice
                .observe_proposal_chain(&txid, alice_review.inputs(), &SpendableChain)
                .unwrap();
            assert!(
                group
                    .alice
                    .arm_broadcast(&wallet, &SpendableChain, &txid, now + 40)
                    .unwrap()
                    .is_none(),
                "reorg clearing a conflict does not automatically resume dispatch"
            );
            assert_eq!(
                group
                    .alice
                    .resume_motion(&wallet, &SpendableChain, &alice_review, None, now + 40)
                    .unwrap_err(),
                SpendError::ReviewChanged
            );
            let current = group.alice.review_motion(&wallet, &txid).unwrap();
            group
                .alice
                .resume_motion(
                    &wallet,
                    &SpendableChain,
                    &current,
                    current.overlap_fingerprint(),
                    now + 40,
                )
                .unwrap();
            assert!(group
                .alice
                .arm_broadcast(&wallet, &SpendableChain, &txid, now + 40)
                .unwrap()
                .is_some());
            assert!(group
                .alice
                .ledger
                .exact_authorization(&txid)
                .unwrap()
                .is_none());
        }
        // Time alone cannot close an authorized payment. A final local
        // decline remains effective, independently of its Bitcoin signatures.
        let late = now + 365 * 24 * 60 * 60;
        group.alice.maintain_proposals(late).unwrap();
        assert_eq!(
            group
                .alice
                .arm_broadcast(&wallet, &SpendableChain, &txid, late)
                .unwrap()
                .is_some(),
            !decline_first
        );
        let retained = group.alice.ledger.motion(&txid).unwrap().unwrap();
        assert_eq!(
            bitcoin::Psbt::deserialize(&retained.psbt).unwrap().inputs[0]
                .partial_sigs
                .len(),
            2,
            "time and application refusal do not revoke Bitcoin signatures"
        );
    }
}

struct ConfirmedConflict;
impl crate::table::seams::ChainView for ConfirmedConflict {
    fn observe(&self, _: &bitcoin::Txid) -> crate::table::seams::ChainSnapshot {
        crate::table::seams::ChainSnapshot {
            tip_height: 102,
            confirmations: 0,
            spender: Some(bitcoin::Txid::from_byte_array([0xcc; 32])),
            spender_confirmations: Some(1),
            is_fresh: true,
        }
    }
    fn input_observations(
        &self,
        _: &bitcoin::Txid,
        inputs: &[bitcoin::OutPoint],
    ) -> Vec<crate::table::seams::InputChainObservation> {
        inputs
            .iter()
            .map(|outpoint| crate::table::seams::InputChainObservation {
                outpoint: *outpoint,
                state: crate::table::seams::InputChainState::Spent {
                    txid: bitcoin::Txid::from_byte_array([0xcc; 32]),
                    confirmations: 1,
                    block: Some(bitcoin::BlockHash::from_byte_array([0xdd; 32])),
                },
            })
            .collect()
    }
    fn inputs_actionable(&self, _: &[bitcoin::OutPoint]) -> bool {
        false
    }
    fn broadcast(&self, _: &bitcoin::Transaction) -> crate::table::seams::BroadcastOutcome {
        panic!("confirmed competitor suppresses dispatch")
    }
}

#[test]
fn refused_orphan_control_is_retried_after_reopen_and_capacity_recovery() {
    use crate::store::proposals::{MAX_ORPHANS_PER_SIGNER, ORPHAN_LIFETIME_SECONDS};

    let mut table = formed_script_table();
    let (wallet, _) = payment(&table.founder);
    let now = table.at;
    let sender = &mut table.alice;
    let mut control = |n: u8, now| {
        let txid = bitcoin::Txid::from_byte_array([n; 32]);
        let decline = DeclineStatement::sign(&sender.context, txid, 1, &sender.seal.secret)
            .unwrap()
            .encode();
        let payload = Payload::ProposalLifecycle {
            wallet_id: sender.identity.wallet_id,
            unsigned_txid: txid,
            origin_stamp: None,
            declines: vec![decline],
        };
        (txid, control_event(sender, &payload, now))
    };
    for n in 0..MAX_ORPHANS_PER_SIGNER {
        let (_, event) = control(n as u8, now);
        assert_eq!(
            absorb_control_event(&mut table.founder, &wallet, &event, now)
                .refused
                .pending_capacity,
            0
        );
    }
    let before_expiry = now + ORPHAN_LIFETIME_SECONDS - 1;
    let (txid, event) = control(255, before_expiry);
    assert_eq!(
        absorb_control_event(&mut table.founder, &wallet, &event, before_expiry)
            .refused
            .pending_capacity,
        1
    );
    assert!(table
        .founder
        .ledger
        .staged_proposal_controls(&txid)
        .unwrap()
        .is_empty());

    let layouts = table.layouts;
    drop((table.founder, table.alice, table.bob));
    let after_expiry = before_expiry + 2;
    let participant = Participant::reopen(
        &layouts.formation,
        fixture::key(41),
        Some(fixture::account(51)),
        fixture::chain(),
        after_expiry,
    )
    .unwrap();
    let mut reopened = Member::negotiate(
        &layouts.wallet,
        participant,
        layouts.registry,
        crate::Network::Regtest,
        after_expiry,
    )
    .unwrap();
    for _ in 0..2 {
        assert_eq!(
            absorb_control_event(&mut reopened, &wallet, &event, after_expiry)
                .refused
                .pending_capacity,
            0
        );
        assert_eq!(
            reopened
                .ledger
                .staged_proposal_controls(&txid)
                .unwrap()
                .len(),
            1
        );
    }
}
