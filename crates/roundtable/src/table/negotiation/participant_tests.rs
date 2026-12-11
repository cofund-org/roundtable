use super::test_support::*;
use super::*;
use crate::table::member::Member;
use bitcoin::{bip32::DerivationPath, secp256k1::Secp256k1};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex,
};

fn recovered_policy(p: &Participant) -> Result<Option<OperatingPolicy>, Error> {
    let Some(archive) = p.session.stored_recovery()? else {
        return Ok(None);
    };
    p.admitted_policy(&archive)
}

#[test]
fn actual_carriers_and_couriers_negotiate_without_implicit_consent() {
    let start = 1_800_000_000;
    let now = Arc::new(AtomicU64::new(start));
    let bus = Arc::new(Mutex::new(Bus::default()));
    let fp = layout("founder");
    let jp = layout("joiner");
    let mut founder = Participant::found(&fp, setup(), key(3), account(4), start).unwrap();
    let invitation = PrivateInvitation::decode(&founder.invitation(1).unwrap().encode()).unwrap();
    let mut joiner =
        Participant::join(&jp, invitation, key(5), Some(account(6)), chain(), start).unwrap();
    founder.runtime = runtime(bus.clone(), now.clone());
    joiner.runtime = runtime(bus.clone(), now.clone());
    let mut tick = start;
    for t in start..start + 200 {
        tick = t;
        now.store(t, Ordering::Relaxed);
        founder.poll(t).unwrap();
        joiner.poll(t).unwrap();
        if founder.review(t).unwrap().admitted && joiner.review(t).unwrap().admitted {
            break;
        }
    }
    let a = founder.review(tick).unwrap();
    let b = joiner.review(tick).unwrap();
    assert!(a.admitted && b.admitted, "founder={a:?}, joiner={b:?}");
    assert!(!a.decided && !b.decided);
    assert_eq!(a.candidate, b.candidate);
    let barriers = founder.ledger.barriers().count();
    for _ in 0..5 {
        tick += 1;
        now.store(tick, Ordering::Relaxed);
        founder.advance(tick).unwrap();
    }
    assert_eq!(founder.ledger.barriers().count(), barriers);
    assert!(founder.save_recovery(tick).is_err());
    let id = a.candidate.unwrap().id();
    founder.approve(id, tick).unwrap();
    joiner.approve(id, tick).unwrap();
    for t in tick..tick + 200 {
        now.store(t, Ordering::Relaxed);
        founder.poll(t).unwrap();
        joiner.poll(t).unwrap();
        if founder.review(t).unwrap().outcome == Outcome::Formed(id)
            && joiner.review(t).unwrap().outcome == Outcome::Formed(id)
        {
            break;
        }
    }
    assert_eq!(founder.review(tick).unwrap().outcome, Outcome::Formed(id));
    assert_eq!(joiner.review(tick).unwrap().outcome, Outcome::Formed(id));
    assert!(recovered_policy(&founder).unwrap().is_none());
    founder.save_recovery(tick).unwrap();
    joiner.save_recovery(tick).unwrap();
    assert_eq!(
        recovered_policy(&founder)
            .unwrap()
            .unwrap()
            .address(Keychain::External, 0)
            .unwrap(),
        recovered_policy(&joiner)
            .unwrap()
            .unwrap()
            .address(Keychain::External, 0)
            .unwrap()
    );
    drop(joiner);
    let reopened = Participant::reopen(&jp, key(5), Some(account(6)), chain(), tick).unwrap();
    assert!(recovered_policy(&reopened).unwrap().is_some());
}

#[test]
fn slow_polling_preserves_formation_publication_and_explicit_approval() {
    let start = 1_800_070_000;
    let now = Arc::new(AtomicU64::new(start));
    let bus = Arc::new(Mutex::new(Bus::default()));
    let mut founder = Participant::found(
        &layout("slow-poll-founder"),
        setup(),
        key(103),
        account(104),
        start,
    )
    .unwrap();
    let mut joiner = Participant::join(
        &layout("slow-poll-joiner"),
        founder.invitation(1).unwrap(),
        key(105),
        Some(account(106)),
        chain(),
        start,
    )
    .unwrap();
    founder.runtime = runtime(bus.clone(), now.clone());
    joiner.runtime = runtime(bus, now.clone());

    // Each host turn is later than the carrier's 30-second send permit. A
    // publication minted at the end of the preceding poll can never be sent.
    let mut tick = start;
    for _ in 0..80 {
        now.store(tick, Ordering::Relaxed);
        founder.poll(tick).unwrap();
        joiner.poll(tick).unwrap();
        if founder.review(tick).unwrap().admitted && joiner.review(tick).unwrap().admitted {
            break;
        }
        tick += 31;
    }
    let a = founder.review(tick).unwrap();
    let b = joiner.review(tick).unwrap();
    assert!(a.admitted && b.admitted, "founder={a:?}, joiner={b:?}");
    assert!(!a.decided && !b.decided);
    assert_eq!(a.candidate, b.candidate);
    let id = a.candidate.unwrap().id();
    founder.approve(id, tick).unwrap();
    joiner.approve(id, tick).unwrap();
    for _ in 0..80 {
        tick += 31;
        now.store(tick, Ordering::Relaxed);
        founder.poll(tick).unwrap();
        joiner.poll(tick).unwrap();
        if founder.review(tick).unwrap().outcome == Outcome::Formed(id)
            && joiner.review(tick).unwrap().outcome == Outcome::Formed(id)
        {
            break;
        }
    }
    assert_eq!(founder.review(tick).unwrap().outcome, Outcome::Formed(id));
    assert_eq!(joiner.review(tick).unwrap().outcome, Outcome::Formed(id));
    founder.save_recovery(tick).unwrap();
    joiner.save_recovery(tick).unwrap();
}

#[test]
fn software_seats_form_a_musig2_table_and_recover_tr_descriptors() {
    let start = 1_800_100_000;
    let now = Arc::new(AtomicU64::new(start));
    let bus = Arc::new(Mutex::new(Bus::default()));
    let fp = layout("musig2-founder");
    let jp = layout("musig2-joiner");
    let mut setup = setup();
    setup.choice = Choice::Musig2Tally;
    let mut founder = Participant::found(&fp, setup, key(13), account(14), start).unwrap();
    let invitation = PrivateInvitation::decode(&founder.invitation(1).unwrap().encode()).unwrap();
    let mut joiner =
        Participant::join(&jp, invitation, key(15), Some(account(16)), chain(), start).unwrap();
    founder.runtime = runtime(bus.clone(), now.clone());
    joiner.runtime = runtime(bus.clone(), now.clone());
    let mut tick = start;
    for t in start..start + 200 {
        tick = t;
        now.store(t, Ordering::Relaxed);
        founder.poll(t).unwrap();
        joiner.poll(t).unwrap();
        if founder.review(t).unwrap().admitted && joiner.review(t).unwrap().admitted {
            break;
        }
    }
    let a = founder.review(tick).unwrap();
    let b = joiner.review(tick).unwrap();
    assert!(a.admitted && b.admitted, "founder={a:?}, joiner={b:?}");
    let candidate = a.candidate.as_ref().expect("candidate");
    assert_eq!(candidate.choice, Choice::Musig2Tally);
    let id = candidate.id();
    founder.approve(id, tick).unwrap();
    joiner.approve(id, tick).unwrap();
    for t in tick..tick + 200 {
        now.store(t, Ordering::Relaxed);
        founder.poll(t).unwrap();
        joiner.poll(t).unwrap();
        if founder.review(t).unwrap().outcome == Outcome::Formed(id)
            && joiner.review(t).unwrap().outcome == Outcome::Formed(id)
        {
            break;
        }
    }
    assert_eq!(founder.review(tick).unwrap().outcome, Outcome::Formed(id));
    assert_eq!(joiner.review(tick).unwrap().outcome, Outcome::Formed(id));
    assert!(recovered_policy(&founder).unwrap().is_none());
    founder.save_recovery(tick).unwrap();
    joiner.save_recovery(tick).unwrap();
    let policy = recovered_policy(&founder).unwrap().unwrap();
    assert!(matches!(
        &policy,
        OperatingPolicy::KeyPath(crate::motion::key_path::KeyPathPolicy::Musig2(_))
    ));
    let peer = recovered_policy(&joiner).unwrap().unwrap();
    assert!(policy
        .descriptor(Keychain::External)
        .unwrap()
        .starts_with("tr("));
    assert_eq!(
        policy.address(Keychain::External, 0).unwrap(),
        peer.address(Keychain::External, 0).unwrap()
    );
}

#[test]
fn absent_account_is_pending_and_can_reject_before_enrollment() {
    let fp = layout("absent-founder");
    let jp = layout("absent-joiner");
    let founder = Participant::found(&fp, setup(), key(7), account(8), 100).unwrap();
    let mut joiner = Participant::join(
        &jp,
        founder.invitation(1).unwrap(),
        key(9),
        None,
        chain(),
        100,
    )
    .unwrap();
    assert_eq!(joiner.review(100).unwrap().outcome, Outcome::Pending);
    assert!(!joiner.review(100).unwrap().decided);
    joiner.reject(101).unwrap();
    assert_eq!(joiner.review(101).unwrap().outcome, Outcome::Rejected);
}

#[test]
fn software_account_only_offers_its_hd_key_for_the_requested_wallet() {
    for choice in [Choice::P2wshHd, Choice::Musig2Tally] {
        let mut options = setup();
        options.choice = choice;
        let founder = Participant::found(
            &layout(&format!("hd-offer-{choice:?}")),
            options,
            key(10),
            account(11),
            100,
        )
        .unwrap();
        let wire = founder
            .session
            .originals()
            .unwrap()
            .into_iter()
            .find(|wire| matches!(wire, Wire::Offer { .. }))
            .unwrap();
        let Wire::Offer { core, .. } = wire else {
            unreachable!()
        };
        let option = core.option.unwrap();
        assert_eq!(option.choice, choice);
        assert!(matches!(option.key, KeyBinding::Hd { .. }));
    }
}

#[test]
fn existing_wallet_owner_waits_for_explicit_consent_and_reopens_from_agreement() {
    use crate::table::member::Member;
    let start = 1_800_100_000;
    let now = Arc::new(AtomicU64::new(start));
    let bus = Arc::new(Mutex::new(Bus::default()));
    let fp = layout("member-f");
    let jp = layout("member-j");
    let fw = layout("member-wallet-f");
    let jw = layout("member-wallet-j");
    let registry = layout("member-registry");
    let join_registry = layout("member-join-registry");
    let mut founder = Participant::found(&fp, setup(), key(23), account(24), start).unwrap();
    let mut joiner = Participant::join(
        &jp,
        founder.invitation(1).unwrap(),
        key(25),
        Some(account(26)),
        chain(),
        start,
    )
    .unwrap();
    founder.runtime = runtime(bus.clone(), now.clone());
    joiner.runtime = runtime(bus.clone(), now.clone());
    let mut f = Member::negotiate(
        &fw,
        founder,
        registry.clone(),
        crate::Network::Regtest,
        start,
    )
    .unwrap();
    let mut j = Member::negotiate(
        &jw,
        joiner,
        join_registry.clone(),
        crate::Network::Regtest,
        start,
    )
    .unwrap();
    assert!(f.policy().is_none());
    assert!(j.policy().is_none());
    // Drive just the formation owner; the operating wallet courier has no reason
    // to connect while this test establishes the activation boundary.
    let mut at = start;
    for t in start..start + 200 {
        at = t;
        now.store(t, Ordering::Relaxed);
        f.drive_negotiation(t).unwrap();
        j.drive_negotiation(t).unwrap();
        if f.negotiation_review(t).unwrap().unwrap().admitted
            && j.negotiation_review(t).unwrap().unwrap().admitted
        {
            break;
        }
    }
    let review = f.negotiation_review(at).unwrap().unwrap();
    assert!(review.admitted);
    assert!(!review.decided);
    assert!(f.snapshot_at(at).address.is_none());
    let id = review.candidate.unwrap().id();
    assert!(f.approve_formation([0; 32], at).is_err());
    f.approve_formation(id, at).unwrap();
    assert!(f.policy().is_none());
    j.approve_formation(id, at).unwrap();
    for t in at..at + 200 {
        now.store(t, Ordering::Relaxed);
        f.drive_negotiation(t).unwrap();
        j.drive_negotiation(t).unwrap();
        if f.policy().is_some() && j.policy().is_some() {
            at = t;
            break;
        }
    }
    let address = f.snapshot_at(at).address.expect("activated address");
    assert_eq!(j.snapshot_at(at).address.as_deref(), Some(address.as_str()));
    assert_eq!(f.publisher_roster(), j.publisher_roster());
    assert!(f.reject_formation(at).is_err());
    drop(j);
    let p = Participant::reopen(&jp, key(25), Some(account(26)), chain(), at).unwrap();
    let j = Member::negotiate(&jw, p, join_registry.clone(), crate::Network::Regtest, at).unwrap();
    assert_eq!(j.snapshot_at(at).address.as_deref(), Some(address.as_str()));
    drop(j);
    let p = Participant::reopen(&jp, key(25), Some(account(26)), chain(), at).unwrap();
    let alias = Member::negotiate(
        &layout("member-duplicate-history"),
        p,
        join_registry.clone(),
        crate::Network::Regtest,
        at,
    )
    .unwrap();
    assert_eq!(alias.existing_policy_wallet(), Some(setup().wallet));
    assert!(alias.policy().is_none());
    assert!(alias.snapshot_at(at).address.is_none());
    drop(alias);
    let p = Participant::reopen(&jp, key(25), Some(account(26)), chain(), at).unwrap();
    let j = Member::negotiate(&jw, p, join_registry, crate::Network::Regtest, at).unwrap();
    assert_eq!(j.snapshot_at(at).address.as_deref(), Some(address.as_str()));
    // Exercise the actual operating owner after canonical formation, including
    // agreed limits and its existing protected Bitcoin-signing path.
    use crate::table::seams::{
        BroadcastOutcome, ChainSnapshot, ChainView, ResolvedInput, WalletView,
    };
    use bitcoin::{absolute, transaction, Amount, OutPoint, Psbt, Transaction, TxIn, TxOut};
    struct Wallet(ResolvedInput);
    impl WalletView for Wallet {
        fn resolve(&self, o: &OutPoint) -> Option<ResolvedInput> {
            (*o == self.0.outpoint).then(|| self.0.clone())
        }
    }
    struct Chain;
    impl ChainView for Chain {
        fn observe(&self, _: &bitcoin::Txid) -> ChainSnapshot {
            ChainSnapshot {
                tip_height: 100,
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
            panic!("explicit approval must not broadcast")
        }
    }
    let profile = f.policy().unwrap().clone();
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
    let outpoint = OutPoint {
        txid: funding.compute_txid(),
        vout: 0,
    };
    let wallet = Wallet(ResolvedInput {
        outpoint,
        txout: txout.clone(),
        keychain: Keychain::External,
        derivation_index: 0,
    });
    let tx = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: outpoint,
            ..TxIn::default()
        }],
        output: vec![TxOut {
            value: Amount::from_sat(98_000),
            script_pubkey: profile.script_pubkey(Keychain::External, 1).unwrap(),
        }],
    };
    let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
    psbt.inputs[0].witness_utxo = Some(txout);
    psbt.inputs[0].witness_script = Some(profile.witness_script(Keychain::External, 0).unwrap());
    let relative: DerivationPath = "m/0/0".parse().unwrap();
    for cosigner in [account(24).cosigner(), account(26).cosigner()] {
        let child = cosigner
            .account_xpub()
            .derive_pub(&Secp256k1::new(), &relative)
            .unwrap();
        let mut path = cosigner.account_derivation().as_ref().to_vec();
        path.extend(relative.as_ref());
        psbt.inputs[0].bip32_derivation.insert(
            child.public_key,
            (cosigner.master_fingerprint(), DerivationPath::from(path)),
        );
    }
    let raw = psbt.serialize();
    let txid = psbt.unsigned_tx.compute_txid();
    let (held, _) = crate::motion::merge::hold(&profile, &wallet, &raw, &txid).unwrap();
    let configuration = f
        .negotiation_review(at)
        .unwrap()
        .unwrap()
        .candidate
        .unwrap();
    super::super::operating::check_operating(&configuration, &profile, &held).unwrap();
    let mut limited = configuration.clone();
    limited.limits.psbt_bytes = raw.len() as u32;
    assert_eq!(
        super::super::operating::check_operating(&limited, &profile, &held),
        Err(Error::Bounds),
        "unsigned size alone must not advertise signing capacity"
    );
    limited = configuration;
    limited.recipients = vec![4];
    assert_eq!(
        super::super::operating::check_operating(&limited, &profile, &held),
        Err(Error::Unsupported)
    );
    let review = f
        .review_payment_at(&wallet, &raw, "Agreed wallet", at)
        .unwrap();
    f.commit_approval(&wallet, &Chain, &review, at).unwrap();
    let contributions = f.proposal_contributions(&wallet, &txid).unwrap();
    assert_eq!(contributions, vec![(0, true, true), (1, false, false)]);

    // Tracker FR1. Anyone who still holds the invitation file can sign a
    // refusal for that seat. The app feeds stored refusals into a member on
    // every open, so this is the shortest path to the whole defect. Setup has
    // ended here, so the refusal is kept as nothing and the wallet still signs.
    let stray = layout("member-stray-invite");
    let mut holder = Participant::join(
        &stray,
        f.negotiated_invitation(1).unwrap(),
        key(27),
        Some(account(28)),
        chain(),
        at,
    )
    .unwrap();
    holder.reject(at).unwrap();
    let proof = holder.refusals().unwrap().remove(0);
    f.retain_negotiated_refusal(&proof, at).unwrap();
    assert!(
        f.review_motion(&wallet, &txid).is_ok(),
        "a refusal under a retained invitation key took a formed wallet away"
    );
    assert_eq!(
        f.proposal_contributions(&wallet, &txid).unwrap(),
        contributions
    );
    // And the same after a restart, which is where this used to become durable.
    drop(f);
    let p = Participant::reopen(&fp, key(23), Some(account(24)), chain(), at).unwrap();
    let f = Member::negotiate(&fw, p, registry, crate::Network::Regtest, at).unwrap();
    assert!(f.review_motion(&wallet, &txid).is_ok());
    assert_eq!(
        f.proposal_contributions(&wallet, &txid).unwrap(),
        contributions
    );
}

#[test]
fn restored_software_seat_installs_the_same_formed_wallet() {
    let mut table = software_formation(2, 2);
    table.form();
    let at = table.at;
    let address = table
        .founder
        .snapshot_at(at)
        .address
        .expect("formed address");
    let descriptor = table
        .founder
        .snapshot_at(at)
        .descriptor
        .expect("formed descriptor");
    let archive = table.founder.export_recovery(at).unwrap();
    let recovered = Wire::decode(&archive).unwrap();
    let registry = table.layouts.registry.clone();
    drop(table);

    let mut restored_participant = Participant::restore(
        &layout("capsule-fresh-formation"),
        recovered.clone(),
        0,
        key(43),
        account(45),
        chain(),
        at,
    )
    .unwrap();
    restored_participant
        .set_foreground_transport_authority(crate::socket::hub::Authority::adopted());
    assert_eq!(
        restored_participant.poll(at).unwrap(),
        0,
        "a public archive restore has no formation transport secret to revive"
    );
    assert!(restored_participant.transport.is_none());
    let signed_profile = restored_participant
        .session
        .activated_configuration()
        .unwrap()
        .expect("restored agreement retains its configuration");
    assert_eq!(signed_profile.behaviors, [0]);
    let fresh_wallet_layout = layout("capsule-fresh-wallet");
    let restored = Member::negotiate(
        &fresh_wallet_layout,
        restored_participant,
        layout("capsule-fresh-registry"),
        crate::Network::Regtest,
        at,
    )
    .unwrap();
    assert_eq!(
        restored.snapshot_at(at).address.as_deref(),
        Some(address.as_str())
    );
    assert_eq!(
        restored.snapshot_at(at).descriptor.as_deref(),
        Some(descriptor.as_str())
    );
    assert!(restored.policy().is_some());
    assert!(restored.existing_policy_wallet().is_none());
    drop(restored);
    let reopened_wallet = crate::store::orderings::Ledger::open(
        &fresh_wallet_layout,
        &mut crate::table::member::OsEntropy,
    )
    .unwrap();
    assert_eq!(
        reopened_wallet.current_configuration_id().unwrap(),
        Some(signed_profile.id())
    );
    drop(reopened_wallet);

    let reclaimed = Member::negotiate(
        &layout("capsule-reclaim-wallet"),
        Participant::restore(
            &layout("capsule-reclaim-formation"),
            recovered.clone(),
            0,
            key(43),
            account(45),
            chain(),
            at,
        )
        .unwrap(),
        registry,
        crate::Network::Regtest,
        at,
    )
    .unwrap();
    assert!(reclaimed.existing_policy_wallet().is_none());
    assert_eq!(
        reclaimed.snapshot_at(at).address.as_deref(),
        Some(address.as_str())
    );
    assert_eq!(
        reclaimed.snapshot_at(at).descriptor.as_deref(),
        Some(descriptor.as_str())
    );
    drop(reclaimed);

    let joiner = Member::negotiate(
        &layout("capsule-joiner-wallet"),
        Participant::restore(
            &layout("capsule-joiner-formation"),
            recovered,
            1,
            key(60),
            account(47),
            chain(),
            at,
        )
        .unwrap(),
        layout("capsule-joiner-registry"),
        crate::Network::Regtest,
        at,
    )
    .unwrap();
    assert_eq!(
        joiner.snapshot_at(at).address.as_deref(),
        Some(address.as_str())
    );
    assert_eq!(
        joiner.snapshot_at(at).descriptor.as_deref(),
        Some(descriptor.as_str())
    );
}

#[test]
fn retired_refusal_delivers_originals_and_cannot_restart_the_old_owner() {
    let start = 1_800_200_000;
    let now = Arc::new(AtomicU64::new(start));
    let bus = Arc::new(Mutex::new(Bus::default()));
    let fp = layout("handoff-f");
    let jp = layout("handoff-j");
    let rp = layout("handoff-r");
    let mut founder = Participant::found(&fp, setup(), key(34), account(35), start).unwrap();
    let mut joiner = Participant::join(
        &jp,
        founder.invitation(1).unwrap(),
        key(36),
        Some(account(37)),
        chain(),
        start,
    )
    .unwrap();
    founder.reject(start + 1).unwrap();
    let original = founder.refusals().unwrap();
    let deadline = founder.review(start + 1).unwrap().service_deadline;
    let mut retained = founder.retire_refusal(&rp, start + 2).unwrap();
    assert!(!founder.review(start + 2).unwrap().service_active);
    assert!(founder.reject(start + 2).is_err());
    assert_eq!(
        retained.review(start + 2).unwrap().service_deadline,
        deadline
    );
    retained.runtime = runtime(bus.clone(), now.clone());
    joiner.runtime = runtime(bus.clone(), now.clone());
    for t in start + 2..start + 102 {
        now.store(t, Ordering::Relaxed);
        retained.poll(t).unwrap();
        joiner.poll(t).unwrap();
        if joiner.review(t).unwrap().outcome == Outcome::Rejected {
            break;
        }
    }
    assert_eq!(joiner.refusals().unwrap(), original);
    drop(retained);
    drop(founder);
    let mut old =
        Participant::reopen(&fp, key(34), Some(account(35)), chain(), start + 103).unwrap();
    assert!(!old.review(start + 103).unwrap().service_active);
    assert_eq!(old.poll(start + 104).unwrap(), 0);
    assert!(old
        .retire_refusal(&layout("handoff-wrong-target"), start + 104)
        .is_err());
    let cold = Participant::reopen_refusal(&rp, start + 104).unwrap();
    assert_eq!(cold.refusals().unwrap(), original);
    assert_eq!(cold.review(start + 104).unwrap().service_deadline, deadline);
}

#[test]
fn invitation_refusal_owner_can_reopen_after_learning_the_enrolled_seat_claim() {
    let founder = Participant::found(
        &layout("refusal-claim-f"),
        setup(),
        key(42),
        account(43),
        100,
    )
    .unwrap();
    let invitation = founder.invitation(1).unwrap();
    let joined = Participant::join(
        &layout("refusal-claim-j"),
        invitation.clone(),
        key(44),
        Some(account(45)),
        chain(),
        100,
    )
    .unwrap();
    let path = layout("refusal-claim-owner");
    let mut owner = Participant::refusal_owner(&path, invitation, 100).unwrap();
    owner.reject(101).unwrap();
    owner.retain_refusal_owner().unwrap();
    for wire in joined
        .original_messages()
        .unwrap()
        .into_iter()
        .filter(|w| w.kind() == 1)
    {
        owner.session.receive(&mut owner.ledger, wire, 102).unwrap();
    }
    let proof = owner.refusals().unwrap();
    drop(owner);
    let recovered = Participant::reopen_refusal(&path, 103).unwrap();
    assert_eq!(recovered.refusals().unwrap(), proof);
    assert_eq!(recovered.review(103).unwrap().outcome, Outcome::Rejected);
}

#[test]
fn refusal_survives_a_failed_sql_projection_without_granting_approval() {
    let storage = layout("refusal-journal-before-sql");
    let mut founder = Participant::found(&storage, setup(), key(34), account(35), 100).unwrap();
    let setup = founder.session.intent().unwrap().intent().unwrap().id();
    founder
        .ledger
        .connection()
        .execute_batch(
            "CREATE TEMP TRIGGER refuse_projection BEFORE UPDATE ON negotiation_state
         BEGIN SELECT RAISE(ABORT, 'held snapshot'); END;",
        )
        .unwrap();
    assert!(founder.reject(101).is_err());
    assert_eq!(
        founder.ledger.negotiation_decision(setup, 0),
        Err(crate::store::LedgerError::ReopenRequired)
    );
    drop(founder);
    let ledger =
        crate::store::orderings::Ledger::open(&storage, &mut crate::table::member::OsEntropy)
            .unwrap();
    let signed = ledger
        .negotiation_decision(setup, 0)
        .unwrap()
        .expect("the protected decision precedes its SQL projection");
    drop(ledger);
    let mut reopened =
        Participant::reopen(&storage, key(34), Some(account(35)), chain(), 102).unwrap();
    assert_eq!(reopened.review(102).unwrap().outcome, Outcome::Rejected);
    let refusals = reopened.refusals().unwrap();
    assert!(refusals
        .iter()
        .flat_map(RefusalEvidence::originals)
        .any(|r| r.encode() == signed));
    assert!(reopened.approve([0; 32], 103).is_err());
    assert_eq!(reopened.refusals().unwrap(), refusals);
}

#[test]
fn two_of_three_cannot_form_while_a_seat_withholds_its_refusal() {
    let start = 1_800_200_000;
    let clock = Arc::new(AtomicU64::new(start));
    let bus = Arc::new(Mutex::new(Bus::default()));
    let mut spec = setup();
    spec.threshold = 2;
    spec.members = 3;
    let mut founder = Participant::found(
        &layout("withheld-founder"),
        spec,
        key(31),
        account(32),
        start,
    )
    .unwrap();
    let mut peer = Participant::join(
        &layout("withheld-joiner"),
        founder.invitation(1).unwrap(),
        key(33),
        Some(account(34)),
        chain(),
        start,
    )
    .unwrap();
    let out_of_band = layout("withheld-refusal");
    let mut absent =
        Participant::refusal_owner(&out_of_band, founder.invitation(2).unwrap(), start).unwrap();
    absent.reject(start + 1).unwrap();
    absent.retain_refusal_owner().unwrap();
    let proof = absent.refusals().unwrap().pop().unwrap();
    drop(absent);

    founder.runtime = runtime(bus.clone(), clock.clone());
    peer.runtime = runtime(bus, clock.clone());
    for now in start + 1..=start + 12 {
        clock.store(now, Ordering::Relaxed);
        founder.poll(now).unwrap();
        peer.poll(now).unwrap();
    }
    for seat in [&founder, &peer] {
        let review = seat.review(start + 12).unwrap();
        assert_eq!(review.outcome, Outcome::Pending);
        assert!(review.candidate.is_none());
        assert!(recovered_policy(seat).unwrap().is_none());
    }
    let reopened = Participant::reopen_refusal(&out_of_band, start + 13).unwrap();
    assert_eq!(reopened.refusals().unwrap(), vec![proof.clone()]);
    founder.retain_refusal(&proof, start + 14).unwrap();
    assert_eq!(
        founder.review(start + 14).unwrap().outcome,
        Outcome::Rejected
    );
    assert!(recovered_policy(&founder).unwrap().is_none());
}

#[test]
fn a_failed_approval_projection_preserves_only_the_exact_local_vote() {
    let start = 1_800_991_000;
    let clock = Arc::new(AtomicU64::new(start));
    let bus = Arc::new(Mutex::new(Bus::default()));
    let home = layout("approval-before-sql");
    let mut founder = Participant::found(&home, setup(), key(41), account(42), start).unwrap();
    let mut peer = Participant::join(
        &layout("approval-before-sql-peer"), founder.invitation(1).unwrap(), key(43),
        Some(account(44)), chain(), start,
    ).unwrap();
    founder.runtime = runtime(bus.clone(), clock.clone());
    peer.runtime = runtime(bus.clone(), clock.clone());
    let mut at = start;
    let id = loop {
        assert!(at < start + 200);
        clock.store(at, Ordering::Relaxed);
        founder.poll(at).unwrap();
        peer.poll(at).unwrap();
        let f = founder.review(at).unwrap();
        if f.admitted && peer.review(at).unwrap().admitted {
            break f.candidate.unwrap().id();
        }
        at += 1;
    };
    let setup_id = founder.session.intent().unwrap().intent().unwrap().id();
    founder.ledger.connection().execute_batch(
        "CREATE TEMP TRIGGER fail_approved_projection BEFORE UPDATE ON negotiation_evidence
         WHEN json_type(CAST(NEW.snapshot AS TEXT),'$.decision') <> 'null'
         BEGIN SELECT RAISE(ABORT,'injected approval projection failure'); END;",
    ).unwrap();
    assert!(founder.approve(id, at).is_err());
    assert_eq!(founder.ledger.negotiation_decision(setup_id, 0), Err(crate::store::LedgerError::ReopenRequired));
    drop(founder);

    let mut founder = Participant::reopen(&home, key(41), Some(account(42)), chain(), at).unwrap();
    let decision = founder.ledger.negotiation_decision(setup_id, 0).unwrap().unwrap();
    assert!(matches!(Wire::decode(&decision).unwrap(), Wire::Approval { seat: 0, configuration, .. } if configuration == id));
    assert!(founder.original_messages().unwrap().iter().any(|w| w.encode() == decision));
    assert_eq!(founder.review(at).unwrap().outcome, Outcome::Pending);
    assert!(founder.public_agreement().unwrap().is_none());
    assert!(!peer.review(at).unwrap().approved);
    founder.runtime = runtime(bus, clock.clone());
    peer.approve(id, at).unwrap();
    for tick in at..at + 200 {
        clock.store(tick, Ordering::Relaxed);
        founder.poll(tick).unwrap();
        peer.poll(tick).unwrap();
        if founder.sealed() && peer.sealed() { break; }
    }
    assert!(founder.sealed() && peer.sealed());
    assert_eq!(founder.ledger.negotiation_decision(setup_id, 0).unwrap(), Some(decision));
}
