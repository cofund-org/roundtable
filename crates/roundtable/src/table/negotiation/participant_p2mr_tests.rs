//! Post-quantum (profile 9) formation: keys from custody, admission, first addresses, policy
//! identity and the wallet registry, over the in-process relay on regtest.
use super::test_support::*;
use super::*;
use roundtable_core::Network;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex,
};

fn p2mr_setup() -> Setup {
    Setup {
        choice: Choice::P2mrShrincs,
        ..setup()
    }
}

fn recovered_policy(p: &Participant) -> Option<OperatingPolicy> {
    let archive = p.session.stored_recovery().unwrap()?;
    p.admitted_policy(&archive).unwrap()
}

fn own_offer(p: &Participant) -> Option<OfferCore> {
    p.session
        .originals()
        .unwrap()
        .into_iter()
        .find_map(|w| match w {
            Wire::Offer { core, .. } if core.seat == p.session.seat() => Some(core),
            _ => None,
        })
}

#[test]
fn p2mr_table_forms_with_agreed_policy_identity_and_first_addresses() {
    let mut table = TestFormation::with_p2mr(2, (0..3).map(p2mr_custody).collect());
    let reviews = (0..3)
        .map(|seat| {
            table
                .seat(seat)
                .negotiation_review(table.at)
                .unwrap()
                .unwrap()
        })
        .collect::<Vec<_>>();
    let candidate = reviews[0].candidate.clone().expect("a selected candidate");
    assert_eq!(candidate.choice, Choice::P2mrShrincs);
    let first = reviews[0].first_addresses.clone();
    for review in &reviews {
        assert!(
            review.admitted && review.incompatibility.is_none(),
            "{review:?}"
        );
        assert_eq!(review.candidate.as_ref(), Some(&candidate));
        // Every seat computed the same first receive address of every lane.
        assert_eq!(review.first_addresses, first);
    }
    assert_eq!(first.len(), 3);
    assert_eq!(
        first
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        3
    );
    for address in &first {
        let address = address
            .parse::<bitcoin::Address<_>>()
            .unwrap()
            .require_network(bitcoin::Network::Regtest)
            .unwrap();
        assert_eq!(
            roundtable_core::negotiation::selection::recipient_type(&address.script_pubkey()),
            Some(5)
        );
    }
    // Each seat offered its custody's keys, under the type's fixed limits.
    let mut devices = std::collections::BTreeSet::new();
    for (seat, (_, key)) in candidate.members.iter().enumerate() {
        let KeyBinding::P2mr {
            rules_version,
            device,
            static_key,
            identity_key,
        } = key
        else {
            panic!("a P2MR binding");
        };
        assert_eq!(
            *rules_version,
            roundtable_core::negotiation::P2MR_RULES_VERSION
        );
        assert_eq!(*static_key, p2mr_custody(seat).static_key);
        assert_eq!(*identity_key, p2mr_custody(seat).identity_key);
        assert!(devices.insert(*device));
    }
    assert_eq!(
        (candidate.limits.inputs, candidate.limits.outputs),
        (30, 32)
    );
    assert_eq!(candidate.recipients, vec![0, 1, 2, 3, 4, 5]);

    table.form();
    let identities = (0..3)
        .map(|seat| {
            let raw = table.seat(seat).public_agreement().unwrap().unwrap();
            let archive = Wire::decode(&raw).unwrap();
            assert_eq!(archive.archive_configuration().unwrap(), &candidate);
            policy_identity(archive.archive_intent().unwrap(), &candidate).unwrap()
        })
        .collect::<Vec<_>>();
    assert!(identities.iter().all(|id| *id == identities[0]));
    // The identity binds every seat's device id.
    let raw = table.seat(0).public_agreement().unwrap().unwrap();
    let archive = Wire::decode(&raw).unwrap();
    let mut other = candidate.clone();
    if let KeyBinding::P2mr { device, .. } = &mut other.members[1].1 {
        device[0] ^= 1;
    }
    assert_ne!(
        policy_identity(archive.archive_intent().unwrap(), &other).unwrap(),
        identities[0]
    );
    // Every formed member shows lane 0's first receive address and no descriptor.
    for seat in 0..3 {
        let snapshot = table.seat(seat).snapshot();
        assert_eq!(snapshot.address.as_deref(), Some(first[0].as_str()));
        assert_eq!(snapshot.descriptor, None);
    }
}

#[test]
fn p2mr_seat_stores_device_id_and_tree_cache_and_registers_once() {
    let start = 1_800_400_000;
    let now = Arc::new(AtomicU64::new(start));
    let bus = Arc::new(Mutex::new(Bus::default()));
    let fp = layout("p2mr-founder");
    let custody = || roundtable_p2mr::AccountKey::from_bytes([0x71; 32]);
    let mut founder = Participant::found(&fp, p2mr_setup(), key(3), account(4), start).unwrap();
    // Without custody nothing is derived and nothing is offered.
    assert!(founder.session.p2mr_binding().unwrap().is_none());
    assert!(own_offer(&founder).is_none());
    founder.enable_p2mr(custody(), start).unwrap();
    let own = founder.session.p2mr_binding().unwrap().unwrap();
    let KeyBinding::P2mr {
        device, static_key, ..
    } = own.clone()
    else {
        panic!("a P2MR binding");
    };
    assert_eq!(own_offer(&founder).unwrap().option.unwrap().key, own);
    // The stored cache rebuilds the static key without regenerating its tree.
    let setup_id = founder.session.intent().unwrap().intent().unwrap().id();
    let rebuilt = roundtable_p2mr::StaticKey::with_stored_cache(
        &custody(),
        &setup_id,
        &roundtable_p2mr::DeviceId(device),
        founder.session.p2mr_cache().unwrap(),
    )
    .unwrap();
    assert_eq!(rebuilt.key().as_bytes(), &static_key);
    // Reopened, the seat keeps its device id and keys, and offers the same.
    drop(founder);
    let mut founder = Participant::reopen(&fp, key(3), Some(account(4)), chain(), start).unwrap();
    assert_eq!(founder.session.p2mr_binding().unwrap(), Some(own.clone()));
    founder.enable_p2mr(custody(), start).unwrap();
    assert_eq!(own_offer(&founder).unwrap().option.unwrap().key, own);

    let mut joiner = Participant::join(
        &layout("p2mr-joiner"),
        founder.invitation(1).unwrap(),
        key(5),
        Some(account(6)),
        chain(),
        start,
    )
    .unwrap();
    joiner.enable_p2mr(p2mr_custody(1), start).unwrap();
    founder.runtime = runtime(bus.clone(), now.clone());
    joiner.runtime = runtime(bus, now.clone());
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
    assert_eq!(a.first_addresses, b.first_addresses);
    let id = a.candidate.unwrap().id();
    founder.approve(id, tick).unwrap();
    joiner.approve(id, tick).unwrap();
    for t in tick..tick + 200 {
        tick = t;
        now.store(t, Ordering::Relaxed);
        founder.poll(t).unwrap();
        joiner.poll(t).unwrap();
        if founder.review(t).unwrap().outcome == Outcome::Formed(id)
            && joiner.review(t).unwrap().outcome == Outcome::Formed(id)
        {
            break;
        }
    }
    founder.save_recovery(tick).unwrap();
    joiner.save_recovery(tick).unwrap();
    let address = |p: &Participant| {
        recovered_policy(p)
            .unwrap()
            .address(
                roundtable_core::spend_verification::script::Keychain::External,
                0,
            )
            .unwrap()
            .to_string()
    };
    assert_eq!(address(&founder), a.first_addresses[0]);
    assert_eq!(address(&joiner), a.first_addresses[0]);

    // The policy registers once; the same policy under another history is the same wallet.
    let mut registry = WalletRegistry::open(&layout("p2mr-registry")).unwrap();
    let wallet = p2mr_setup().wallet;
    match founder
        .activate_for_history(&mut registry, [1; 32], tick)
        .unwrap()
    {
        Activation::Wallet { policy, .. } => {
            assert!(matches!(policy, OperatingPolicy::P2mr { .. }));
        }
        Activation::ExistingWallet(_) => panic!("a new wallet"),
    }
    assert!(matches!(
        joiner.activate_for_history(&mut registry, [2; 32], tick).unwrap(),
        Activation::ExistingWallet(w) if w == wallet
    ));
}

#[test]
fn p2mr_tables_form_only_on_shrincsnet_and_regtest() {
    for (network, allowed) in [
        (Network::Mutinynet, false),
        (Network::Signet, false),
        (Network::Shrincsnet, true),
    ] {
        let options = Setup {
            chain: network.negotiation_chain(),
            ..p2mr_setup()
        };
        let founded = Participant::found(
            &layout(&format!("p2mr-chain-{network:?}")),
            options,
            key(3),
            account(4),
            1_800_500_000,
        );
        assert_eq!(founded.is_ok(), allowed, "{network:?}");
        if !allowed {
            assert_eq!(founded.unwrap_err(), Error::Unsupported);
        }
    }
}

#[test]
fn p2mr_seat_refuses_keys_out_of_their_roles() {
    let good = p2mr_custody(0);
    let mut stateful_identity = good.clone();
    stateful_identity.identity_key = p2mr_custody(1).static_key;
    let mut stateless_static = good.clone();
    stateless_static.static_key = good.identity_key;
    for (label, custody) in [
        ("identity", stateful_identity),
        ("static", stateless_static),
    ] {
        let mut founder = Participant::found(
            &layout(&format!("p2mr-bad-{label}")),
            p2mr_setup(),
            key(3),
            account(4),
            1_800_600_000,
        )
        .unwrap();
        assert_eq!(
            founder.enable_p2mr(custody, 1_800_600_000),
            Err(Error::Malformed)
        );
        assert!(founder.session.p2mr_binding().unwrap().is_none());
        assert!(own_offer(&founder).is_none(), "{label}");
    }
}

#[test]
fn p2mr_tables_refuse_a_key_repeated_across_seats() {
    let table = TestFormation::with_p2mr(2, vec![p2mr_custody(0), p2mr_custody(0)]);
    assert_eq!(table.review().outcome, Outcome::Rejected);
    assert!(table.review().candidate.is_none());
    assert!(refusal_reasons(&table.founder).contains(&RejectReason::NoCommonOffer));
}
