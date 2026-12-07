//! Public proof reuse still reads local wallet/context and protected policy.
use super::*;

#[test]
fn tally_manifest_cache_keeps_fresh_context_and_exact_bytes_both_schemes() {
    for musig in [false, true] {
        let setup = if musig {
            setup_mode(true)
        } else {
            setup_quorum(2, 2)
        };
        let mut f = approval_fixture_from_setup(setup, None);
        let member = &mut f.members[1];
        let original = member
            .fixed_held_session(&f.wallet, &f.txid)
            .unwrap()
            .unwrap();
        let bytes = original.manifest().encode().unwrap();
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        member.fixed_manifest_cache = Default::default();
        let first = member.fixed_checked_bytes(&f.wallet, &bytes, 0).unwrap();
        let second = member.fixed_checked_bytes(&f.wallet, &bytes, 0).unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(first.id(), original.id());
        assert_eq!(first.plan(1, &[3]), original.plan(1, &[3]));
        let held = member.fixed_held_sessions(&f.wallet, &f.txid).unwrap();
        assert_eq!(held.len(), 1);
        assert!(Arc::ptr_eq(&first, &held[0]));

        // A previously checked proof cannot mask missing or changed scan facts.
        let missing = CrashWallet(vec![]);
        assert!(matches!(
            member.fixed_checked_bytes(&missing, &bytes, 0),
            Err(SpendError::UnknownInput)
        ));
        assert!(matches!(
            member.fixed_held_sessions(&missing, &f.txid),
            Err(SpendError::UnknownInput)
        ));
        let mut changed_coin = f.wallet.0.clone();
        changed_coin.txout.value += bitcoin::Amount::from_sat(1);
        let changed = Wallet(changed_coin);
        let uncached = member
            .fixed_check_manifest(&changed, original.manifest().clone(), 0)
            .err();
        assert!(uncached.is_some());
        assert_eq!(
            member.fixed_checked_bytes(&changed, &bytes, 0).err(),
            uncached
        );
        assert_eq!(
            member.fixed_held_sessions(&changed, &f.txid).err(),
            uncached
        );
        let wallet_id = member.identity.wallet_id;
        member.identity.wallet_id[0] ^= 1;
        assert!(member.fixed_held_sessions(&f.wallet, &f.txid).is_err());
        member.identity.wallet_id = wallet_id;
        assert!(Arc::ptr_eq(
            &first,
            &member.fixed_checked_bytes(&f.wallet, &bytes, 0).unwrap()
        ));

        // A different author, malformed encoding, modified partial, or policy
        // reference must run the same validation and cannot get the old proof.
        assert!(member.fixed_checked_bytes(&f.wallet, &bytes, 1).is_err());
        assert!(matches!(
            member.fixed_checked_bytes(&f.wallet, &bytes[..bytes.len() - 1], 0),
            Err(SpendError::Store(
                crate::store::LedgerError::ContextMismatch
            ))
        ));
        let mut bad = original.manifest().clone();
        bad.groups[0].inputs[0].proposer_partial[0] ^= 1;
        let bad_bytes = bad.encode().unwrap();
        let uncached = member.fixed_check_manifest(&f.wallet, bad, 0).err();
        assert!(uncached.is_some());
        assert_eq!(
            member.fixed_checked_bytes(&f.wallet, &bad_bytes, 0).err(),
            uncached
        );
        let mut bad = original.manifest().clone();
        let crate::motion::sign_protocol::ManifestOffer::Tally(offer) = &mut bad.offers[0] else {
            panic!("Tally fixture")
        };
        offer.header.policy[0] ^= 1;
        let bad_bytes = bad.encode().unwrap();
        assert!(member
            .fixed_checked_bytes(&f.wallet, &bad_bytes, 0)
            .is_err());

        // Missing current protected configuration is a failure even on a byte
        // hit. Swapping a test ledger does not clear the resident cache.
        let empty_path =
            StoreLayout::beside(f.layouts[1].database.parent().unwrap(), "cache-empty");
        let empty = Ledger::open(&empty_path, &mut OsEntropy).unwrap();
        let old = std::mem::replace(&mut member.ledger, empty);
        assert!(member.fixed_checked_bytes(&f.wallet, &bytes, 0).is_err());
        assert!(member
            .fixed_held_sessions(&f.wallet, &f.txid)
            .unwrap()
            .is_empty());
        member.ledger = old;
        assert!(Arc::ptr_eq(
            &first,
            &member.fixed_held_sessions(&f.wallet, &f.txid).unwrap()[0]
        ));
        assert!(Arc::ptr_eq(
            &first,
            &member.fixed_checked_bytes(&f.wallet, &bytes, 0).unwrap()
        ));

        member.clear_tally_chain();
        assert!(
            Arc::ptr_eq(
                &first,
                &member.fixed_checked_bytes(&f.wallet, &bytes, 0).unwrap()
            ),
            "public proof survives stale advice without granting private permission"
        );
        member.fixed_manifest_cache = Default::default();
        let cold = member.fixed_checked_bytes(&f.wallet, &bytes, 0).unwrap();
        assert!(!Arc::ptr_eq(&first, &cold));
        assert_eq!(first.id(), cold.id());
        assert!(capture.entries().is_empty());
        drop(f.members);
        for layout in f.layouts {
            std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
        }
    }
}

/// A warm public proof cannot replace either a current admission bundle or
/// the local proposer's installed manifest. Every read authenticates the file.
#[test]
fn tally_manifest_cache_outer_lookup_rechecks_current_objects_both_schemes() {
    for musig in [false, true] {
        for seat in [0, 1] {
            for corrupt in [false, true] {
                let mut f = approval_fixture_mode(musig, None);
                let member = &mut f.members[seat];
                let held = member.fixed_held_sessions(&f.wallet, &f.txid).unwrap();
                assert_eq!(held.len(), 1);
                let again = member.fixed_held_sessions(&f.wallet, &f.txid).unwrap();
                assert!(Arc::ptr_eq(&held[0], &again[0]));
                let journal = member.ledger.fixed_test_journal();
                let reference = if seat == 0 {
                    member
                        .ledger
                        .fixed_proposer_for_payment(&f.txid, 0)
                        .unwrap()
                        .unwrap()
                        .manifest
                        .unwrap()
                } else {
                    let ticket = journal
                        .admission
                        .fixed_by_proposer
                        .get(&(f.txid.to_byte_array(), 0))
                        .unwrap();
                    journal.admission.entries[ticket].prepared.bundle.clone()
                };
                let path = f.layouts[seat]
                    .signing
                    .join("objects")
                    .join(crate::socket::event::lower_hex(&reference.digest));
                let original = std::fs::read(&path).unwrap();
                let permissions = std::fs::metadata(&path).unwrap().permissions();
                let capture =
                    crate::motion::signing_context::private_entry_observer::Capture::start();
                if corrupt {
                    let mut bytes = original.clone();
                    bytes[reference.length as usize - 1] ^= 1;
                    std::fs::write(&path, bytes).unwrap();
                } else {
                    std::fs::remove_file(&path).unwrap();
                }
                assert!(
                    member.fixed_held_sessions(&f.wallet, &f.txid).is_err(),
                    "warm proof must not hide current storage failure: musig={musig} seat={seat} corrupt={corrupt}"
                );
                assert_eq!(
                    member.ledger.fixed_test_journal().journal_bytes(),
                    journal.journal_bytes()
                );
                assert!(capture.entries().is_empty());
                std::fs::write(&path, original).unwrap();
                std::fs::set_permissions(&path, permissions).unwrap();
                let restored = member.fixed_held_sessions(&f.wallet, &f.txid).unwrap();
                assert!(Arc::ptr_eq(&held[0], &restored[0]));
                assert!(capture.entries().is_empty());
                drop(f.members);
                for layout in f.layouts {
                    std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
                }
            }
        }
    }
}

#[test]
#[ignore = "diagnostic; repeated public verification only, not G3 or application qualification"]
fn tally_manifest_cache_public_cost() {
    let f = approval_fixture_from_setup(setup_quorum(2, 2), None);
    let member = &f.members[1];
    let original = member
        .fixed_held_session(&f.wallet, &f.txid)
        .unwrap()
        .unwrap();
    let bytes = original.manifest().encode().unwrap();
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let first = member.fixed_checked_bytes(&f.wallet, &bytes, 0).unwrap();
    for sample in 0..12 {
        let start = Instant::now();
        let decoded = crate::motion::sign_protocol::Manifest::decode(&bytes).unwrap();
        let direct = member.fixed_check_manifest(&f.wallet, decoded, 0).unwrap();
        let uncached_us = start.elapsed().as_micros();
        let start = Instant::now();
        let reused = member.fixed_checked_bytes(&f.wallet, &bytes, 0).unwrap();
        let reused_us = start.elapsed().as_micros();
        assert!(Arc::ptr_eq(&first, &reused));
        assert_eq!(direct.id(), reused.id());
        assert_eq!(direct.plan(1, &[3]), reused.plan(1, &[3]));
        eprintln!(
            "Public manifest cost: sample={sample} uncached_us={uncached_us} reused_us={reused_us}"
        );
    }
    assert!(capture.entries().is_empty());
    drop(f.members);
    for layout in f.layouts {
        std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
    }
}

/// Separate the public work repeated by the original application continuation.
/// Setup signs once; the measurement loop never approves or enters private work.
#[test]
#[ignore = "maximum active-payment public-cost diagnosis; not a timing or application gate"]
fn tally_manifest_cache_maximum_member_cost() {
    let (members, layouts, _, psbt) = setup_threshold(3);
    let (psbt, wallet) = largest_payment(&members, &psbt);
    let f = approval_fixture_from_setup_with_supply((members, layouts, wallet, psbt), None, 96);
    let member = &f.members[1];
    let original = member
        .fixed_held_session(&f.wallet, &f.txid)
        .unwrap()
        .unwrap();
    assert_eq!(original.profile().inputs, 32);
    assert_eq!(original.manifest().groups.len(), 6);
    let bytes = original.manifest().encode().unwrap();
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let first = member.fixed_checked_bytes(&f.wallet, &bytes, 0).unwrap();
    let policy =
        crate::table::fixed_proposing::PublicPolicy::load(&member.ledger, original.manifest())
            .unwrap();
    eprintln!("Maximum Member fixture: profile=frost-3of5 inputs=32 groups=6 samples=12");
    for sample in 0..12 {
        macro_rules! measure {
            ($phase:literal, $body:expr) => {{
                let start = Instant::now();
                let value = std::hint::black_box($body);
                eprintln!(
                    "Maximum Member cost: sample={sample} phase={} work_us={}",
                    $phase,
                    start.elapsed().as_micros()
                );
                value
            }};
        }
        let (id, observed) = measure!(
            "protected-manifest",
            member.ledger.fixed_session_manifest_observation(&f.txid, 0)
        )
        .unwrap()
        .unwrap();
        assert_eq!(id, original.id());
        assert_eq!(observed, bytes);
        let context = measure!(
            "fresh-context",
            member.fixed_context(&f.wallet, &original.manifest().proposal.psbt, 0)
        )
        .unwrap();
        assert!(context.matches_checked_context(&original));
        let held = measure!(
            "wallet-hold",
            member.frost_hold(&f.wallet, &original.manifest().proposal.psbt, &f.txid)
        )
        .unwrap();
        let key_context = measure!(
            "signing-context",
            crate::motion::signing_context::Context::for_policy(
                original.profile().clone(),
                member.identity.network,
                KeyPathPolicy::Frost(member.frost_policy().unwrap().clone()),
                &held,
            )
        )
        .unwrap();
        assert!(key_context.matches_checked_context(&original));
        assert!(
            measure!(
                "protected-policy",
                crate::table::fixed_proposing::PublicPolicy::load(
                    &member.ledger,
                    original.manifest()
                )
            )
            .unwrap()
                == policy
        );
        let reused = measure!(
            "cached-proof",
            member.fixed_checked_bytes(&f.wallet, &bytes, 0)
        )
        .unwrap();
        assert!(Arc::ptr_eq(&first, &reused));
        let held = measure!(
            "held-session",
            member.fixed_held_sessions(&f.wallet, &f.txid)
        )
        .unwrap();
        assert_eq!(held.len(), 1);
        assert!(Arc::ptr_eq(&first, &held[0]));
        let review = measure!("review", member.review_motion(&f.wallet, &f.txid)).unwrap();
        assert_eq!(review.txid(), f.txid);
        let snapshot = measure!("snapshot", member.snapshot_at(f.now));
        assert!(!snapshot.storage_pending && !snapshot.reopen_required);
    }
    assert!(capture.entries().is_empty());
    drop(f.members);
    for layout in f.layouts {
        std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
    }
}
