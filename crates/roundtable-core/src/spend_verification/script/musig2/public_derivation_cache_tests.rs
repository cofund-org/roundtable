use super::*;
use crate::spend_verification::script::musig2::{apply_plain_tweak, bip32_tweak, Cosigner, RangedMusig2};
use bitcoin::{
    bip32::{ChildNumber, DerivationPath, Fingerprint, Xpriv, Xpub},
    secp256k1::{PublicKey, Secp256k1},
    Network, ScriptBuf,
};

fn policy(offset: u8, network: Network) -> RangedMusig2 {
    let secp = Secp256k1::new();
    let path: DerivationPath = "m/48'/1'/0'/2'".parse().unwrap();
    let cosigners = (1..=20)
        .map(|seat| {
            let seed = offset + seat;
            let root = Xpriv::new_master(network, &[seed; 32]).unwrap();
            let account = root.derive_priv(&secp, &path).unwrap();
            Cosigner::new(
                Fingerprint::from([seed; 4]),
                path.clone(),
                Xpub::from_priv(&secp, &account),
            )
        })
        .collect();
    RangedMusig2::new(network, cosigners).unwrap()
}

// Reconstruct the previous algorithm from KeyAgg, not from either cached
// context. Bitcoin's own BIP32 and Taproot derivation independently check keys.
fn reference(p: &RangedMusig2, branch: Keychain, index: u32) -> KeyAggContext {
    let mut ctx = KeyAggContext::new(p.sorted_participant_keys().iter().copied()).unwrap();
    let (t0, chain_code) = bip32_tweak(&p.aggregate_xpub(), branch.index()).unwrap();
    ctx = apply_plain_tweak(ctx, t0).unwrap();
    let mid = Xpub {
        network: p.aggregate_xpub().network,
        depth: 1,
        parent_fingerprint: p.aggregate_xpub().fingerprint(),
        child_number: ChildNumber::from_normal_idx(branch.index()).unwrap(),
        public_key: ctx.aggregated_pubkey(),
        chain_code,
    };
    let (t1, _) = bip32_tweak(&mid, index).unwrap();
    apply_plain_tweak(ctx, t1).unwrap()
}
fn check(p: &RangedMusig2, branch: Keychain, index: u32) {
    let expected = reference(p, branch, index);
    let child = p
        .aggregate_xpub()
        .derive_pub(
            &Secp256k1::verification_only(),
            &[
                ChildNumber::from_normal_idx(branch.index()).unwrap(),
                ChildNumber::from_normal_idx(index).unwrap(),
            ],
        )
        .unwrap();
    let full: PublicKey = expected.aggregated_pubkey();
    assert_eq!(full, child.public_key);
    assert_eq!(
        p.bip32_context(branch, index).unwrap().serialize(),
        expected.serialize()
    );
    assert_eq!(
        p.internal_key(branch, index).unwrap(),
        child.public_key.x_only_public_key().0
    );
    let script = ScriptBuf::new_p2tr(
        &Secp256k1::verification_only(),
        child.public_key.x_only_public_key().0,
        None,
    );
    let signing = expected.with_unspendable_taproot_tweak().unwrap();
    assert_eq!(
        p.signing_context(branch, index).unwrap().serialize(),
        signing.serialize()
    );
    assert_eq!(p.script_pubkey(branch, index).unwrap(), script);
    // A second use must retain the entire parity/tweak context, not just the
    // final x-only key. Equality of serialized KeyAgg state covers both.
    assert_eq!(
        p.signing_context(branch, index).unwrap().serialize(),
        signing.serialize()
    );
    assert_eq!(p.address(branch, index).unwrap().script_pubkey(), script);
}

#[test]
fn musig_public_derivations_keep_full_context_and_policy_scope() {
    let p = policy(0, Network::Regtest);
    let cloned = p.clone();
    let cold = policy(0, Network::Regtest);
    let other = policy(30, Network::Regtest);
    let other_network = policy(0, Network::Signet);
    let reversed = RangedMusig2::new(
        Network::Regtest,
        p.account_cosigners().iter().rev().cloned().collect(),
    )
    .unwrap();
    let before = format!("{p:?}");
    for branch in [Keychain::External, Keychain::Internal] {
        for index in [0, 1, 255, 256, 100_000, 0x7fff_ffff] {
            for current in [&p, &cloned, &other, &other_network, &reversed] {
                check(current, branch, index);
            }
            assert_ne!(
                p.script_pubkey(branch, index).unwrap(),
                other.script_pubkey(branch, index).unwrap()
            );
            assert_eq!(
                p.signing_context(branch, index).unwrap().serialize(),
                reversed.signing_context(branch, index).unwrap().serialize()
            );
        }
    }
    assert!(std::sync::Arc::ptr_eq(
        &p.public_derivations,
        &cloned.public_derivations
    ));
    assert!(!std::sync::Arc::ptr_eq(
        &p.public_derivations,
        &cold.public_derivations
    ));
    assert!(!std::sync::Arc::ptr_eq(
        &p.public_derivations,
        &reversed.public_derivations
    ));
    assert_eq!(p, cold);
    assert_ne!(p, other);
    assert_ne!(p, other_network);
    assert_ne!(p, reversed);
    assert_eq!(format!("{p:?}"), before);
    let original = p
        .signing_context(Keychain::External, 256)
        .unwrap()
        .serialize();
    let changed = cloned
        .signing_context(Keychain::External, 256)
        .unwrap()
        .with_unspendable_taproot_tweak()
        .unwrap();
    assert_ne!(changed.serialize(), original);
    assert_eq!(
        p.signing_context(Keychain::External, 256)
            .unwrap()
            .serialize(),
        original
    );
}

#[test]
fn musig_public_derivations_bound_eviction_and_refuse_hardened_indexes() {
    let p = policy(0, Network::Regtest);
    let first = p
        .signing_context(Keychain::External, 0)
        .unwrap()
        .serialize();
    for index in 1..=MAX_ENTRIES as u32 + 1 {
        for branch in [Keychain::External, Keychain::Internal] {
            check(&p, branch, index);
            assert!(p.public_derivations.0.lock().unwrap().len() <= MAX_ENTRIES);
        }
    }
    assert!(p
        .public_derivations
        .bip32(Keychain::External, 0)
        .unwrap()
        .is_none());
    assert_eq!(
        p.signing_context(Keychain::External, 0)
            .unwrap()
            .serialize(),
        first
    );
    let paths = || {
        p.public_derivations
            .0
            .lock()
            .unwrap()
            .iter()
            .map(|e| e.path)
            .collect::<Vec<_>>()
    };
    let before = paths();
    for branch in [Keychain::External, Keychain::Internal] {
        for index in [1 << 31, u32::MAX] {
            assert_eq!(p.internal_key(branch, index), Err(Musig2Error::Invalid));
            assert_eq!(
                p.signing_context(branch, index).err(),
                Some(Musig2Error::Invalid)
            );
            assert_eq!(p.script_pubkey(branch, index), Err(Musig2Error::Invalid));
        }
    }
    assert_eq!(paths(), before);
}

#[test]
fn musig_public_derivations_concurrent_clones_match_cold_reference() {
    let p = policy(0, Network::Regtest);
    let workers = (0..4)
        .map(|offset| {
            let p = p.clone();
            std::thread::spawn(move || {
                for index in 0..70 {
                    check(
                        &p,
                        if index % 2 == 0 {
                            Keychain::External
                        } else {
                            Keychain::Internal
                        },
                        index + offset * 40,
                    );
                }
            })
        })
        .collect::<Vec<_>>();
    for worker in workers {
        worker.join().unwrap();
    }
    assert!(p.public_derivations.0.lock().unwrap().len() <= MAX_ENTRIES);
    check(&p, Keychain::External, 0);
}

#[test]
fn musig_public_derivations_poison_refuses_and_reconstruction_is_independent() {
    let p = policy(0, Network::Regtest);
    let before = format!("{p:?}");
    let cache = p.public_derivations.clone();
    assert!(std::thread::spawn(move || {
        let _guard = cache.0.lock().unwrap();
        panic!("deliberate public-cache poison");
    })
    .join()
    .is_err());
    assert_eq!(
        p.internal_key(Keychain::External, 0),
        Err(Musig2Error::Invalid)
    );
    assert_eq!(
        p.signing_context(Keychain::External, 0).err(),
        Some(Musig2Error::Invalid)
    );
    assert_eq!(
        p.script_pubkey(Keychain::External, 0),
        Err(Musig2Error::Invalid)
    );
    assert_eq!(format!("{p:?}"), before);
    let independent = policy(0, Network::Regtest);
    assert_eq!(p, independent);
    check(&independent, Keychain::External, 0);
}
