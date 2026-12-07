use super::*;
use crate::spend_verification::script::frost::{RangedFrost, TapTweakHash};
use bitcoin::{
    bip32::ChildNumber,
    hashes::Hash,
    secp256k1::{PublicKey, Secp256k1, SecretKey},
    Network, ScriptBuf,
};
use crate::spend_verification::frost::ThresholdInfo;

fn policy(root: u8, network: Network) -> RangedFrost {
    let point = |value| {
        let mut scalar = [0; 32];
        scalar[31] = value;
        PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&scalar).unwrap())
            .serialize()
    };
    let threshold =
        ThresholdInfo::new(2, point(root), vec![point(root + 11), point(root + 22)]).unwrap();
    RangedFrost::new(network, threshold).unwrap()
}

fn check_reference(policy: &RangedFrost, branch: Keychain, index: u32) {
    let secp = Secp256k1::verification_only();
    let reference = policy
        .group_xpub()
        .derive_pub(
            &secp,
            &[
                ChildNumber::from_normal_idx(branch.index()).unwrap(),
                ChildNumber::from_normal_idx(index).unwrap(),
            ],
        )
        .unwrap();
    let (child, mut tweaks) = policy.derive_children_uncached(branch, index).unwrap();
    assert_eq!(child, reference);
    assert_eq!(
        policy.derive_children(branch, index).unwrap(),
        (child, tweaks.clone())
    );
    let internal = reference.public_key.x_only_public_key().0;
    assert_eq!(policy.internal_key(branch, index).unwrap(), internal);
    let script = ScriptBuf::new_p2tr(&secp, internal, None);
    assert_eq!(policy.script_pubkey(branch, index).unwrap(), script);
    tweaks.push(Tweak {
        scalar: TapTweakHash::from_key_and_tweak(internal, None).to_byte_array(),
        xonly: true,
    });
    let expected = crate::spend_verification::frost::tweaked_key(policy.threshold_info().root(), &tweaks).unwrap();
    let actual = policy.signing_tweaks_and_key(branch, index).unwrap();
    assert_eq!(actual, (tweaks.clone(), expected));
    assert_eq!(policy.signing_tweaks(branch, index).unwrap(), tweaks);
    // Warm output, full key parity, offsets and address still match the cold
    // original algorithm and independent Bitcoin child/script calculations.
    assert_eq!(
        policy.signing_tweaks_and_key(branch, index).unwrap(),
        actual
    );
    assert_eq!(policy.script_pubkey(branch, index).unwrap(), script);
    assert_eq!(
        policy.address(branch, index).unwrap().script_pubkey(),
        script
    );
}

#[test]
fn public_derivations_remain_policy_scoped_and_return_independent_values() {
    let first = policy(7, Network::Regtest);
    let cloned = first.clone();
    let cold = policy(7, Network::Regtest);
    let other_root = policy(9, Network::Regtest);
    let other_network = policy(7, Network::Signet);
    let before = format!("{first:?}");
    for branch in [Keychain::External, Keychain::Internal] {
        for index in [0, 1, 255, 256, 100_000, 0x7fff_ffff] {
            check_reference(&first, branch, index);
            check_reference(&cloned, branch, index);
            check_reference(&other_root, branch, index);
            check_reference(&other_network, branch, index);
            assert_ne!(
                first.script_pubkey(branch, index).unwrap(),
                other_root.script_pubkey(branch, index).unwrap()
            );
        }
    }
    assert!(std::sync::Arc::ptr_eq(
        &first.public_derivations,
        &cloned.public_derivations
    ));
    assert!(!std::sync::Arc::ptr_eq(
        &first.public_derivations,
        &cold.public_derivations
    ));
    assert_eq!(first, cold);
    assert_ne!(first, other_root);
    assert_ne!(first, other_network);
    assert_eq!(format!("{first:?}"), before);
    let original = first
        .signing_tweaks_and_key(Keychain::External, 256)
        .unwrap();
    let (mut tweaks, mut key) = cloned
        .signing_tweaks_and_key(Keychain::External, 256)
        .unwrap();
    tweaks[0].scalar[0] ^= 1;
    key[0] ^= 1;
    assert_ne!((tweaks, key), original);
    assert_eq!(
        first
            .signing_tweaks_and_key(Keychain::External, 256)
            .unwrap(),
        original
    );
}

#[test]
fn public_derivations_bound_eviction_and_keep_exact_index_refusals() {
    let p = policy(7, Network::Regtest);
    let original = p.signing_tweaks_and_key(Keychain::External, 0).unwrap();
    for index in 1..=MAX_ENTRIES as u32 + 1 {
        for branch in [Keychain::External, Keychain::Internal] {
            check_reference(&p, branch, index);
            assert!(p.public_derivations.0.lock().unwrap().len() <= MAX_ENTRIES);
        }
    }
    assert!(p
        .public_derivations
        .children(Keychain::External, 0)
        .unwrap()
        .is_none());
    assert_eq!(
        p.signing_tweaks_and_key(Keychain::External, 0).unwrap(),
        original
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
            assert_eq!(p.internal_key(branch, index), Err(FrostError::Derivation));
            assert_eq!(p.output_key(branch, index), Err(FrostError::Derivation));
            assert_eq!(
                p.signing_tweaks_and_key(branch, index),
                Err(FrostError::Derivation)
            );
        }
    }
    assert_eq!(paths(), before, "failed derivations are never retained");
}

#[test]
fn public_derivations_concurrent_clones_keep_independent_reference_results() {
    let p = policy(7, Network::Regtest);
    let workers = (0..4)
        .map(|offset| {
            let p = p.clone();
            std::thread::spawn(move || {
                for index in 0..80 {
                    let branch = if index % 2 == 0 {
                        Keychain::External
                    } else {
                        Keychain::Internal
                    };
                    check_reference(&p, branch, index + offset * 40);
                }
            })
        })
        .collect::<Vec<_>>();
    for worker in workers {
        worker.join().unwrap();
    }
    assert!(p.public_derivations.0.lock().unwrap().len() <= MAX_ENTRIES);
    check_reference(&p, Keychain::External, 0);
}

#[test]
fn public_derivations_poison_refuses_without_changing_policy_diagnostics() {
    let p = policy(7, Network::Regtest);
    let before = format!("{p:?}");
    let cache = p.public_derivations.clone();
    assert!(std::thread::spawn(move || {
        let _guard = cache.0.lock().unwrap();
        panic!("deliberately poison public memo storage");
    })
    .join()
    .is_err());
    assert_eq!(
        p.output_key(Keychain::External, 0),
        Err(FrostError::Derivation)
    );
    assert_eq!(
        p.signing_tweaks_and_key(Keychain::External, 0),
        Err(FrostError::Derivation)
    );
    assert_eq!(format!("{p:?}"), before);
    let reopened = policy(7, Network::Regtest);
    assert_eq!(p, reopened);
    check_reference(&reopened, Keychain::External, 0);
}
