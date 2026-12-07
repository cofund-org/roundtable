use super::*;
use crate::motion::nonce_window::{Descriptor, Scope, WindowId};
use crate::motion::sign_protocol::Contribution;
use crate::motion::signing_layout::NonceRef;
use crate::table::seams::{ResolvedInput, WalletView};
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Keypair, Message, Secp256k1};
use bitcoin::{
    absolute, transaction, Amount, OutPoint, ScriptBuf, Sequence, TxIn, TxOut, Txid, Witness,
};

#[cfg(any(test, feature = "test-support"))]
#[path = "signing_private_crash_tests.rs"]
mod private_crash_tests;

#[path = "signing_capacity_tests.rs"]
mod capacity_tests;

#[cfg(any(test, feature = "test-support"))]
#[path = "signing_proposer_crash_tests.rs"]
mod proposer_crash_tests;

#[cfg(any(test, feature = "test-support"))]
#[path = "signing_approval_recovery_tests.rs"]
mod approval_recovery_tests;

fn scalar(value: u32) -> SecretKey {
    let mut bytes = [0; 32];
    bytes[28..].copy_from_slice(&value.to_be_bytes());
    SecretKey::from_slice(&bytes).unwrap()
}
struct Coins(Vec<ResolvedInput>);
impl WalletView for Coins {
    fn resolve(&self, outpoint: &OutPoint) -> Option<ResolvedInput> {
        self.0.iter().find(|i| i.outpoint == *outpoint).cloned()
    }
}
struct FixedEntropy(u8);
impl Entropy for FixedEntropy {
    fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
        bytes.fill(self.0);
        Some(())
    }
}
enum Keys {
    Musig2(Vec<SecretKey>),
    Frost(Vec<roundtable_core::spend_verification::frost::SecretShare>),
}
impl Keys {
    fn secret(&self, seat: u8) -> Secret<'_> {
        match self {
            Self::Musig2(keys) => Secret::Musig2(&keys[usize::from(seat)]),
            Self::Frost(keys) => Secret::Frost(&keys[usize::from(seat)]),
        }
    }
}
struct Rig {
    context: Context,
    keys: Keys,
    owners: Vec<SecretKey>,
    proposal: Proposal,
    offers: Vec<Offer>,
    layout: Vec<LayoutGroup>,
    nonces: BTreeMap<(u8, WindowId, u8), Nonce>,
}

fn payment(inputs: u8, script: impl Fn(u32) -> ScriptBuf) -> (Coins, Psbt) {
    let coins = Coins(
        (0..inputs)
            .map(|i| ResolvedInput {
                outpoint: OutPoint {
                    txid: Txid::from_byte_array([i + 1; 32]),
                    vout: 0,
                },
                txout: TxOut {
                    value: Amount::from_sat(10_000),
                    script_pubkey: script(u32::from(i) + 3),
                },
                keychain: Keychain::External,
                derivation_index: u32::from(i) + 3,
            })
            .collect(),
    );
    let mut script = vec![0, 20];
    script.extend([42; 20]);
    let tx = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: coins
            .0
            .iter()
            .map(|i| TxIn {
                previous_output: i.outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            })
            .collect(),
        output: vec![TxOut {
            value: Amount::from_sat(u64::from(inputs) * 9_000),
            script_pubkey: ScriptBuf::from_bytes(script),
        }],
    };
    (coins, Psbt::from_unsigned_tx(tx).unwrap())
}

fn fixture(scheme: Scheme, n: u8, threshold: u8, proposer: u8, inputs: u8) -> Rig {
    crate::table::nonce_marker::ensure_for_this_thread();
    let secp = Secp256k1::new();
    let owners = (0..n)
        .map(|i| scalar(1000 + u32::from(i)))
        .collect::<Vec<_>>();
    let profile = Profile {
        wallet: [1; 32],
        configuration: [2; 32],
        owners: owners
            .iter()
            .map(|k| k.x_only_public_key(&secp).0.serialize())
            .collect(),
        scheme,
        threshold,
        proposer,
        inputs,
    };
    let (context, keys, psbt) = match scheme {
        Scheme::Musig2 => {
            use bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
            let accounts = (0..n)
                .map(|i| Xpriv::new_master(bitcoin::Network::Regtest, &[i + 1; 32]).unwrap())
                .collect::<Vec<_>>();
            let cosigners = accounts
                .iter()
                .map(|a| {
                    roundtable_core::spend_verification::script::Cosigner::new(
                        a.fingerprint(&secp),
                        DerivationPath::default(),
                        Xpub::from_priv(&secp, a),
                    )
                })
                .collect();
            let policy = musig2::RangedMusig2::new(bitcoin::Network::Regtest, cosigners).unwrap();
            let (coins, psbt) = payment(inputs, |i| {
                policy.script_pubkey(Keychain::External, i).unwrap()
            });
            let held = super::super::musig2::hold(
                &policy,
                &coins,
                &psbt.serialize(),
                &psbt.unsigned_tx.compute_txid(),
            )
            .unwrap();
            let context = Context::for_policy(
                profile,
                crate::Network::Regtest,
                KeyPathPolicy::Musig2(policy.clone()),
                &held,
            )
            .unwrap();
            (
                context,
                Keys::Musig2(accounts.into_iter().map(|a| a.private_key).collect()),
                held.psbt,
            )
        }
        Scheme::Frost => {
            let shares = (1..=n)
                .map(|x| {
                    7 + 11 * u32::from(x)
                        + if threshold == 3 {
                            13 * u32::from(x).pow(2)
                        } else {
                            0
                        }
                })
                .collect::<Vec<_>>();
            let info = roundtable_core::spend_verification::frost::ThresholdInfo::new(
                u32::from(threshold),
                PublicKey::from_secret_key(&secp, &scalar(7)).serialize(),
                shares
                    .iter()
                    .map(|s| PublicKey::from_secret_key(&secp, &scalar(*s)).serialize())
                    .collect(),
            )
            .unwrap();
            let policy = roundtable_core::spend_verification::script::frost::RangedFrost::new(
                bitcoin::Network::Regtest,
                info,
            )
            .unwrap();
            let (coins, psbt) = payment(inputs, |i| {
                policy.script_pubkey(Keychain::External, i).unwrap()
            });
            let held = super::super::frost::hold(
                &policy,
                &coins,
                &psbt.serialize(),
                &psbt.unsigned_tx.compute_txid(),
            )
            .unwrap();
            let context = Context::for_policy(
                profile,
                crate::Network::Regtest,
                KeyPathPolicy::Frost(policy.clone()),
                &held,
            )
            .unwrap();
            (
                context,
                Keys::Frost(
                    shares
                        .iter()
                        .map(|s| {
                            roundtable_core::spend_verification::frost::SecretShare::from_bytes(
                                scalar(*s).secret_bytes(),
                            )
                            .unwrap()
                        })
                        .collect(),
                ),
                held.psbt,
            )
        }
    };
    let masks = context.profile.groups().unwrap();
    let mut nonces = BTreeMap::new();
    let mut offers = Vec::new();
    let mut seat_offers = BTreeMap::new();
    for seat in 0..n {
        if seat == proposer {
            continue;
        }
        let needed = masks.iter().filter(|g| *g & (1 << seat) != 0).count() * usize::from(inputs);
        let mut references = Vec::new();
        for window in 0..needed.div_ceil(32) {
            let count = (needed - window * 32).min(32);
            let descriptor = Descriptor {
                scope: Scope {
                    wallet: context.profile.wallet,
                    configuration: context.profile.configuration,
                    owner: context.profile.owners[usize::from(seat)],
                    proposer,
                    scheme,
                },
                installation: [seat + 1; 32],
                generation: window as u64 + 1,
                salt: [3; 32],
                count: count as u8,
            };
            let mut public = Vec::new();
            for index in 0..count as u8 {
                let mut extra = descriptor.commitment().to_vec();
                extra.push(index);
                let seed = sign_protocol::digest(b"test-only-preprocessing", &extra);
                let nonce = match (&keys, &context.backend) {
                    (Keys::Musig2(keys), KeyPathPolicy::Musig2(_)) => {
                        Nonce::Musig2(keys[usize::from(seat)].nonce(seed, &extra, None).unwrap())
                    }
                    (Keys::Frost(keys), KeyPathPolicy::Frost(policy)) => Nonce::Frost(
                        {
                            let mut group = policy.threshold_info().root();
                            group[0] = 2;
                            keys[usize::from(seat)].nonce(seed, &extra, group, None)
                        }
                        .unwrap(),
                    ),
                    #[allow(unreachable_patterns)]
                    _ => unreachable!(),
                };
                public.push(nonce.public());
                nonces.insert((seat, descriptor.id(), index), nonce);
            }
            let mut offer = Offer {
                descriptor,
                nonces: public,
                signature: [0; 64],
            };
            offer.signature = secp
                .sign_schnorr_no_aux_rand(
                    &Message::from_digest(offer.commitment().unwrap()),
                    &Keypair::from_secret_key(&secp, &owners[usize::from(seat)]),
                )
                .serialize();
            for index in 0..count as u8 {
                references.push(NonceRef {
                    offer: offers.len() as u8,
                    index,
                });
            }
            offers.push(offer);
        }
        seat_offers.insert(seat, (references, 0usize));
    }
    let mut layout = Vec::new();
    for mask in masks {
        let mut rows = Vec::new();
        for _ in 0..inputs {
            let mut row = Vec::new();
            for seat in 0..n {
                if seat == proposer || mask & (1 << seat) == 0 {
                    continue;
                }
                let (references, index) = seat_offers.get_mut(&seat).unwrap();
                row.push(references[*index]);
                *index += 1;
            }
            rows.push(row);
        }
        layout.push(LayoutGroup { mask, inputs: rows });
    }
    Rig {
        context,
        keys,
        owners,
        proposal: Proposal {
            proposer,
            psbt: psbt.serialize(),
            origin_stamp: vec![1],
            memo: String::new(),
            replaces: None,
        },
        offers,
        layout,
        nonces,
    }
}

fn propose(rig: &Rig) -> Checked {
    rig.context
        .propose(
            rig.proposal.clone(),
            rig.offers.clone(),
            rig.layout.clone(),
            rig.keys.secret(rig.context.profile.proposer),
            &mut FixedEntropy(7),
        )
        .unwrap()
}

// A primitive-boundary test helper only. Production approval signing will be
// exposed through the durable act store, not through this unfenced helper.
fn approve(rig: &mut Rig, checked: &Checked, author: u8) -> Approval {
    let mut contributions = Vec::new();
    for group in &checked.manifest.groups {
        if group.mask & (1 << author) == 0 {
            continue;
        }
        let position = (0..author)
            .filter(|s| *s != checked.profile.proposer && group.mask & (1 << s) != 0)
            .count();
        let mut partials = Vec::new();
        for (input, row) in group.inputs.iter().enumerate() {
            let r = row.others[position];
            let offer = &checked.manifest.offers[usize::from(r.offer)];
            let nonce = rig
                .nonces
                .remove(&(author, offer.id().unwrap(), r.index))
                .unwrap();
            partials.push(
                checked.sessions[&(group.mask, input as u8)]
                    .sign(author, nonce)
                    .unwrap(),
            );
        }
        contributions.push(Contribution {
            group: group.mask,
            partials,
        });
    }
    Approval {
        manifest: checked.id,
        author,
        contributions,
    }
}

fn verify_final(context: &Context, signatures: &[[u8; 64]]) {
    assert_eq!(signatures.len(), context.inputs.len());
    let secp = Secp256k1::verification_only();
    for (i, sig) in context.inputs.iter().zip(signatures) {
        let key = match &context.backend {
            KeyPathPolicy::Musig2(p) => {
                let key: PublicKey = p
                    .signing_context(i.keychain, i.index)
                    .unwrap()
                    .aggregated_pubkey();
                key.x_only_public_key().0
            }
            KeyPathPolicy::Frost(p) => p.output_key(i.keychain, i.index).unwrap(),
        };
        secp.verify_schnorr(
            &bitcoin::secp256k1::schnorr::Signature::from_slice(sig).unwrap(),
            &Message::from_digest(i.message),
            &key,
        )
        .unwrap();
    }
}

#[test]
fn musig2_proposer_signs_first_and_all_other_seats_send_one_complete_approval() {
    for n in [2, 3, 5] {
        for proposer in 0..n {
            let mut rig = fixture(Scheme::Musig2, n, n, proposer, 2);
            let (tally_policy, checked) = tally_manifest_tests::tally_proposal(&mut rig);
            assert!(checked.aggregate(&[]).unwrap().is_none());
            // The receiver rebuilds contexts from the immutable wire object.
            let receiver = rig
                .context
                .check_tally(Manifest::decode(&checked.manifest.encode().unwrap()).unwrap(), proposer, &tally_policy)
                .unwrap();
            let mut approvals = Vec::new();
            for seat in (0..n).rev().filter(|s| *s != proposer) {
                let a = approve(&mut rig, &checked, seat);
                let a = Approval::decode(&a.encode().unwrap()).unwrap();
                approvals.push(receiver.verify_approval(a, seat).unwrap());
            }
            verify_final(
                &rig.context,
                &receiver.aggregate(&approvals).unwrap().unwrap(),
            );
            assert!(
                rig.nonces.is_empty(),
                "every approver nonce was moved exactly once"
            );
        }
    }
}

#[test]
fn twenty_member_musig2_verifies_and_aggregates_without_a_live_proposer() {
    let mut rig = fixture(Scheme::Musig2, 20, 20, 19, 1);
    let (_, checked) = tally_manifest_tests::tally_proposal(&mut rig);
    let mut approvals = Vec::new();
    for seat in 0..19 {
        let a = approve(&mut rig, &checked, seat);
        approvals.push(checked.verify_approval(a, seat).unwrap());
    }
    verify_final(
        &rig.context,
        &checked.aggregate(&approvals).unwrap().unwrap(),
    );
    assert!(rig.nonces.is_empty());
}

#[test]
fn every_frost_threshold_subset_with_the_proposer_finishes_without_other_members() {
    for (n, t) in [(2, 2), (3, 2), (5, 3)] {
        for proposer in 0..n {
            for subset in 0u32..1 << n {
                if subset.count_ones() != u32::from(t) || subset & (1 << proposer) == 0 {
                    continue;
                }
                let mut rig = fixture(Scheme::Frost, n, t, proposer, 1);
                let (tally_policy, checked) = tally_manifest_tests::tally_proposal(&mut rig);
                let receiver = rig
                    .context
                    .check_tally(Manifest::decode(&checked.manifest.encode().unwrap()).unwrap(), proposer, &tally_policy)
                    .unwrap();
                let mut approvals = Vec::new();
                for seat in (0..n)
                    .rev()
                    .filter(|s| *s != proposer && subset & (1 << s) != 0)
                {
                    let a = approve(&mut rig, &checked, seat);
                    approvals.push(
                        receiver
                            .verify_approval(Approval::decode(&a.encode().unwrap()).unwrap(), seat)
                            .unwrap(),
                    );
                }
                verify_final(
                    &rig.context,
                    &receiver.aggregate(&approvals).unwrap().unwrap(),
                );
                assert!(
                    rig.nonces
                        .keys()
                        .all(|(seat, _, _)| subset & (1 << seat) == 0),
                    "only the offline members retain unused test nonces"
                );
            }
        }
    }
}

#[test]
fn multi_input_frost_uses_local_coin_facts_and_one_approval_per_member() {
    let mut rig = fixture(Scheme::Frost, 5, 3, 2, 2);
    let (tally_policy, checked) = tally_manifest_tests::tally_proposal(&mut rig);
    let mut approvals = Vec::new();
    for seat in [4, 0] {
        let a = approve(&mut rig, &checked, seat);
        approvals.push(checked.verify_approval(a, seat).unwrap());
    }
    verify_final(
        &rig.context,
        &checked.aggregate(&approvals).unwrap().unwrap(),
    );
    let KeyPathPolicy::Frost(policy) = &rig.context.backend else {
        unreachable!()
    };
    let (mut coins, _) = payment(2, |i| policy.script_pubkey(Keychain::External, i).unwrap());
    coins.0[0].txout.value = Amount::from_sat(10_001);
    let psbt = Psbt::deserialize(&rig.proposal.psbt).unwrap();
    let held = super::super::frost::hold(
        policy,
        &coins,
        &rig.proposal.psbt,
        &psbt.unsigned_tx.compute_txid(),
    )
    .unwrap();
    let different = Context::for_policy(
        rig.context.profile.clone(),
        crate::Network::Regtest,
        KeyPathPolicy::Frost(policy.clone()),
        &held,
    )
    .unwrap();
    assert_ne!(different.facts(), rig.context.facts());
    assert!(
        matches!(different.check_tally(checked.manifest, 2, &tally_policy), Err(Error::Crypto)),
        "peer PSBT input amounts must not replace this wallet's coin facts"
    );
}

#[test]
fn altered_payment_or_proposer_partial_is_rejected_before_approval() {
    let mut rig = fixture(Scheme::Musig2, 2, 2, 0, 1);
    let (tally_policy, checked) = tally_manifest_tests::tally_proposal(&mut rig);
    let mut changed = checked.manifest.clone();
    changed.groups[0].inputs[0].proposer_partial[0] ^= 1;
    assert!(matches!(rig.context.check_tally(changed, 0, &tally_policy), Err(Error::Crypto)));
    let mut changed = checked.manifest.clone();
    let mut psbt = Psbt::deserialize(&changed.proposal.psbt).unwrap();
    psbt.unsigned_tx.output[0].value = Amount::from_sat(8999);
    changed.proposal.psbt = psbt.serialize();
    assert!(matches!(rig.context.check_tally(changed, 0, &tally_policy), Err(Error::Binding)));
    assert!(rig.context.check_tally(checked.manifest, 1, &tally_policy).is_err());
}

#[test]
fn bad_shares_wrong_authors_and_other_manifests_do_not_count() {
    let mut rig = fixture(Scheme::Musig2, 3, 3, 0, 1);
    let (policy, offers) = tally_manifest_tests::preprocessing(&mut rig);
    let plan = rig.context.prepare_tally_proposal(
        rig.proposal.clone(), offers, rig.layout.clone(), &policy,
        &tally_supply_tests::chain_view(100, &[100]),
    ).unwrap();
    let checked = rig.context.produce(&plan, rig.keys.secret(0), &mut FixedEntropy(7)).unwrap();
    let first = approve(&mut rig, &checked, 1);
    assert!(checked.verify_approval(first.clone(), 2).is_err());
    let mut changed = first.clone();
    changed.contributions[0].partials[0][0] ^= 1;
    assert!(checked.verify_approval(changed, 1).is_err());
    let good = checked.verify_approval(first, 1).unwrap();
    assert!(checked.aggregate(&[good]).unwrap().is_none());
    let second = approve(&mut rig, &checked, 2);
    let good = checked.verify_approval(second, 2).unwrap();
    let other = rig.context.produce(&plan, rig.keys.secret(0), &mut FixedEntropy(8)).unwrap();
    assert_ne!(checked.id(), other.id());
    assert!(other.aggregate(&[good]).is_err());
}

#[test]
fn repeated_rng_output_still_binds_the_proposers_nonce_to_the_other_nonces() {
    let mut rig = fixture(Scheme::Musig2, 2, 2, 0, 1);
    let first = propose(&rig);
    let key = match &rig.keys {
        Keys::Musig2(keys) => keys[1],
        _ => unreachable!(),
    };
    let replacement = musig2::pooled_secnonce([77; 32], key, b"different owner preprocessing");
    rig.offers[0].nonces[0] = musig2::public_nonce(&replacement);
    let secp = Secp256k1::new();
    rig.offers[0].signature = secp
        .sign_schnorr_no_aux_rand(
            &Message::from_digest(rig.offers[0].commitment().unwrap()),
            &Keypair::from_secret_key(&secp, &rig.owners[1]),
        )
        .serialize();
    let second = propose(&rig);
    assert_ne!(
        first.manifest.groups[0].inputs[0].proposer_nonce,
        second.manifest.groups[0].inputs[0].proposer_nonce
    );
    assert_ne!(
        first.manifest.groups[0].inputs[0].proposer_partial,
        second.manifest.groups[0].inputs[0].proposer_partial
    );
}

#[test]
fn entropy_failure_returns_no_proposal_or_partial_prefix() {
    struct NoEntropy;
    impl Entropy for NoEntropy {
        fn fill(&mut self, _: &mut [u8]) -> Option<()> {
            None
        }
    }
    let schemes = [
        Scheme::Musig2,
        Scheme::Frost,
    ];
    for scheme in schemes {
        let rig = fixture(scheme, 2, 2, 0, 2);
        assert!(matches!(
            rig.context.propose(
                rig.proposal,
                rig.offers,
                rig.layout,
                rig.keys.secret(0),
                &mut NoEntropy
            ),
            Err(Error::Entropy)
        ));
    }
}

fn factory(rig: &Rig, author: u8) -> Preprocessor<'_> {
    match (&rig.context.backend, &rig.keys) {
        (KeyPathPolicy::Musig2(policy), Keys::Musig2(keys)) => Preprocessor::musig2(
            policy,
            author,
            &rig.owners[usize::from(author)],
            &keys[usize::from(author)],
        ),
        (KeyPathPolicy::Frost(policy), Keys::Frost(keys)) => Preprocessor::frost(
            policy,
            author,
            &rig.owners[usize::from(author)],
            &keys[usize::from(author)],
        ),
        #[allow(unreachable_patterns)]
        _ => unreachable!(),
    }
}

fn durable_rig(
    scheme: Scheme,
    label: &str,
) -> (
    Rig,
    Checked,
    crate::table::seams::StoreLayout,
    crate::store::orderings::Ledger,
    crate::table::nonce_marker::MemoryMarker,
) {
    durable_rig_with_authority(scheme, label, true)
}

fn durable_rig_with_authority(
    scheme: Scheme,
    label: &str,
    authorize: bool,
) -> (
    Rig,
    Checked,
    crate::table::seams::StoreLayout,
    crate::store::orderings::Ledger,
    crate::table::nonce_marker::MemoryMarker,
) {
    let (n, t) = if scheme == Scheme::Musig2 {
        (2, 2)
    } else {
        (5, 3)
    };
    durable_rig_shape(scheme, label, authorize, n, t, 1)
}
fn durable_rig_shape(
    scheme: Scheme,
    label: &str,
    authorize: bool,
    n: u8,
    t: u8,
    inputs: u8,
) -> (
    Rig,
    Checked,
    crate::table::seams::StoreLayout,
    crate::store::orderings::Ledger,
    crate::table::nonce_marker::MemoryMarker,
) {
    use crate::store::{
        latch::LatchState,
        orderings::Ledger,
        proposals::{ExactAuthorization, OriginTerms},
    };
    use crate::table::{member::OsEntropy, nonce_marker::MemoryMarker, seams::StoreLayout};
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let mut rig = fixture(scheme, n, t, 0, inputs);
    let root = std::env::temp_dir().join(format!(
        "mdk-fixed-act-{label}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&root).unwrap();
    let layout = StoreLayout::beside(&root, "member");
    let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    ledger.test_wallet_context(rig.context.profile.wallet, t, n);
    ledger
        .select_proposal_policy(rig.context.profile.configuration)
        .unwrap();
    let marker = MemoryMarker::default();
    crate::table::nonce_marker::install_for_this_thread(std::sync::Arc::new(marker.clone()));
    let own = rig
        .offers
        .iter()
        .position(|o| o.descriptor.scope.owner == rig.context.profile.owners[1])
        .unwrap();
    let d = &rig.offers[own].descriptor;
    let descriptor =
        crate::table::nonce_windows::open(&mut ledger, &marker, d.scope.clone(), d.salt, d.count)
            .unwrap();
    rig.offers[own] = factory(&rig, 1).offer(descriptor).unwrap();
    let checked = propose(&rig);
    let txid = checked.manifest.proposal.txid().unwrap();
    if !authorize {
        drop(ledger);
        std::fs::copy(
            &layout.database,
            layout.database.with_extension("before-motion.db"),
        )
        .unwrap();
        ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    }
    let header = crate::motion::header::Header {
        txid,
        memo: String::new(),
        proposer_slot: 0,
        replaces: None,
    };
    let identity =
        crate::table::proposal_lifecycle::payment_identity(rig.context.profile.configuration, txid);
    ledger
        .prepare_motion_with_origin(
            &header,
            &rig.proposal.psbt,
            &OriginTerms {
                proof: vec![2; 166],
                terms_id: identity,
                header_digest: identity,
            },
        )
        .unwrap();
    let psbt = Psbt::deserialize(&rig.proposal.psbt).unwrap();
    if authorize {
        ledger
            .fixed_prepare_signing_payment(txid, checked.profile(), checked.baseline(), 1)
            .unwrap();
        crate::table::fixed_proposing::authorize_payment(
            &mut ledger,
            &ExactAuthorization {
                txid,
                outpoints: psbt
                    .unsigned_tx
                    .input
                    .iter()
                    .map(|i| i.previous_output)
                    .collect(),
                baseline_commitment: checked.baseline(),
                review_commitment: checked.review_commitment(),
                terms_id: Some(identity),
                incarnation: 1,
                recovered: false,
                state: LatchState::Signing,
            },
        )
        .unwrap();
    }
    ledger.musig2_chain_checked(txid, true);
    (rig, checked, layout, ledger, marker)
}

fn own_groups(checked: &Checked, author: u8) -> Vec<u32> {
    checked
        .manifest
        .groups
        .iter()
        .filter(|g| g.mask & (1 << author) != 0)
        .map(|g| g.mask)
        .collect()
}

#[test]
fn durable_approval_claims_then_saves_and_reopens_without_signing_again() {
    use crate::store::orderings::Ledger;
    use crate::table::member::OsEntropy;
    let (rig, checked, layout, mut ledger, marker) = durable_rig(Scheme::Musig2, "reopen");
    let groups = own_groups(&checked, 1);
    ledger
        .fixed_prepare_act(&checked, 1, &groups, b"authenticated originals")
        .expect("fixed plan preparation");
    let saved = crate::table::fixed_signing::approve(
        &mut ledger,
        &marker,
        &checked,
        1,
        &groups,
        b"authenticated originals",
        &factory(&rig, 1),
    )
    .unwrap();
    assert!(saved.consumed && saved.result.is_some());
    assert!(ledger
        .fixed_has_consumption(&checked.manifest.proposal.txid().unwrap())
        .unwrap());
    let result = ledger.fixed_read(saved.result.as_ref().unwrap()).unwrap();
    let approval = Approval::decode(&result).unwrap();
    let verified = checked.verify_approval(approval, 1).unwrap();
    verify_final(
        &rig.context,
        &checked.aggregate(&[verified]).unwrap().unwrap(),
    );
    let windows = ledger.nonce_windows().unwrap();
    ledger.checkpoint_journal_for_test().unwrap();
    drop(ledger);
    let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    // Saved public work is returned even without a fresh private-signing window.
    let again = crate::table::fixed_signing::approve(
        &mut ledger,
        &marker,
        &checked,
        1,
        &groups,
        b"same root",
        &factory(&rig, 1),
    )
    .unwrap();
    assert_eq!(again.plan, saved.plan);
    assert_eq!(
        ledger.fixed_read(again.result.as_ref().unwrap()).unwrap(),
        result
    );
    assert_eq!(ledger.nonce_windows().unwrap(), windows);
}

#[test]
fn durable_frost_approval_signs_all_of_its_fixed_groups_in_one_act() {
    let (mut rig, checked, _, mut ledger, marker) = durable_rig(Scheme::Frost, "frost");
    let groups = own_groups(&checked, 1);
    assert_eq!(groups.len(), 3);
    let saved = crate::table::fixed_signing::approve(
        &mut ledger,
        &marker,
        &checked,
        1,
        &groups,
        b"authenticated originals",
        &factory(&rig, 1),
    )
    .unwrap();
    let own =
        Approval::decode(&ledger.fixed_read(saved.result.as_ref().unwrap()).unwrap()).unwrap();
    let other = approve(&mut rig, &checked, 4);
    let approvals = [
        checked.verify_approval(own, 1).unwrap(),
        checked.verify_approval(other, 4).unwrap(),
    ];
    verify_final(
        &rig.context,
        &checked.aggregate(&approvals).unwrap().unwrap(),
    );
}

#[test]
fn an_ambiguous_host_claim_never_releases_an_approval() {
    let (rig, checked, _, mut ledger, marker) = durable_rig(Scheme::Musig2, "uncertain");
    let groups = own_groups(&checked, 1);
    let plan = checked.plan(1, &groups).unwrap();
    marker.fail_after_next_consume();
    assert!(crate::table::fixed_signing::approve(
        &mut ledger,
        &marker,
        &checked,
        1,
        &groups,
        b"authenticated originals",
        &factory(&rig, 1)
    )
    .is_err());
    assert!(ledger
        .fixed_act(plan.id().unwrap())
        .unwrap()
        .result
        .is_none());
    assert!(crate::table::fixed_signing::approve(
        &mut ledger,
        &marker,
        &checked,
        1,
        &groups,
        b"authenticated originals",
        &factory(&rig, 1)
    )
    .is_err());
    assert!(ledger
        .fixed_act(plan.id().unwrap())
        .unwrap()
        .result
        .is_none());
    assert!(
        ledger
            .fixed_has_consumption(&checked.manifest.proposal.txid().unwrap())
            .unwrap(),
        "unknown use must preserve decline safeguards"
    );
}

#[test]
fn approved_work_finishes_using_its_reserved_journal_space() {
    use crate::store::nonce_windows::Record;
    use crate::store::orderings::LedgerError;
    let (rig, checked, _, mut ledger, marker) = durable_rig(Scheme::Musig2, "reserved");
    let groups = own_groups(&checked, 1);
    let prepared = ledger
        .fixed_prepare_act(&checked, 1, &groups, b"authenticated originals")
        .unwrap();
    ledger.fixed_test_fill_journal_capacity();
    // Unreserved work is refused, while this already-approved act can still
    // claim, save its result and publication, and authorize release.
    let d = checked
        .manifest
        .offers
        .iter()
        .find(|o| o.scope().owner == checked.profile.owners[1])
        .unwrap()
        .legacy_offer()
        .unwrap()
        .descriptor
        .clone();
    assert_eq!(
        ledger.preflight_nonce_window(&Record::Skipped {
            window: d.id(),
            mask: 1
        }),
        Err(LedgerError::Capacity)
    );
    let saved = crate::table::fixed_signing::approve(
        &mut ledger,
        &marker,
        &checked,
        1,
        &groups,
        b"authenticated originals",
        &factory(&rig, 1),
    )
    .unwrap();
    assert!(saved.result.is_some());
    let id = saved.plan.id().unwrap();
    let stream = crate::crypto::stream::StreamKey::derive(
        crate::crypto::stream::Plane::Table,
        &[45; 32],
        &checked.profile.wallet,
    )
    .unwrap();
    crate::table::fixed_signing::prepare_approval_publication(
        &mut ledger,
        &checked,
        id,
        &stream,
        &SealKey(rig.owners[1]),
        1000,
        &mut FixedEntropy(50),
    )
    .unwrap();
    assert!(ledger.fixed_release(id, 0).is_err());
    assert_eq!(ledger.fixed_act(id).unwrap().released, None);
    ledger.fixed_release(id, 1).unwrap();
    let released = ledger.fixed_act(id).unwrap();
    assert_eq!(released.remaining, 0);
    assert_eq!(released.released, Some(1));
    assert!(prepared.remaining > saved.remaining);
    assert_eq!(
        ledger
            .exact_authorization(&checked.manifest.proposal.txid().unwrap())
            .unwrap()
            .unwrap()
            .state,
        crate::store::latch::LatchState::Signed
    );
}

/// Recovery can find, after this act saved its result, that this seat's own
/// public approval used one of the act's nonces for another context, and
/// retire the window in the journal. The saved result must then never leave:
/// neither the release step nor the journal fold lets it through.
#[test]
fn a_saved_approval_is_never_released_once_its_window_is_fenced() {
    use crate::store::nonce_windows::{Record, Retirement};
    use crate::store::{fixed_acts, proposal_journal};
    let (rig, checked, _, mut ledger, marker) = durable_rig(Scheme::Musig2, "fenced-release");
    let groups = own_groups(&checked, 1);
    let saved = crate::table::fixed_signing::approve(
        &mut ledger,
        &marker,
        &checked,
        1,
        &groups,
        b"authenticated originals",
        &factory(&rig, 1),
    )
    .unwrap();
    let id = saved.plan.id().unwrap();
    let stream = crate::crypto::stream::StreamKey::derive(
        crate::crypto::stream::Plane::Table,
        &[45; 32],
        &checked.profile.wallet,
    )
    .unwrap();
    crate::table::fixed_signing::prepare_approval_publication(
        &mut ledger,
        &checked,
        id,
        &stream,
        &SealKey(rig.owners[1]),
        1000,
        &mut FixedEntropy(50),
    )
    .unwrap();
    let released = proposal_journal::Record::FixedAct(fixed_acts::Record::Released {
        act: id,
        generation: 1,
    });
    assert!(ledger
        .fixed_claims_stand(&ledger.fixed_act(id).unwrap(), id)
        .unwrap());
    assert!(
        ledger
            .fixed_test_journal()
            .absorb(released.clone())
            .is_some(),
        "control: release is allowed"
    );
    let (window, _) = saved.plan.claims[0];
    ledger
        .nonce_window_record(Record::Retired {
            window,
            reason: Retirement::Local,
        })
        .unwrap();
    assert!(!ledger
        .fixed_claims_stand(&ledger.fixed_act(id).unwrap(), id)
        .unwrap());
    assert!(ledger.fixed_release(id, 1).is_err());
    assert_eq!(ledger.fixed_act(id).unwrap().released, None);
    assert!(
        ledger.fixed_test_journal().absorb(released).is_none(),
        "the fold refuses it too"
    );
}

#[test]
fn a_proposers_changed_plan_cannot_replace_a_prepared_or_signed_session() {
    let (rig, checked, _, mut ledger, marker) = durable_rig(Scheme::Musig2, "review-bound");
    let other = rig
        .context
        .propose(
            rig.proposal.clone(),
            rig.offers.clone(),
            rig.layout.clone(),
            rig.keys.secret(0),
            &mut FixedEntropy(99),
        )
        .unwrap();
    assert_eq!(
        checked.review_commitment(),
        other.review_commitment(),
        "both describe the approved payment"
    );
    ledger
        .fixed_prepare_act(&checked, 1, &own_groups(&checked, 1), b"originals")
        .unwrap();
    let before = ledger.nonce_windows().unwrap();
    assert!(ledger
        .fixed_prepare_act(&other, 1, &own_groups(&other, 1), b"other originals")
        .is_err());
    assert_eq!(ledger.nonce_windows().unwrap(), before);
    let saved = crate::table::fixed_signing::approve(
        &mut ledger,
        &marker,
        &checked,
        1,
        &own_groups(&checked, 1),
        b"originals",
        &factory(&rig, 1),
    )
    .unwrap();
    let original = ledger.fixed_read(saved.result.as_ref().unwrap()).unwrap();
    assert!(ledger
        .fixed_prepare_act(&other, 1, &own_groups(&other, 1), b"new originals")
        .is_err());
    assert!(ledger
        .fixed_has_consumption(&checked.manifest.proposal.txid().unwrap())
        .unwrap());
    assert!(!original.is_empty());
}

#[test]
fn actual_preprocessed_nonces_bind_every_descriptor_and_index() {
    let rig = fixture(Scheme::Musig2, 3, 3, 0, 2);
    let source = factory(&rig, 1);
    let original = &rig.offers[0].descriptor;
    let first = source.offer(original.clone()).unwrap();
    assert_ne!(first.nonces[0], first.nonces[1]);
    assert_eq!(first, source.offer(original.clone()).unwrap());
    for field in 0..7 {
        let mut d = original.clone();
        match field {
            0 => d.scope.wallet[0] ^= 1,
            1 => d.scope.configuration[0] ^= 1,
            2 => d.scope.proposer = 2,
            3 => d.installation[0] ^= 1,
            4 => d.generation += 1,
            5 => d.salt[0] ^= 1,
            _ => d.count += 1,
        }
        assert_ne!(first.nonces[0], source.offer(d).unwrap().nonces[0]);
    }
    let mut wrong = original.clone();
    wrong.scope.owner = rig.context.profile.owners[2];
    assert!(source.offer(wrong).is_err());
    let mut wrong = original.clone();
    wrong.scope.proposer = 1;
    assert!(
        source.offer(wrong).is_err(),
        "proposers use fresh nonces, not self-reserved offers"
    );
    let mut wrong = original.clone();
    wrong.scope.scheme = Scheme::Frost;
    assert!(source.offer(wrong).is_err());
}

#[test]
fn reopening_preprocessing_reconstructs_old_nonces_but_fresh_salt_changes_them() {
    let cases = [
        (Scheme::Musig2, 3),
        (Scheme::Frost, 2),
    ];
    for (scheme, threshold) in cases {
        let rig = fixture(scheme, 3, threshold, 0, 2);
        let descriptor = rig.offers[0].descriptor.clone();
        let old = {
            let first_owner = factory(&rig, 1);
            first_owner.offer(descriptor.clone()).unwrap()
        };
        let successor = factory(&rig, 1);
        assert_eq!(old, successor.offer(descriptor.clone()).unwrap());
        let mut fresh_descriptor = descriptor;
        fresh_descriptor.salt[0] ^= 1;
        let fresh = successor.offer(fresh_descriptor).unwrap();
        for (before, after) in old.nonces.iter().zip(&fresh.nonces) {
            assert_ne!(before, after);
        }
        // New salt changes derivation; reopening alone does not. Old
        // descriptors must be refused by any proposed runtime-only policy.
    }
}

struct SealKey(SecretKey);
impl crate::socket::seams::StreamSigner for SealKey {
    fn public(&self) -> bitcoin::secp256k1::XOnlyPublicKey {
        Keypair::from_secret_key(&Secp256k1::new(), &self.0)
            .x_only_public_key()
            .0
    }
    fn sign(&self, digest: &[u8; 32]) -> Option<[u8; 64]> {
        let secp = Secp256k1::new();
        Some(
            secp.sign_schnorr_no_aux_rand(
                &Message::from_digest(*digest),
                &Keypair::from_secret_key(&secp, &self.0),
            )
            .serialize(),
        )
    }
}

#[test]
fn a_bad_local_envelope_signature_cannot_pin_an_unusable_publication() {
    use crate::crypto::stream::{Plane, StreamKey};
    use crate::socket::seams::StreamSigner;
    use crate::table::fixed_signing;
    struct Broken(SealKey);
    impl StreamSigner for Broken {
        fn public(&self) -> bitcoin::secp256k1::XOnlyPublicKey {
            self.0.public()
        }
        fn sign(&self, _: &[u8; 32]) -> Option<[u8; 64]> {
            Some([0; 64])
        }
    }
    let (rig, checked, _, mut ledger, marker) = durable_rig(Scheme::Musig2, "bad-local-seal");
    let groups = own_groups(&checked, 1);
    ledger
        .fixed_prepare_act(&checked, 1, &groups, b"originals")
        .unwrap();
    let mut before_claims = ledger.fixed_test_journal();
    let saved = fixed_signing::approve(
        &mut ledger,
        &marker,
        &checked,
        1,
        &groups,
        b"originals",
        &factory(&rig, 1),
    )
    .unwrap();
    let id = saved.plan.id().unwrap();
    assert!(
        before_claims
            .absorb(crate::store::proposal_journal::Record::FixedAct(
                crate::store::fixed_acts::Record::Signed {
                    act: id,
                    result: saved.result.clone().unwrap()
                }
            ))
            .is_none(),
        "a real valid signature cannot substitute for exact claim receipts"
    );
    let stream = StreamKey::derive(Plane::Table, &[45; 32], &checked.profile.wallet).unwrap();
    assert!(fixed_signing::prepare_approval_publication(
        &mut ledger,
        &checked,
        id,
        &stream,
        &Broken(SealKey(rig.owners[1])),
        1000,
        &mut FixedEntropy(50)
    )
    .is_err());
    assert!(ledger.fixed_act(id).unwrap().publication.is_none());
    assert!(ledger
        .due_proposal_outbox(1000, 64, &[], 1)
        .unwrap()
        .is_empty());
    fixed_signing::prepare_approval_publication(
        &mut ledger,
        &checked,
        id,
        &stream,
        &SealKey(rig.owners[1]),
        1001,
        &mut FixedEntropy(51),
    )
    .unwrap();
    assert!(ledger.fixed_act(id).unwrap().publication.is_some());
}

#[test]
fn exact_claim_receipts_resume_after_reopen_before_the_result_is_saved() {
    use crate::store::{nonce_windows::Claim, orderings::Ledger};
    use crate::table::{fixed_signing, member::OsEntropy, nonce_windows};
    let (rig, checked, layout, mut ledger, marker) = durable_rig(Scheme::Musig2, "claimed-reopen");
    let groups = own_groups(&checked, 1);
    let act = ledger
        .fixed_prepare_act(&checked, 1, &groups, b"originals")
        .unwrap();
    let id = act.plan.id().unwrap();
    for (window, mask) in &act.plan.claims {
        let d = &checked
            .manifest
            .offers
            .iter()
            .find(|o| o.id().unwrap() == *window)
            .unwrap()
            .legacy_offer()
            .unwrap()
            .descriptor;
        nonce_windows::claim_in_act(
            &mut ledger,
            &marker,
            *window,
            &d.scope,
            Claim {
                mask: *mask,
                owner: act.plan.manifest,
                transcript: id,
            },
            id,
        )
        .unwrap();
    }
    let windows = ledger.nonce_windows().unwrap();
    ledger.checkpoint_journal_for_test().unwrap();
    drop(ledger);
    let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    ledger.musig2_chain_checked(checked.manifest.proposal.txid().unwrap(), true);
    let saved = fixed_signing::approve(
        &mut ledger,
        &marker,
        &checked,
        1,
        &groups,
        b"originals",
        &factory(&rig, 1),
    )
    .unwrap();
    assert!(saved.result.is_some());
    assert_eq!(ledger.nonce_windows().unwrap(), windows);
}

#[test]
fn an_approval_reuses_its_saved_seal_after_a_crash_before_enqueue() {
    approval_delivery_recovery(Scheme::Musig2);
}

#[test]
fn frost_approval_delivery_recovers_all_group_shares_in_one_original() {
    approval_delivery_recovery(Scheme::Frost);
}

fn approval_delivery_recovery(scheme: Scheme) {
    use crate::crypto::stream::{Plane, StreamKey};
    use crate::store::orderings::Ledger;
    use crate::table::{fixed_signing, member::OsEntropy};
    let (rig, checked, layout, mut ledger, marker) = durable_rig(scheme, "delivery");
    let txid = checked.manifest.proposal.txid().unwrap();
    let saved = fixed_signing::approve(
        &mut ledger,
        &marker,
        &checked,
        1,
        &own_groups(&checked, 1),
        b"originals",
        &factory(&rig, 1),
    )
    .unwrap();
    let id = saved.plan.id().unwrap();
    let signer = SealKey(rig.owners[1]);
    let publisher = SealKey(scalar(500));
    let stream = StreamKey::derive(Plane::Table, &[45; 32], &checked.profile.wallet).unwrap();
    let publication = fixed_signing::prepare_approval_publication(
        &mut ledger,
        &checked,
        id,
        &stream,
        &signer,
        1000,
        &mut FixedEntropy(50),
    )
    .unwrap();
    let seal = publication.artifact().seal_json.clone();
    let logical = publication.artifact().logical_id;
    ledger
        .fixed_release(
            id,
            ledger
                .proposal_lifecycle(&txid)
                .unwrap()
                .unwrap()
                .generation,
        )
        .unwrap();
    assert!(!ledger.fixed_delivery_projected(id).unwrap());
    assert!(!ledger.settle_local_sql_scope(id).unwrap());
    assert!(ledger.fixed_capacity(&txid).unwrap().is_some());
    let windows = ledger.nonce_windows().unwrap();
    ledger.checkpoint_journal_for_test().unwrap();
    drop(ledger);
    let sql_backup = layout.database.with_extension("before-delivery.db");
    std::fs::copy(&layout.database, &sql_backup).unwrap();
    let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    assert_eq!(
        fixed_signing::queue_approval(
            &mut ledger,
            &checked,
            id,
            &stream,
            &signer,
            &publisher,
            &[3; 32],
            1001,
            &mut FixedEntropy(51)
        ),
        Err(fixed_signing::Error::Chain)
    );
    ledger.musig2_chain_checked(txid, true);
    assert_eq!(
        fixed_signing::queue_approval(
            &mut ledger,
            &checked,
            id,
            &stream,
            &signer,
            &publisher,
            &[3; 32],
            1001,
            &mut FixedEntropy(51)
        )
        .unwrap(),
        logical
    );
    assert!(ledger.fixed_delivery_projected(id).unwrap());
    assert!(
        ledger.fixed_delivery_retained_charge(id).unwrap()
            < crate::store::orderings::admission::LOCAL_ACTION_SQL_RESERVE
    );
    assert_eq!(ledger.retained_artifacts(&txid).unwrap()[0].seal_json, seal);
    let outgoing = ledger.due_proposal_outbox(1001, 64, &[], 1).unwrap();
    assert_eq!(outgoing.len(), 1);
    assert!(
        !ledger.settle_local_sql_scope(id).unwrap(),
        "a plan cannot settle a payment-owned child allowance"
    );
    assert!(
        ledger.fixed_capacity(&txid).unwrap().is_some(),
        "live payment capacity stays protected until completion"
    );
    // Repeated calls neither mint more outgoing messages nor consume more nonces.
    assert_eq!(
        fixed_signing::queue_approval(
            &mut ledger,
            &checked,
            id,
            &stream,
            &signer,
            &publisher,
            &[3; 32],
            1002,
            &mut FixedEntropy(52)
        )
        .unwrap(),
        logical
    );
    assert_eq!(
        ledger.due_proposal_outbox(1002, 64, &[], 1).unwrap().len(),
        1
    );
    assert_eq!(ledger.nonce_windows().unwrap(), windows);
    // Restore only the app database to before enqueue. The protected result,
    // original seal and live SQL promise survive and reconstruct delivery.
    drop(ledger);
    std::fs::copy(&sql_backup, &layout.database).unwrap();
    let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    assert!(!ledger.fixed_delivery_projected(id).unwrap());
    ledger.musig2_chain_checked(txid, true);
    assert_eq!(
        fixed_signing::queue_approval(
            &mut ledger,
            &checked,
            id,
            &stream,
            &signer,
            &publisher,
            &[3; 32],
            1003,
            &mut FixedEntropy(53)
        )
        .unwrap(),
        logical
    );
    assert_eq!(ledger.retained_artifacts(&txid).unwrap()[0].seal_json, seal);
    assert_eq!(
        ledger.due_proposal_outbox(1003, 64, &[], 1).unwrap().len(),
        1
    );
    assert_eq!(ledger.nonce_windows().unwrap(), windows);
}

#[test]
fn a_fixed_payment_keeps_completion_after_sql_rollback_and_spends_reserved_capacity() {
    completion_recovery(Scheme::Musig2);
}

#[test]
fn frost_completion_survives_sql_rollback_and_keeps_the_first_valid_group_witness() {
    completion_recovery(Scheme::Frost);
}

fn completion_recovery(scheme: Scheme) {
    use crate::store::orderings::Ledger;
    use crate::table::{fixed_signing, member::OsEntropy};
    let (mut rig, checked, layout, mut ledger, marker) = durable_rig(scheme, "completion");
    let txid = checked.manifest.proposal.txid().unwrap();
    let act = fixed_signing::approve(
        &mut ledger,
        &marker,
        &checked,
        1,
        &own_groups(&checked, 1),
        b"originals",
        &factory(&rig, 1),
    )
    .unwrap();
    let own = Approval::decode(&ledger.fixed_read(act.result.as_ref().unwrap()).unwrap()).unwrap();
    let mut approvals = vec![checked.verify_approval(own, 1).unwrap()];
    if scheme == Scheme::Frost {
        approvals.push(
            checked
                .verify_approval(approve(&mut rig, &checked, 4), 4)
                .unwrap(),
        );
    }
    let verified = checked.complete(&approvals).unwrap().unwrap();
    rig.context.verify_completion(verified.psbt()).unwrap();
    let mut replacement = None;
    let authorization = ledger.exact_authorization(&txid).unwrap();
    let windows = ledger.nonce_windows().unwrap();
    drop(ledger);
    let backup = layout.database.with_extension("before-completion.db");
    std::fs::copy(&layout.database, &backup).unwrap();
    let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    ledger.fixed_test_fill_journal_capacity();
    let saved = ledger.fixed_save_completion(&verified, 1).unwrap();
    assert!(saved.completion.is_some());
    assert!(!ledger.fixed_plan_is_current(&act.plan).unwrap());
    ledger.fixed_project_completion(&txid).unwrap();
    assert!(
        ledger.fixed_retire_private_work(&txid).is_err(),
        "a final witness alone is not a durable delivery"
    );
    assert!(
        ledger
            .proposal_lifecycle(&txid)
            .unwrap()
            .unwrap()
            .quorum_complete
    );
    assert_eq!(
        ledger.motion(&txid).unwrap().unwrap().psbt,
        verified.psbt().serialize()
    );
    assert!(ledger.motion(&txid).unwrap().unwrap().signing_complete);
    assert_eq!(ledger.exact_authorization(&txid).unwrap(), authorization);
    let stream = crate::crypto::stream::StreamKey::derive(
        crate::crypto::stream::Plane::Table,
        &[45; 32],
        &checked.profile.wallet,
    )
    .unwrap();
    let signer = SealKey(rig.owners[1]);
    let publisher = SealKey(scalar(501));
    ledger.musig2_chain_checked(txid, true);
    let logical = crate::table::fixed_completion::queue(
        &mut ledger,
        &rig.context,
        &txid,
        &stream,
        &signer,
        &publisher,
        &[3; 32],
        1000,
        &mut FixedEntropy(71),
    )
    .unwrap();
    assert!(ledger.fixed_completion_delivery_projected(&txid).unwrap());
    let seal = ledger.retained_artifacts(&txid).unwrap()[0]
        .seal_json
        .clone();
    assert_eq!(
        crate::table::fixed_completion::queue(
            &mut ledger,
            &rig.context,
            &txid,
            &stream,
            &signer,
            &publisher,
            &[3; 32],
            1001,
            &mut FixedEntropy(72)
        )
        .unwrap(),
        logical
    );
    assert_eq!(
        ledger.due_proposal_outbox(1001, 64, &[], 1).unwrap().len(),
        1
    );
    ledger.fixed_retire_private_work(&txid).unwrap();
    assert!(ledger.fixed_act(act.plan.id().unwrap()).is_err());
    assert!(ledger.fixed_has_consumption(&txid).unwrap());
    assert_eq!(ledger.exact_authorization(&txid).unwrap(), authorization);
    if scheme == Scheme::Frost {
        let other = [
            checked
                .verify_approval(approve(&mut rig, &checked, 2), 2)
                .unwrap(),
            checked
                .verify_approval(approve(&mut rig, &checked, 3), 3)
                .unwrap(),
        ];
        let later = checked.complete(&other).unwrap().unwrap();
        assert_ne!(later.psbt().serialize(), verified.psbt().serialize());
        let held = ledger.fixed_save_completion(&later, 1).unwrap();
        assert_eq!(held.completion, saved.completion);
        replacement = Some(later);
    }
    drop(ledger);
    std::fs::copy(&backup, &layout.database).unwrap();
    let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    assert_ne!(
        ledger.motion(&txid).unwrap().unwrap().psbt,
        verified.psbt().serialize()
    );
    ledger.fixed_project_completion(&txid).unwrap();
    assert_eq!(
        ledger.motion(&txid).unwrap().unwrap().psbt,
        verified.psbt().serialize()
    );
    assert!(ledger.motion(&txid).unwrap().unwrap().signing_complete);
    assert_eq!(ledger.exact_authorization(&txid).unwrap(), authorization);
    assert_eq!(ledger.nonce_windows().unwrap(), windows);
    ledger.musig2_chain_checked(txid, true);
    assert!(!ledger.fixed_completion_delivery_projected(&txid).unwrap());
    assert_eq!(
        crate::table::fixed_completion::queue(
            &mut ledger,
            &rig.context,
            &txid,
            &stream,
            &signer,
            &publisher,
            &[3; 32],
            1002,
            &mut FixedEntropy(73)
        )
        .unwrap(),
        logical
    );
    assert_eq!(ledger.retained_artifacts(&txid).unwrap()[0].seal_json, seal);
    assert_eq!(ledger.exact_authorization(&txid).unwrap(), authorization);
    ledger.checkpoint_journal_for_test().unwrap();
    drop(ledger);
    let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    assert_eq!(
        ledger.fixed_payment(&txid).unwrap().unwrap().completion,
        saved.completion
    );
    // Losing public files never authorizes private signing. Reverify a public
    // witness and repair it, including a different valid FROST group witness.
    let missing = saved.completion.as_ref().unwrap();
    let object = layout
        .signing
        .join("objects")
        .join(crate::socket::event::lower_hex(&missing.digest));
    std::fs::rename(&object, layout.database.with_extension("missing-witness")).unwrap();
    let candidate = replacement.as_ref().unwrap_or(&verified);
    let reverified = rig.context.verify_completion(candidate.psbt()).unwrap();
    ledger.fixed_save_completion(&reverified, 1).unwrap();
    ledger.fixed_project_completion(&txid).unwrap();
    assert_eq!(
        ledger.motion(&txid).unwrap().unwrap().psbt,
        candidate.psbt().serialize()
    );
    ledger.musig2_chain_checked(txid, true);
    let current_logical = crate::table::fixed_completion::queue(
        &mut ledger,
        &rig.context,
        &txid,
        &stream,
        &signer,
        &publisher,
        &[3; 32],
        1003,
        &mut FixedEntropy(76),
    )
    .unwrap();
    assert!(
        ledger
            .fixed_payment(&txid)
            .unwrap()
            .unwrap()
            .private_work_retired
    );
    assert_eq!(ledger.exact_authorization(&txid).unwrap(), authorization);
    assert_eq!(ledger.nonce_windows().unwrap(), windows);
    // The original envelope can be repaired from SQL without signing even a
    // fresh coordination envelope, and without creating another outgoing row.
    let publication = ledger
        .fixed_payment(&txid)
        .unwrap()
        .unwrap()
        .publication
        .unwrap();
    let object = layout
        .signing
        .join("objects")
        .join(crate::socket::event::lower_hex(&publication.digest));
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .open(&object)
            .unwrap();
        f.seek(SeekFrom::End(-1)).unwrap();
        f.write_all(b"!").unwrap();
        f.sync_all().unwrap();
    }
    struct NoSign(SealKey);
    impl crate::socket::seams::StreamSigner for NoSign {
        fn public(&self) -> bitcoin::secp256k1::XOnlyPublicKey {
            crate::socket::seams::StreamSigner::public(&self.0)
        }
        fn sign(&self, _: &[u8; 32]) -> Option<[u8; 64]> {
            None
        }
    }
    let before = ledger.due_proposal_outbox(1004, 64, &[], 1).unwrap().len();
    assert_eq!(
        crate::table::fixed_completion::queue(
            &mut ledger,
            &rig.context,
            &txid,
            &stream,
            &NoSign(SealKey(rig.owners[1])),
            &publisher,
            &[3; 32],
            1004,
            &mut FixedEntropy(77)
        )
        .unwrap(),
        current_logical
    );
    assert_eq!(
        ledger.due_proposal_outbox(1004, 64, &[], 1).unwrap().len(),
        before
    );
    // With both the file and older SQL missing the original, a freshly sealed
    // copy is allowed only for the independently verified, fixed final witness.
    std::fs::rename(
        &object,
        layout.database.with_extension("missing-publication"),
    )
    .unwrap();
    drop(ledger);
    std::fs::copy(&backup, &layout.database).unwrap();
    let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    ledger.musig2_chain_checked(txid, true);
    let repaired = crate::table::fixed_completion::queue(
        &mut ledger,
        &rig.context,
        &txid,
        &stream,
        &signer,
        &publisher,
        &[3; 32],
        1005,
        &mut FixedEntropy(78),
    )
    .unwrap();
    assert_ne!(repaired, current_logical);
    assert_eq!(ledger.exact_authorization(&txid).unwrap(), authorization);
    assert_eq!(ledger.nonce_windows().unwrap(), windows);
    ledger.checkpoint_journal_for_test().unwrap();
}

#[test]
fn a_nonsigning_observer_verifies_completion_without_creating_local_approval() {
    let (mut rig, checked, layout, mut ledger, marker) =
        durable_rig_with_authority(Scheme::Frost, "observer-completion", false);
    let txid = checked.manifest.proposal.txid().unwrap();
    let windows = ledger.nonce_windows().unwrap();
    let other = [
        checked
            .verify_approval(approve(&mut rig, &checked, 2), 2)
            .unwrap(),
        checked
            .verify_approval(approve(&mut rig, &checked, 3), 3)
            .unwrap(),
    ];
    let completed = checked.complete(&other).unwrap().unwrap();
    let mut received = completed.psbt().clone();
    // Import only the signatures; sender-chosen coin metadata cannot replace
    // the receiver's local evidence, even on a valid complete transaction.
    received.inputs[0].witness_utxo = None;
    let verified = rig.context.verify_completion(&received).unwrap();
    assert_eq!(verified.psbt(), completed.psbt());
    let mut bad = received.clone();
    bad.inputs[0].tap_key_sig = None;
    assert!(rig.context.verify_completion(&bad).is_err());
    let mut bad = received.clone();
    bad.inputs[0].tap_key_sig.as_mut().unwrap().sighash_type = bitcoin::TapSighashType::All;
    assert!(rig.context.verify_completion(&bad).is_err());
    let mut bad = received.clone();
    bad.unsigned_tx.output[0].value += Amount::from_sat(1);
    assert!(rig.context.verify_completion(&bad).is_err());
    let mut bad = received.clone();
    bad.inputs[0].tap_key_sig = Some(bitcoin::taproot::Signature::from_slice(&[0; 64]).unwrap());
    assert!(rig.context.verify_completion(&bad).is_err());
    ledger.fixed_save_completion(&verified, 1).unwrap();
    ledger.fixed_project_completion(&txid).unwrap();
    let stream = crate::crypto::stream::StreamKey::derive(
        crate::crypto::stream::Plane::Table,
        &[45; 32],
        &checked.profile.wallet,
    )
    .unwrap();
    crate::table::fixed_completion::queue(
        &mut ledger,
        &rig.context,
        &txid,
        &stream,
        &SealKey(rig.owners[1]),
        &SealKey(scalar(501)),
        &[3; 32],
        1000,
        &mut FixedEntropy(74),
    )
    .unwrap();
    assert!(ledger.fixed_completion_delivery_projected(&txid).unwrap());
    assert_eq!(ledger.exact_authorization(&txid).unwrap(), None);
    assert!(!ledger.has_signing_intent(&txid));
    assert_eq!(ledger.nonce_windows().unwrap(), windows);
    assert!(ledger.motion(&txid).unwrap().unwrap().signing_complete);
    // A complete payment never opens a private act or consumes a pooled nonce.
    assert!(crate::table::fixed_signing::approve(
        &mut ledger,
        &marker,
        &checked,
        1,
        &own_groups(&checked, 1),
        b"originals",
        &factory(&rig, 1)
    )
    .is_err());
    assert_eq!(ledger.nonce_windows().unwrap(), windows);
    ledger.fixed_retire_private_work(&txid).unwrap();
    drop(ledger);
    std::fs::copy(
        layout.database.with_extension("before-motion.db"),
        &layout.database,
    )
    .unwrap();
    let mut ledger =
        crate::store::orderings::Ledger::open(&layout, &mut crate::table::member::OsEntropy)
            .unwrap();
    assert!(ledger.motion(&txid).unwrap().is_none());
    ledger.fixed_project_completion(&txid).unwrap();
    assert_eq!(
        ledger.motion(&txid).unwrap().unwrap().psbt,
        verified.psbt().serialize()
    );
    let state = ledger.proposal_lifecycle(&txid).unwrap().unwrap();
    assert!(state.quorum_complete && state.origin.is_some());
    assert!(ledger.exact_authorization(&txid).unwrap().is_none());
}

#[test]
fn maximum_musig2_completion_fits_the_common_encrypted_carrier() {
    maximum_completion(Scheme::Musig2, 20, 20);
}
#[test]
fn maximum_frost_completion_fits_the_common_encrypted_carrier() {
    maximum_completion(Scheme::Frost, 5, 3);
}
#[cfg(any(test, feature = "test-support"))]
#[test]
fn proposer_observer_measures_maximum_backend_calls_without_inferred_saves() {
    use crate::table::cut::proposer;
    for (scheme, n, threshold, components) in
        [(Scheme::Frost, 5, 3, 192), (Scheme::Musig2, 20, 20, 32)]
    {
        let mut rig = fixture(scheme, n, threshold, 0, 32);
        // Distinct immutable plans from other deterministic fixture tests.
        rig.proposal.memo = "qualification observer maximum workload".into();
        let before = proposer::hits(0, [0; 32]);
        let capture = private_entry_observer::Capture::start();
        let (tally_policy, checked) = tally_manifest_tests::tally_proposal(&mut rig);
        let entries = capture.entries();
        assert_eq!(entries.len() as u64, components);
        assert_eq!(
            entries
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len() as u64,
            components
        );
        let observed = proposer::hits(0, checked.id());
        assert_eq!(
            &observed[..3],
            &[before[0] + components, before[1] + components, before[2]]
        );
        assert_eq!(
            &observed[3..],
            &[components, components, 0, components, components]
        );
        // Public validation of an already produced manifest is not another
        // private invocation, and its existence is not proof of a durable save.
        rig.context.check_tally(checked.manifest().clone(), 0, &tally_policy).unwrap();
        assert_eq!(proposer::hits(0, checked.id()), observed);
    }
}

fn maximum_completion(scheme: Scheme, n: u8, threshold: u8) {
    use crate::envelope::{
        build, open,
        payload::{Payload, MAX_MEMO_BYTES},
    };
    let mut rig = fixture(scheme, n, threshold, 0, 32);
    let checked = propose(&rig);
    let approvals = (1..threshold)
        .map(|seat| {
            checked
                .verify_approval(approve(&mut rig, &checked, seat), seat)
                .unwrap()
        })
        .collect::<Vec<_>>();
    let complete = checked.complete(&approvals).unwrap().unwrap();
    rig.context.verify_completion(complete.psbt()).unwrap();
    let txid = complete.psbt().unsigned_tx.compute_txid();
    let payload = Payload::PsbtWithTerms {
        wallet_id: checked.profile.wallet,
        unsigned_txid: txid,
        proposer_slot: 0,
        memo: "m".repeat(MAX_MEMO_BYTES),
        replaces: Some(txid),
        psbt: complete.psbt().serialize(),
        origin_stamp: vec![1; crate::table::proposal_lifecycle::MAX_ORIGIN_STAMP_BYTES],
    };
    let stream = crate::crypto::stream::StreamKey::derive(
        crate::crypto::stream::Plane::Table,
        &[45; 32],
        &checked.profile.wallet,
    )
    .unwrap();
    let minted = build::build_wrap(
        &stream,
        &SealKey(scalar(501)),
        &SealKey(rig.owners[1]),
        &payload,
        &checked.profile.wallet,
        1000,
        &mut FixedEntropy(75),
    )
    .unwrap();
    assert!(minted.event.len() <= crate::socket::event::MAX_EVENT_BYTES);
    let opened = open::open_minted_wrap(&stream, &checked.profile.wallet, &minted).unwrap();
    assert_eq!(opened.payload, payload);
    assert!(
        opened.seal_json.len() + crate::store::signing_blobs::HEADER
            < crate::store::signing_blobs::Kind::FixedCompletionPublication.limit()
    );
    println!("fixed completed {scheme:?} {threshold}-of-{n}/32 inputs: {} PSBT, {} envelope, {} original bytes",
        complete.psbt().serialize().len(), minted.event.len(),opened.seal_json.len());
}

fn authorize_proposer(ledger: &mut crate::store::orderings::Ledger, plan: &PreparedProposal) {
    use crate::store::{latch::LatchState, proposals::ExactAuthorization};
    let template = Manifest::decode(&plan.encode().unwrap()).unwrap();
    let txid = plan.txid().unwrap();
    let psbt = Psbt::deserialize(&template.proposal.psbt).unwrap();
    let terms = ledger
        .proposal_lifecycle(&txid)
        .unwrap()
        .unwrap()
        .origin
        .unwrap()
        .terms_id;
    ledger
        .fixed_prepare_signing_payment(
            txid,
            plan.profile(),
            plan.baseline(),
            plan.profile().proposer,
        )
        .unwrap();
    crate::table::fixed_proposing::authorize_payment(
        ledger,
        &ExactAuthorization {
            txid,
            outpoints: psbt
                .unsigned_tx
                .input
                .iter()
                .map(|i| i.previous_output)
                .collect(),
            baseline_commitment: plan.baseline(),
            review_commitment: plan.review().unwrap(),
            terms_id: Some(terms),
            incarnation: 1,
            recovered: false,
            state: LatchState::Signing,
        },
    )
    .unwrap();
    ledger.musig2_chain_checked(txid, true);
}

#[test]
fn a_musig2_proposer_reopens_the_same_manifest_without_new_private_work() {
    durable_proposer(Scheme::Musig2);
}
#[test]
fn a_frost_proposer_reopens_the_same_manifest_without_new_private_work() {
    durable_proposer(Scheme::Frost);
}
fn durable_proposer(scheme: Scheme) {
    use crate::{
        store::orderings::Ledger,
        table::{fixed_proposing, member::OsEntropy},
    };
    let (n, t) = if scheme == Scheme::Musig2 {
        (20, 20)
    } else {
        (5, 3)
    };
    let mut rig = fixture(scheme, n, t, 0, 32);
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let directory = std::env::temp_dir().join(format!(
        "rt-fixed-proposer-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&directory).unwrap();
    let layout = crate::table::seams::StoreLayout::beside(&directory, "member");
    let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    ledger.test_wallet_context(rig.context.profile.wallet, t, n);
    ledger
        .select_proposal_policy(rig.context.profile.configuration)
        .unwrap();
    let txid = rig.proposal.txid().unwrap();
    let identity =
        crate::table::proposal_lifecycle::payment_identity(rig.context.profile.configuration, txid);
    ledger
        .prepare_motion_with_origin(
            &crate::motion::header::Header {
                txid,
                proposer_slot: 0,
                memo: String::new(),
                replaces: None,
            },
            &rig.proposal.psbt,
            &crate::store::proposals::OriginTerms {
                proof: vec![2; 166],
                terms_id: identity,
                header_digest: identity,
            },
        )
        .unwrap();
    let plan = rig
        .context
        .prepare_proposal(rig.proposal.clone(), rig.offers.clone(), rig.layout.clone())
        .unwrap();
    assert!(
        crate::table::fixed_proposing::prepare(&mut ledger, &plan).is_err(),
        "a validated draft is not user consent"
    );
    authorize_proposer(&mut ledger, &plan);
    crate::table::fixed_proposing::prepare(&mut ledger, &plan).unwrap();
    ledger.fixed_test_fill_journal_capacity();
    let result = fixed_proposing::produce(
        &mut ledger,
        &rig.context,
        &plan,
        rig.keys.secret(0),
        &mut FixedEntropy(91),
    )
    .unwrap();
    assert!(plan.matches(&result));
    let encoded = result.manifest().encode().unwrap();
    let state = ledger.fixed_test_journal().fixed_acts.proposers.clone();
    assert!(ledger.fixed_has_consumption(&plan.txid().unwrap()).unwrap());
    drop(ledger);
    let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    struct NoEntropy;
    impl Entropy for NoEntropy {
        fn fill(&mut self, _: &mut [u8]) -> Option<()> {
            None
        }
    }
    let replay = fixed_proposing::produce(
        &mut ledger,
        &rig.context,
        &plan,
        rig.keys.secret(0),
        &mut NoEntropy,
    )
    .unwrap();
    assert_eq!(replay.manifest().encode().unwrap(), encoded);
    assert_eq!(ledger.fixed_test_journal().fixed_acts.proposers, state);
    let mut changed = rig.proposal.clone();
    changed.memo = "different template".into();
    let other = rig
        .context
        .prepare_proposal(changed, rig.offers.clone(), rig.layout.clone())
        .unwrap();
    assert!(crate::table::fixed_proposing::prepare(&mut ledger, &other).is_err());
    assert_eq!(ledger.fixed_test_journal().fixed_acts.proposers, state);
    ledger.checkpoint_journal_for_test().unwrap();
    drop(ledger);
    let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    assert_eq!(
        fixed_proposing::produce(
            &mut ledger,
            &rig.context,
            &plan,
            rig.keys.secret(0),
            &mut NoEntropy
        )
        .unwrap()
        .manifest()
        .encode()
        .unwrap(),
        encoded
    );
    // A bounded queue turn publishes only one fragment; the entire original
    // bundle was already saved, so later turns need no private signing.
    let id = plan.id().unwrap();
    let stream = crate::crypto::stream::StreamKey::derive(
        crate::crypto::stream::Plane::Table,
        &[45; 32],
        &rig.context.profile.wallet,
    )
    .unwrap();
    let member = SealKey(rig.owners[0]);
    let publisher = SealKey(scalar(503));
    ledger.musig2_chain_checked(txid, true);
    assert_eq!(
        fixed_proposing::queue(
            &mut ledger,
            &result,
            id,
            &stream,
            &member,
            &publisher,
            &[4; 32],
            1000,
            1,
            &mut FixedEntropy(93)
        )
        .unwrap(),
        1
    );
    let originals = ledger.fixed_proposer(id).unwrap().originals.unwrap();
    let bundle = ledger.fixed_read(&originals).unwrap();
    let parts = crate::table::fixed_proposing::decode_originals(&bundle).unwrap();
    assert!(parts.len() > 1);
    drop(ledger);
    let db_backup = layout.database.with_extension("partial-queue.db");
    std::fs::copy(&layout.database, &db_backup).unwrap();
    let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    ledger.musig2_chain_checked(txid, true);
    let mut total = 1;
    loop {
        let n = fixed_proposing::queue(
            &mut ledger,
            &result,
            id,
            &stream,
            &member,
            &publisher,
            &[4; 32],
            1001,
            8,
            &mut FixedEntropy(94),
        )
        .unwrap();
        total += n;
        if n == 0 {
            break;
        }
    }
    assert_eq!(total, parts.len());
    let mut fragments = Vec::new();
    for artifact in ledger.retained_artifacts(&txid).unwrap() {
        let opened = crate::envelope::open::open_seal(
            &stream,
            &rig.context.profile.wallet,
            &artifact.seal_json,
        )
        .unwrap();
        let crate::envelope::payload::Payload::FixedSigning { body, .. } = opened.payload else {
            panic!("manifest fragment")
        };
        fragments.push(crate::motion::sign_protocol::Fragment::decode(&body).unwrap());
    }
    assert_eq!(
        crate::motion::sign_protocol::Fragment::assemble(0, &fragments).unwrap(),
        encoded
    );
    drop(ledger);
    std::fs::copy(&db_backup, &layout.database).unwrap();
    let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    ledger.musig2_chain_checked(txid, true);
    let mut repaired = 0;
    loop {
        let n = fixed_proposing::queue(
            &mut ledger,
            &result,
            id,
            &stream,
            &member,
            &publisher,
            &[4; 32],
            1002,
            8,
            &mut FixedEntropy(95),
        )
        .unwrap();
        repaired += n;
        if n == 0 {
            break;
        }
    }
    assert_eq!(repaired, parts.len() - 1);
    assert_eq!(ledger.fixed_read(&originals).unwrap(), bundle);
    // The completed payment, not a peer status or ACK, retires proposer work.
    let approvals = (1..t)
        .map(|seat| {
            result
                .verify_approval(approve(&mut rig, &result, seat), seat)
                .unwrap()
        })
        .collect::<Vec<_>>();
    let complete = result.complete(&approvals).unwrap().unwrap();
    ledger.fixed_save_completion(&complete, 0).unwrap();
    crate::table::fixed_completion::queue(
        &mut ledger,
        &rig.context,
        &txid,
        &stream,
        &member,
        &publisher,
        &[4; 32],
        1003,
        &mut FixedEntropy(96),
    )
    .unwrap();
    ledger.fixed_retire_private_work(&txid).unwrap();
    assert!(ledger.fixed_proposer(id).is_err());
    assert_eq!(
        ledger.fixed_test_journal().fixed_acts.proposers.assigned,
        state.assigned
    );
    let mut index = ledger.fixed_test_journal().fixed_acts.proposers.clone();
    let held = state.entries.get(&id).unwrap();
    let changed_id = [199; 32];
    let mut reference = held.plan.clone();
    reference.execution = changed_id;
    let authority = held.authority.clone();
    let overlapping = crate::store::fixed_proposals::Record::Prepared {
        host_binding: [11; 32],
        id: changed_id,
        txid: [198; 32],
        seat: held.seat,
        facts: held.facts,
        payment_facts: held.payment_facts,
        authority,
        plan: reference,
        allocations: held.allocations.clone(),
    };
    assert!(
        index
            .absorb(&overlapping, 1000, &Default::default())
            .is_none(),
        "retirement cannot free another member's assigned nonce positions"
    );
    assert_eq!(index, ledger.fixed_test_journal().fixed_acts.proposers);
    ledger.checkpoint_journal_for_test().unwrap();
}

#[test]
fn an_orphaned_proposer_result_is_verified_and_adopted_without_signing_again() {
    use crate::{
        store::orderings::Ledger,
        table::{fixed_proposing, member::OsEntropy},
    };
    for staged in [false, true] {
        let (rig, _, layout, mut ledger, _) =
            durable_rig_with_authority(Scheme::Musig2, "proposer-orphan", false);
        let plan = rig
            .context
            .prepare_proposal(rig.proposal.clone(), rig.offers.clone(), rig.layout.clone())
            .unwrap();
        authorize_proposer(&mut ledger, &plan);
        crate::table::fixed_proposing::prepare(&mut ledger, &plan).unwrap();
        let signed = rig
            .context
            .propose(
                rig.proposal.clone(),
                rig.offers.clone(),
                rig.layout.clone(),
                rig.keys.secret(0),
                &mut FixedEntropy(97),
            )
            .unwrap();
        ledger
            .fixed_test_proposed_orphan(&plan, &signed, staged)
            .unwrap();
        assert!(ledger
            .fixed_proposer(plan.id().unwrap())
            .unwrap()
            .manifest
            .is_none());
        drop(ledger);
        let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
        struct NoEntropy;
        impl Entropy for NoEntropy {
            fn fill(&mut self, _: &mut [u8]) -> Option<()> {
                None
            }
        }
        let restored = fixed_proposing::produce(
            &mut ledger,
            &rig.context,
            &plan,
            rig.keys.secret(0),
            &mut NoEntropy,
        )
        .unwrap();
        assert_eq!(
            restored.manifest().encode().unwrap(),
            signed.manifest().encode().unwrap()
        );
        assert!(ledger
            .fixed_proposer(plan.id().unwrap())
            .unwrap()
            .manifest
            .is_some());
        assert!(ledger.fixed_has_consumption(&plan.txid().unwrap()).unwrap());
    }
}

#[test]
fn an_honest_threshold_group_finishes_when_other_members_offer_no_usable_nonces() {
    let mut rig = fixture(Scheme::Frost, 5, 3, 0, 1);
    let mut held = rig
        .offers
        .iter()
        .filter_map(|o| {
            let seat = rig
                .context
                .profile
                .owners
                .iter()
                .position(|key| *key == o.descriptor.scope.owner)
                .unwrap() as u8;
            if seat > 2 {
                return None;
            }
            Some((seat, o.clone(), o.descriptor.full_mask()))
        })
        .collect::<Vec<_>>();
    let mut bad = rig
        .offers
        .iter()
        .find(|o| o.descriptor.scope.owner == rig.context.profile.owners[3])
        .unwrap()
        .clone();
    bad.signature[0] ^= 1;
    held.push((3, bad.clone(), bad.descriptor.full_mask()));
    let selection = crate::motion::nonce_selection::select(&rig.context.profile, &held)
        .unwrap()
        .unwrap();
    assert_eq!(
        selection.groups.iter().map(|g| g.mask).collect::<Vec<_>>(),
        vec![7]
    );
    let checked = rig
        .context
        .propose(
            rig.proposal.clone(),
            selection.offers,
            selection.groups,
            rig.keys.secret(0),
            &mut FixedEntropy(81),
        )
        .unwrap();
    let a = approve(&mut rig, &checked, 1);
    let b = approve(&mut rig, &checked, 2);
    let complete = checked
        .complete(&[
            checked.verify_approval(a, 1).unwrap(),
            checked.verify_approval(b, 2).unwrap(),
        ])
        .unwrap()
        .unwrap();
    rig.context.verify_completion(complete.psbt()).unwrap();
}

#[test]
fn nonce_selection_never_reallocates_marked_positions_or_aliases_a_public_pair() {
    let rig = fixture(Scheme::Musig2, 3, 3, 0, 2);
    let held = rig
        .offers
        .iter()
        .map(|o| {
            let seat = rig
                .context
                .profile
                .owners
                .iter()
                .position(|key| *key == o.descriptor.scope.owner)
                .unwrap() as u8;
            (seat, o.clone(), o.descriptor.full_mask() & !1)
        })
        .collect::<Vec<_>>();
    assert!(
        crate::motion::nonce_selection::select(&rig.context.profile, &held)
            .unwrap()
            .is_none()
    );
    let first = rig.offers[0].clone();
    let mut copied = first.clone();
    copied.descriptor.generation += 1;
    let secp = Secp256k1::new();
    copied.signature = secp
        .sign_schnorr_no_aux_rand(
            &Message::from_digest(copied.commitment().unwrap()),
            &Keypair::from_secret_key(&secp, &rig.owners[1]),
        )
        .serialize();
    let alias = vec![(1, first, 1), (1, copied, 1), (2, rig.offers[1].clone(), 3)];
    assert!(
        crate::motion::nonce_selection::select(&rig.context.profile, &alias)
            .unwrap()
            .is_none(),
        "two authenticated window handles cannot turn one public pair into two fresh nonces"
    );
}

#[test]
fn payment_consent_changes_for_fund_or_key_facts_but_not_the_proposer() {
    let first = fixture(Scheme::Musig2, 3, 3, 0, 1);
    let second = fixture(Scheme::Musig2, 3, 3, 1, 1);
    assert_eq!(first.context.payment_facts, second.context.payment_facts);
    assert_ne!(first.context.facts, second.context.facts);
    #[allow(irrefutable_let_patterns)] // irrefutable without FROST
    let KeyPathPolicy::Musig2(policy) = &first.context.backend
    else {
        unreachable!()
    };
    let (coins, base) = payment(1, |i| policy.script_pubkey(Keychain::External, i).unwrap());
    let rebuild = |profile: Profile, psbt: &Psbt, wallet: &Coins| {
        let held = super::super::musig2::hold(
            policy,
            wallet,
            &psbt.serialize(),
            &psbt.unsigned_tx.compute_txid(),
        )
        .unwrap();
        Context::for_policy(profile, crate::Network::Regtest, KeyPathPolicy::Musig2(policy.clone()), &held)
            .unwrap()
            .payment_facts
    };
    let original = rebuild(first.context.profile.clone(), &base, &coins);
    assert_eq!(original, first.context.payment_facts);
    let mut amount = base.clone();
    amount.unsigned_tx.output[0].value = Amount::from_sat(8_999);
    assert_ne!(
        rebuild(first.context.profile.clone(), &amount, &coins),
        original
    );
    let mut destination = base.clone();
    let mut script = destination.unsigned_tx.output[0].script_pubkey.to_bytes();
    script[2] ^= 1;
    destination.unsigned_tx.output[0].script_pubkey = ScriptBuf::from_bytes(script);
    assert_ne!(
        rebuild(first.context.profile.clone(), &destination, &coins),
        original
    );
    let mut input_amount = Coins(coins.0.clone());
    input_amount.0[0].txout.value = Amount::from_sat(10_001);
    assert_ne!(
        rebuild(first.context.profile.clone(), &base, &input_amount),
        original
    );
    let mut configuration = first.context.profile.clone();
    configuration.configuration[0] ^= 1;
    assert_ne!(rebuild(configuration, &base, &coins), original);
    let mut roster = first.context.profile.clone();
    roster.owners[1] = scalar(9000)
        .x_only_public_key(&Secp256k1::new())
        .0
        .serialize();
    assert_ne!(rebuild(roster, &base, &coins), original);
}

#[test]
fn a_payment_consent_can_cover_a_first_own_proposal_after_a_peer_session() {
    let (rig, checked, _, mut ledger, marker) = durable_rig(Scheme::Musig2, "consent-role");
    crate::table::fixed_signing::approve(
        &mut ledger,
        &marker,
        &checked,
        1,
        &own_groups(&checked, 1),
        b"originals",
        &factory(&rig, 1),
    )
    .unwrap();
    let other = fixture(Scheme::Musig2, 2, 2, 1, 1);
    let plan = other
        .context
        .prepare_proposal(
            other.proposal.clone(),
            other.offers.clone(),
            other.layout.clone(),
        )
        .unwrap();
    let before = ledger
        .exact_authorization(&plan.txid().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(before.review_commitment, plan.review().unwrap());
    assert_eq!(before.state, crate::store::latch::LatchState::Signed);
    let result = crate::table::fixed_proposing::produce(
        &mut ledger,
        &other.context,
        &plan,
        other.keys.secret(1),
        &mut FixedEntropy(103),
    )
    .unwrap();
    assert_eq!(result.profile().proposer, 1);
    assert_eq!(result.review_commitment(), checked.review_commitment());
    assert_eq!(
        ledger
            .exact_authorization(&plan.txid().unwrap())
            .unwrap()
            .unwrap(),
        before
    );
}

#[test]
fn saved_approval_replay_does_not_need_the_host_binding_again() {
    use crate::store::orderings::Ledger;
    use crate::table::member::OsEntropy;
    for scheme in [Scheme::Musig2, Scheme::Frost] {
        let (rig, checked, layout, mut ledger, marker) = durable_rig(scheme, "saved-host-binding");
        let groups = own_groups(&checked, 1);
        let saved = crate::table::fixed_signing::approve(
            &mut ledger,
            &marker,
            &checked,
            1,
            &groups,
            b"authenticated originals",
            &factory(&rig, 1),
        )
        .unwrap();
        let bytes = ledger.fixed_read(saved.result.as_ref().unwrap()).unwrap();
        let windows = ledger.nonce_windows().unwrap();
        ledger.checkpoint_journal_for_test().unwrap();
        drop(ledger);
        marker.set_unavailable(true);
        let mut reopened = Ledger::open(&layout, &mut OsEntropy).unwrap();
        let replay = crate::table::fixed_signing::approve(
            &mut reopened,
            &marker,
            &checked,
            1,
            &groups,
            b"same root",
            &factory(&rig, 1),
        )
        .unwrap();
        assert_eq!(replay, saved);
        assert_eq!(
            reopened
                .fixed_read(replay.result.as_ref().unwrap())
                .unwrap(),
            bytes
        );
        assert_eq!(reopened.nonce_windows().unwrap(), windows);
    }
}

/// A manifest with an off-curve nonce point is refused when it is checked
/// against local facts: in a member's offer that its owner re-signed, and as
/// the proposer's own nonce. Both are refused as bad proofs, before any
/// partial signature is checked.
#[test]
fn a_manifest_with_an_off_curve_nonce_point_is_refused_when_checked() {
    let rig = fixture(Scheme::Musig2, 2, 2, 0, 1);
    let checked = propose(&rig);
    // x = 5 is not on secp256k1.
    let mut point = [0u8; 33];
    point[0] = 2;
    point[32] = 5;
    assert!(
        PublicKey::from_slice(&point).is_err(),
        "the test point is off the curve"
    );
    let mut in_offer = checked.manifest.clone();
    in_offer.offers[0].legacy_offer_mut().unwrap().nonces[0][..33].copy_from_slice(&point);
    let secp = Secp256k1::new();
    in_offer.offers[0].legacy_offer_mut().unwrap().signature = secp
        .sign_schnorr_no_aux_rand(
            &Message::from_digest(in_offer.offers[0].commitment().unwrap()),
            &Keypair::from_secret_key(&secp, &rig.owners[1]),
        )
        .serialize();
    assert!(
        matches!(rig.context.check(in_offer, 0), Err(Error::Proof)),
        "an off-curve point in a signed offer is refused"
    );
    let mut own = checked.manifest.clone();
    own.groups[0].inputs[0].proposer_nonce[33..].copy_from_slice(&point);
    assert!(
        matches!(rig.context.check(own, 0), Err(Error::Proof)),
        "an off-curve proposer nonce is refused"
    );
    assert!(
        rig.context.check(checked.manifest.clone(), 0).is_ok(),
        "the unchanged manifest is still accepted"
    );
}

/// After admission pinned an act to this member's facts, the wallet sees one
/// of the coins with a different amount. The admitted manifest no longer
/// verifies, and a signing step over a manifest made for the new facts is
/// refused before any nonce is claimed: no host claim, no window change and
/// no recorded nonce use. The act admitted with the original facts still
/// signs.
#[test]
fn a_signing_step_with_changed_local_facts_is_refused_before_any_nonce_is_claimed() {
    use crate::table::nonce_marker::{MarkerError, MarkerKey, MemoryMarker, NonceMarker};
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Counting {
        inner: MemoryMarker,
        consumes: AtomicUsize,
    }
    impl NonceMarker for Counting {
        fn bind_proposal(&self, key: MarkerKey, manifest: [u8; 32]) -> Result<(), MarkerError> {
            self.inner.bind_proposal(key, manifest)
        }
        fn installation_binding(&self, history: [u8; 32]) -> Result<[u8; 32], MarkerError> {
            self.inner.installation_binding(history)
        }
        fn read(&self, key: MarkerKey) -> Result<Option<u64>, MarkerError> {
            self.inner.read(key)
        }
        fn advance(&self, key: MarkerKey, value: u64) -> Result<(), MarkerError> {
            self.inner.advance(key, value)
        }
        fn consume(&self, key: MarkerKey, expected: u64, value: u64) -> Result<(), MarkerError> {
            self.consumes.fetch_add(1, Ordering::SeqCst);
            self.inner.consume(key, expected, value)
        }
        fn remove(&self, key: MarkerKey) -> Result<(), MarkerError> {
            self.inner.remove(key)
        }
    }
    let (rig, checked, _, mut ledger, marker) = durable_rig(Scheme::Musig2, "changed-facts");
    let txid = checked.manifest.proposal.txid().unwrap();
    let groups = own_groups(&checked, 1);
    let admitted = ledger
        .fixed_prepare_act(&checked, 1, &groups, b"originals")
        .unwrap();
    // The same coin, now resolved locally with a different amount.
    #[allow(irrefutable_let_patterns)] // irrefutable without FROST
    let KeyPathPolicy::Musig2(policy) = &rig.context.backend
    else {
        unreachable!()
    };
    let (mut coins, _) = payment(1, |i| policy.script_pubkey(Keychain::External, i).unwrap());
    coins.0[0].txout.value = Amount::from_sat(10_001);
    let held = super::super::musig2::hold(policy, &coins, &rig.proposal.psbt, &txid).unwrap();
    let changed = Context::for_policy(
        rig.context.profile.clone(),
        crate::Network::Regtest,
        KeyPathPolicy::Musig2(policy.clone()),
        &held,
    )
    .unwrap();
    assert_ne!(changed.facts(), rig.context.facts());
    assert!(
        matches!(
            changed.check(checked.manifest.clone(), 0),
            Err(Error::Crypto)
        ),
        "the admitted manifest does not verify under the new facts"
    );
    // A manifest that does verify under the new facts, over the same windows.
    let rechecked = changed
        .propose(
            rig.proposal.clone(),
            rig.offers.clone(),
            rig.layout.clone(),
            rig.keys.secret(0),
            &mut FixedEntropy(7),
        )
        .unwrap();
    assert_ne!(rechecked.facts(), admitted.plan.facts);
    assert_ne!(rechecked.baseline(), checked.baseline());
    let counting = Counting {
        inner: marker.clone(),
        consumes: AtomicUsize::new(0),
    };
    let windows = ledger.nonce_windows().unwrap();
    let refused = crate::table::fixed_signing::approve(
        &mut ledger,
        &counting,
        &rechecked,
        1,
        &own_groups(&rechecked, 1),
        b"new originals",
        &factory(&rig, 1),
    );
    assert!(
        refused.is_err(),
        "a signing step over changed facts is refused"
    );
    assert_eq!(
        counting.consumes.load(Ordering::SeqCst),
        0,
        "no host claim was made"
    );
    assert_eq!(
        ledger.nonce_windows().unwrap(),
        windows,
        "the windows are unchanged"
    );
    assert!(
        !ledger.fixed_has_consumption(&txid).unwrap(),
        "no nonce use is recorded"
    );
    // The admitted act still signs, claiming each of its windows once.
    let saved = crate::table::fixed_signing::approve(
        &mut ledger,
        &counting,
        &checked,
        1,
        &groups,
        b"originals",
        &factory(&rig, 1),
    )
    .unwrap();
    assert!(saved.result.is_some(), "the admitted act is signed");
    assert_eq!(
        counting.consumes.load(Ordering::SeqCst),
        admitted.plan.claims.len()
    );
}

/// Every file under `root`, with its bytes, including nested folders.
fn store_files(root: &std::path::Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let mut files = Vec::new();
    let mut folders = vec![root.to_path_buf()];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(&folder).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                folders.push(entry.path());
            } else {
                files.push((entry.path(), std::fs::read(entry.path()).unwrap()));
            }
        }
    }
    files
}

/// Whether `needle` occurs anywhere in `haystack`.
fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window[0] == needle[0] && window == needle)
}

/// The proposer's secret nonces are never written to the store: not in the
/// database or its write-ahead log, the journal or its checkpoint, or the
/// signing folder. Each secret nonce is recomputed from the fixed entropy
/// exactly as `Context::produce` derives it, and checked against the
/// published public nonce. Both scalars are searched for as raw bytes,
/// lowercase hex and a JSON number list. As a control, each public nonce is
/// found in the saved manifest.
#[test]
fn a_musig2_proposer_never_stores_its_secret_nonces() {
    proposer_secret_nonces_stay_out_of_the_store(Scheme::Musig2);
}

/// The same for a FROST 3-of-5 proposer, over all six of its groups.
#[test]
fn a_frost_proposer_never_stores_its_secret_nonces() {
    proposer_secret_nonces_stay_out_of_the_store(Scheme::Frost);
}

fn proposer_secret_nonces_stay_out_of_the_store(scheme: Scheme) {
    use crate::{
        store::orderings::Ledger,
        table::{fixed_proposing, member::OsEntropy},
    };
    use std::sync::atomic::{AtomicU64, Ordering};
    const SEED: u8 = 91;
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let (n, t, inputs) = if scheme == Scheme::Musig2 {
        (2, 2, 2)
    } else {
        (5, 3, 1)
    };
    let rig = fixture(scheme, n, t, 0, inputs);
    let directory = std::env::temp_dir().join(format!(
        "rt-proposer-secret-nonces-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&directory).unwrap();
    let layout = crate::table::seams::StoreLayout::beside(&directory, "member");
    let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    ledger.test_wallet_context(rig.context.profile.wallet, t, n);
    ledger
        .select_proposal_policy(rig.context.profile.configuration)
        .unwrap();
    let txid = rig.proposal.txid().unwrap();
    let identity =
        crate::table::proposal_lifecycle::payment_identity(rig.context.profile.configuration, txid);
    ledger
        .prepare_motion_with_origin(
            &crate::motion::header::Header {
                txid,
                proposer_slot: 0,
                memo: String::new(),
                replaces: None,
            },
            &rig.proposal.psbt,
            &crate::store::proposals::OriginTerms {
                proof: vec![2; 166],
                terms_id: identity,
                header_digest: identity,
            },
        )
        .unwrap();
    let plan = rig
        .context
        .prepare_proposal(rig.proposal.clone(), rig.offers.clone(), rig.layout.clone())
        .unwrap();
    authorize_proposer(&mut ledger, &plan);
    fixed_proposing::prepare(&mut ledger, &plan).unwrap();
    let result = fixed_proposing::produce(
        &mut ledger,
        &rig.context,
        &plan,
        rig.keys.secret(0),
        &mut FixedEntropy(SEED),
    )
    .unwrap();
    // Recompute each secret nonce the way Context::produce derives it: the
    // same seed, secret, input and bound extra input.
    let manifest = result.manifest();
    let mut publics = Vec::new();
    let mut secrets = Vec::new();
    for group in &manifest.groups {
        let seats = (0..n)
            .filter(|s| *s != 0 && group.mask & (1 << s) != 0)
            .collect::<Vec<_>>();
        for (index, input) in group.inputs.iter().enumerate() {
            let mut intent = rig.context.facts().to_vec();
            intent.extend(group.mask.to_be_bytes());
            intent.push(index as u8);
            for (seat, r) in seats.iter().zip(&input.others) {
                let offer = manifest.offers[usize::from(r.offer)]
                    .legacy_offer()
                    .unwrap();
                intent.push(*seat);
                intent.extend(offer.descriptor.commitment());
                intent.push(r.index);
                intent.extend(offer.nonces[usize::from(r.index)]);
            }
            let extra = sign_protocol::digest(b"proposer-nonce", &intent);
            let nonce = rig
                .context
                .fresh_proposer_nonce(rig.keys.secret(0), [SEED; 32], index as u8, extra)
                .unwrap();
            assert_eq!(
                nonce.public(),
                input.proposer_nonce,
                "the recomputed nonce is the published one"
            );
            let scalars: [u8; 64] = match &nonce {
                Nonce::Musig2(secret) => secret.fixture_bytes(),
                Nonce::Frost(secret) => secret.fixture_bytes(),
            };
            secrets.push(scalars[..32].to_vec());
            secrets.push(scalars[32..].to_vec());
            publics.push(input.proposer_nonce);
        }
    }
    assert!(!secrets.is_empty(), "there are secret nonces to look for");
    let log = layout.log.to_string_lossy().into_owned();
    let scan = |stage: &str| {
        let files = store_files(&directory);
        assert!(
            files.iter().any(|(path, _)| *path == layout.database),
            "{stage}: the database is scanned"
        );
        assert!(
            files.iter().any(|(path, _)| {
                let path = path.to_string_lossy();
                path.starts_with(&log) && !path.ends_with(".ready")
            }),
            "{stage}: the journal is scanned"
        );
        assert!(
            files
                .iter()
                .any(|(path, _)| path.starts_with(&layout.signing)),
            "{stage}: the signing folder is scanned"
        );
        for public in &publics {
            assert!(
                files.iter().any(|(_, bytes)| holds(bytes, public)),
                "{stage}: the saved manifest holds each public nonce"
            );
        }
        for secret in &secrets {
            let hex = crate::socket::event::lower_hex(secret);
            let decimal = secret
                .iter()
                .map(|byte| byte.to_string())
                .collect::<Vec<_>>()
                .join(",");
            for (path, bytes) in &files {
                for form in [secret.as_slice(), hex.as_bytes(), decimal.as_bytes()] {
                    assert!(
                        !holds(bytes, form),
                        "{stage}: a secret nonce is stored in {}",
                        path.display()
                    );
                }
            }
        }
    };
    scan("after produce");
    ledger.checkpoint_journal_for_test().unwrap();
    drop(ledger);
    scan("after a checkpoint and close");
}

#[path = "tally_manifest_tests.rs"]
mod tally_manifest_tests;

#[path = "tally_supply_tests.rs"]
mod tally_supply_tests;
#[path = "tally_verification_cost_tests.rs"]
mod tally_verification_cost_tests;

#[path = "tally_recovery_authentication_tests.rs"]
mod tally_recovery_authentication_tests;

#[path = "manifest_check_tests.rs"]
mod manifest_check_tests;

#[path = "tally_private_tests.rs"]
mod tally_private_tests;

#[path = "tally_inventory_tests.rs"]
mod tally_inventory_tests;

#[test]
fn tally_readiness_adapter_checks_actual_manifest_and_payment_facts() {
    use crate::motion::tally_readiness::{self, Author, Resource, State};
    let mut rig = fixture(Scheme::Musig2, 3, 3, 0, 2);
    let checked = propose(&rig);
    let raw = approve(&mut rig, &checked, 1);
    let mut proofs = vec![checked.verify_approval(raw, 1).unwrap()];
    let authors = [
        Author::from_resources(1, &[Resource::Eligible]),
        Author::from_resources(2, &[Resource::Eligible]),
    ];
    let assessment = tally_readiness::assess(&checked, &proofs, &authors).unwrap();
    assert_eq!(assessment.state, State::Pending);
    assert_eq!(assessment.signatures(), 2);
    // Exercise the second context fence after cryptographic verification.
    proofs[0].facts[0] ^= 1;
    assert_eq!(
        tally_readiness::assess(&checked, &proofs, &authors),
        Err(tally_readiness::Error::Binding)
    );
    proofs[0].facts[0] ^= 1;
    proofs[0].approval.manifest[0] ^= 1;
    assert_eq!(
        tally_readiness::assess(&checked, &proofs, &authors),
        Err(tally_readiness::Error::Binding)
    );
    proofs[0].approval.manifest[0] ^= 1;
    let raw = approve(&mut rig, &checked, 2);
    proofs.push(checked.verify_approval(raw, 2).unwrap());
    let retired = (0..3)
        .map(|s| {
            Author::from_resources(
                s,
                &[Resource::Unavailable(tally_readiness::Reason::Retired)],
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        tally_readiness::assess(&checked, &proofs, &retired)
            .unwrap()
            .state,
        State::ContributionsComplete
    );
    assert!(checked.complete(&proofs).unwrap().is_some());
}

#[test]
fn tally_readiness_accepts_verified_frost_subsets_without_unioning_groups() {
    use crate::motion::tally_readiness::{self, Author, Resource, State};
    let mut rig = fixture(Scheme::Frost, 5, 3, 0, 2);
    let checked = propose(&rig);
    let mut a = approve(&mut rig, &checked, 1);
    a.contributions.retain(|c| c.group == 7);
    let mut b = approve(&mut rig, &checked, 3);
    b.contributions.retain(|c| c.group == 25);
    let mut proofs = vec![
        checked.verify_approval(a, 1).unwrap(),
        checked.verify_approval(b, 3).unwrap(),
    ];
    let authors = (1..5)
        .map(|s| Author::from_resources(s, &[Resource::Eligible]))
        .collect::<Vec<_>>();
    let assessment = tally_readiness::assess(&checked, &proofs, &authors).unwrap();
    assert_eq!(assessment.signatures(), 2);
    assert_eq!(assessment.state, State::Pending);
    assert!(checked.complete(&proofs).unwrap().is_none());
    let mut c = approve(&mut rig, &checked, 2);
    c.contributions.retain(|c| c.group == 7);
    proofs.push(checked.verify_approval(c, 2).unwrap());
    let retired = (0..5)
        .map(|s| {
            Author::from_resources(
                s,
                &[Resource::Unavailable(
                    tally_readiness::Reason::ContinuityLost,
                )],
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        tally_readiness::assess(&checked, &proofs, &retired)
            .unwrap()
            .state,
        State::ContributionsComplete
    );
    assert!(checked.complete(&proofs).unwrap().is_some());
}
