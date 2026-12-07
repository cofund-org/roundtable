use super::*;
use crate::motion::nonce_window::{Descriptor, Offer, Scheme, Scope};
use crate::motion::signing_layout::{NonceRef, Profile};
use bitcoin::secp256k1::{Keypair, Message, PublicKey, Secp256k1, SecretKey};
use bitcoin::{
    absolute, transaction, Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
};
use bitcoin::{hashes::Hash, Psbt, Txid};
use std::collections::BTreeMap;

fn scalar(value: u32) -> SecretKey {
    let mut bytes = [0; 32];
    bytes[28..].copy_from_slice(&value.to_be_bytes());
    SecretKey::from_slice(&bytes).unwrap()
}
fn nonce(value: u32) -> [u8; 66] {
    let secp = Secp256k1::new();
    let mut bytes = [0; 66];
    bytes[..33].copy_from_slice(&PublicKey::from_secret_key(&secp, &scalar(2 * value)).serialize());
    bytes[33..]
        .copy_from_slice(&PublicKey::from_secret_key(&secp, &scalar(2 * value + 1)).serialize());
    bytes
}
fn psbt(inputs: u8) -> Vec<u8> {
    Psbt::from_unsigned_tx(Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: (0..inputs)
            .map(|i| TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_byte_array([i + 1; 32]),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            })
            .collect(),
        output: vec![TxOut {
            value: Amount::from_sat(100),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
        }],
    })
    .unwrap()
    .serialize()
}

fn fixture(
    scheme: Scheme,
    n: u8,
    threshold: u8,
    proposer: u8,
    inputs: u8,
    fragmented: bool,
) -> (Profile, Manifest) {
    let secp = Secp256k1::new();
    let owners = (0..n)
        .map(|i| {
            scalar(u32::from(i) + 1)
                .x_only_public_key(&secp)
                .0
                .serialize()
        })
        .collect();
    let profile = Profile {
        wallet: [1; 32],
        configuration: [2; 32],
        owners,
        scheme,
        threshold,
        proposer,
        inputs,
    };
    let masks = profile.groups().unwrap();
    let uses_per_owner = if scheme == Scheme::Frost && n == 5 {
        3 * inputs as usize
    } else {
        inputs as usize
    };
    let per_window = if fragmented {
        uses_per_owner.div_ceil(4).max(1)
    } else {
        32
    };
    let mut offers = Vec::new();
    let mut windows = BTreeMap::<u8, (u8, u8)>::new();
    let mut groups = Vec::new();
    for (g, mask) in masks.into_iter().enumerate() {
        let mut slots = Vec::new();
        for input in 0..inputs {
            let mut others = Vec::new();
            for seat in 0..n {
                if seat == proposer || mask & (1 << seat) == 0 {
                    continue;
                }
                if windows
                    .get(&seat)
                    .is_none_or(|(_, used)| usize::from(*used) == per_window)
                {
                    let offer_index = offers.len() as u8;
                    let generation = u64::from(offer_index) + 1;
                    let descriptor = Descriptor {
                        scope: Scope {
                            wallet: profile.wallet,
                            configuration: profile.configuration,
                            owner: profile.owners[usize::from(seat)],
                            proposer,
                            scheme,
                        },
                        installation: [seat + 1; 32],
                        generation,
                        salt: [3; 32],
                        count: 32,
                    };
                    let nonces = (0..32)
                        .map(|i| nonce(1000 + u32::from(offer_index) * 32 + i))
                        .collect();
                    let mut offer = Offer {
                        descriptor,
                        nonces,
                        signature: [0; 64],
                    };
                    offer.signature = secp
                        .sign_schnorr_no_aux_rand(
                            &Message::from_digest(offer.commitment().unwrap()),
                            &Keypair::from_secret_key(&secp, &scalar(u32::from(seat) + 1)),
                        )
                        .serialize();
                    offers.push(offer);
                    windows.insert(seat, (offer_index, 0));
                }
                let (offer, used) = windows.get_mut(&seat).unwrap();
                others.push(NonceRef {
                    offer: *offer,
                    index: *used,
                });
                *used += 1;
            }
            slots.push(Input {
                others,
                proposer_nonce: nonce(100_000 + g as u32 * 32 + u32::from(input)),
                proposer_partial: [0; 32],
            });
        }
        groups.push(Group {
            mask,
            inputs: slots,
        });
    }
    (
        profile,
        Manifest {
            proposal: Proposal {
                proposer,
                psbt: psbt(inputs),
                origin_stamp: vec![1],
                memo: "test".into(),
                replaces: None,
            },
            offers: offers.into_iter().map(ManifestOffer::Legacy).collect(),
            groups,
        },
    )
}

#[test]
fn immutable_manifests_round_trip_and_bind_every_signing_value() {
    let (profile, manifest) = fixture(Scheme::Frost, 5, 3, 4, 2, false);
    assert!(manifest.verify_offers(&profile, 4).is_ok());
    let bytes = manifest.encode().unwrap();
    assert_eq!(Manifest::decode(&bytes).unwrap(), manifest);
    assert_eq!(Manifest::proposal(&bytes).unwrap(), manifest.proposal);
    let selected = manifest
        .groups
        .iter()
        .filter(|g| g.mask & 1 != 0)
        .map(|g| g.mask)
        .collect::<Vec<_>>();
    let act = manifest.act_id([9; 32], 0, &selected).unwrap();
    assert_ne!(
        manifest.act_id([8; 32], 0, &selected).unwrap(),
        act,
        "local payment/key facts are bound"
    );
    assert_ne!(
        manifest.act_id([9; 32], 0, &selected[..1]).unwrap(),
        act,
        "exact group set is bound"
    );
    for field in 0..4 {
        let mut changed = manifest.clone();
        match field {
            0 => changed.groups[0].inputs[0].proposer_nonce = nonce(200_000),
            1 => changed.groups[0].inputs[0].proposer_partial[0] ^= 1,
            2 => changed.offers[0].legacy_offer_mut().unwrap().nonces[0] = nonce(200_001),
            _ => changed.groups[0].inputs[0].others[0].index += 1,
        }
        assert_ne!(changed.id().unwrap(), manifest.id().unwrap());
        assert_ne!(changed.act_id([9; 32], 0, &selected), Ok(act));
    }
    assert_eq!(manifest.validate_layout(&profile, 0), Err(Error::Binding));
}

#[test]
fn owner_authentication_does_not_hide_reused_pairs_under_different_indices() {
    let (profile, mut manifest) = fixture(Scheme::Frost, 5, 3, 0, 12, false);
    manifest.verify_offers(&profile, 0).unwrap();
    // Copy a used pair to a used index in another window of the same owner,
    // and have that owner authenticate it. Window-local uniqueness still holds.
    let first_owner = manifest.offers[0]
        .legacy_offer()
        .unwrap()
        .descriptor
        .scope
        .owner;
    let other = manifest
        .offers
        .iter()
        .enumerate()
        .find(|(i, o)| *i != 0 && o.scope().owner == first_owner)
        .unwrap()
        .0;
    manifest.offers[other].legacy_offer_mut().unwrap().nonces[0] =
        manifest.offers[0].legacy_offer_mut().unwrap().nonces[0];
    let secp = Secp256k1::new();
    let owner = profile
        .owners
        .iter()
        .position(|key| *key == first_owner)
        .unwrap() as u32;
    let offer = manifest.offers[other].legacy_offer_mut().unwrap();
    offer.signature = secp
        .sign_schnorr_no_aux_rand(
            &Message::from_digest(offer.commitment().unwrap()),
            &Keypair::from_secret_key(&secp, &scalar(owner + 1)),
        )
        .serialize();
    assert!(offer.verify(&offer.descriptor.scope));
    assert_eq!(manifest.verify_offers(&profile, 0), Err(Error::Proof));
}

#[test]
fn approval_scope_input_count_and_carrier_author_are_checked() {
    let (profile, manifest) = fixture(Scheme::Frost, 3, 2, 0, 2, false);
    let approval = Approval {
        manifest: manifest.id().unwrap(),
        author: 1,
        contributions: vec![Contribution {
            group: 3,
            partials: vec![[0; 32]; 2],
        }],
    };
    approval.validate_for(&manifest, &profile, 1).unwrap();
    assert_eq!(
        Approval::decode(&approval.encode().unwrap()).unwrap(),
        approval
    );
    assert_eq!(
        approval.validate_for(&manifest, &profile, 2),
        Err(Error::Binding)
    );
    let mut bad = approval.clone();
    bad.manifest[0] ^= 1;
    assert_eq!(
        bad.validate_for(&manifest, &profile, 1),
        Err(Error::Binding)
    );
    let mut bad = approval.clone();
    bad.contributions[0].partials.pop();
    assert_eq!(
        bad.validate_for(&manifest, &profile, 1),
        Err(Error::Binding)
    );
    let mut bad = approval;
    bad.contributions[0].group = 5;
    assert!(bad.validate_for(&manifest, &profile, 1).is_err());
}

#[test]
fn a_saved_plan_recomputes_exact_claims_from_the_immutable_manifest() {
    let (_, manifest) = fixture(Scheme::Frost, 5, 3, 0, 2, false);
    let groups = manifest
        .groups
        .iter()
        .filter(|g| g.mask & (1 << 1) != 0)
        .map(|g| g.mask)
        .collect::<Vec<_>>();
    let plan = manifest.plan([9; 32], 1, &groups).unwrap();
    assert!(plan.matches_manifest(&manifest));
    assert_eq!(
        plan.id().unwrap(),
        manifest.act_id([9; 32], 1, &groups).unwrap()
    );
    let mut missing = plan.clone();
    missing.claims[0].1 ^= 1;
    assert!(!missing.matches_manifest(&manifest));
    let mut changed = manifest.clone();
    changed.groups[0].inputs[0].proposer_nonce = nonce(250_000);
    assert!(!plan.matches_manifest(&changed));
    let mut duplicate = plan.clone();
    duplicate.claims.push(duplicate.claims[0]);
    assert!(duplicate.id().is_err());
    let mut changed_facts = plan.clone();
    changed_facts.facts[0] ^= 1;
    assert_ne!(changed_facts.id().unwrap(), plan.id().unwrap());
    assert!(serde_json::to_vec(&plan).unwrap().len() < crate::store::log::MAX_PAYLOAD_BYTES);
}

#[test]
fn all_supported_maximum_layouts_fit_the_bounded_object_and_fragment_count() {
    use crate::crypto::stream::{Plane, PublisherKey, StreamKey};
    use crate::envelope::{build, open, payload::Payload};
    struct Entropy;
    impl crate::socket::seams::Entropy for Entropy {
        fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
            bytes.fill(23);
            Some(())
        }
    }
    for (scheme, n, t) in [
        (Scheme::Frost, 2, 2),
        (Scheme::Frost, 3, 2),
        (Scheme::Frost, 5, 3),
        (Scheme::Musig2, 20, 20),
    ] {
        let (profile, mut manifest) = fixture(scheme, n, t, n - 1, 32, true);
        manifest.proposal.memo = "m".repeat(crate::envelope::payload::MAX_MEMO_BYTES);
        manifest.proposal.origin_stamp =
            vec![1; crate::table::proposal_lifecycle::MAX_ORIGIN_STAMP_BYTES];
        manifest.verify_offers(&profile, n - 1).unwrap();
        let bytes = manifest.encode().unwrap();
        // Reserve the difference to the full PSBT ceiling rather than assuming
        // this fixture's short scripts exercise the largest possible proposal.
        assert!(bytes.len() + MAX_PSBT_BYTES - manifest.proposal.psbt.len() <= MAX_OBJECT_BYTES);
        let fragments = Fragment::split(n - 1, &bytes).unwrap();
        assert!(fragments.len() <= MAX_FRAGMENTS);
        let stream = StreamKey::derive(Plane::Table, &[35; 32], &profile.wallet).unwrap();
        let seal_key = PublisherKey::from_secret(scalar(50));
        let publisher = PublisherKey::from_secret(scalar(51));
        let check_wrap = |body: Vec<u8>| {
            let payload = Payload::FixedSigning {
                wallet_id: profile.wallet,
                unsigned_txid: manifest.proposal.txid().unwrap(),
                body,
            };
            assert_eq!(
                Payload::decode(&payload.encode().unwrap()).unwrap(),
                payload
            );
            let wrap = build::build_wrap(
                &stream,
                &publisher,
                &seal_key,
                &payload,
                &profile.wallet,
                1000,
                &mut Entropy,
            )
            .unwrap();
            assert!(wrap.event.len() <= crate::socket::event::MAX_EVENT_BYTES);
            let opened = open::open_minted_wrap(&stream, &profile.wallet, &wrap).unwrap();
            assert_eq!(opened.payload, payload);
            (wrap.event.len(), opened.seal_json.len())
        };
        let mut wire_bytes = 0;
        for f in &fragments {
            assert!(f.encode().unwrap().len() + 128 < crate::envelope::payload::CLASSES[2]);
            wire_bytes += check_wrap(f.encode().unwrap()).0;
        }
        assert_eq!(Fragment::assemble(n - 1, &fragments).unwrap(), bytes);
        assert_eq!(Manifest::decode(&bytes).unwrap(), manifest);
        let author = 0;
        let contributions = manifest
            .groups
            .iter()
            .filter(|g| g.mask & 1 != 0)
            .map(|g| Contribution {
                group: g.mask,
                partials: vec![[0; 32]; 32],
            })
            .collect();
        let approval = Approval {
            manifest: manifest.id().unwrap(),
            author,
            contributions,
        };
        approval.validate_for(&manifest, &profile, author).unwrap();
        assert!(approval.encode().unwrap().len() + 128 < crate::envelope::payload::CLASSES[0]);
        let (approval_wrap, approval_seal) = check_wrap(approval.encode().unwrap());
        assert!(
            approval_seal + crate::store::signing_blobs::HEADER
                <= crate::store::signing_blobs::Kind::FixedPublication.limit()
        );
        println!("fixed {scheme:?} {t}-of-{n}: {} manifest fragments / {wire_bytes} wire bytes; approval {approval_wrap} wire / {approval_seal} retained bytes", fragments.len());
    }
}

#[test]
fn byte_fragments_reorder_but_never_merge_changed_or_missing_ranges() {
    let bytes = vec![7; FRAGMENT_BYTES * 2 + 1];
    let fragments = Fragment::split(1, &bytes).unwrap();
    for f in &fragments {
        assert_eq!(Fragment::decode(&f.encode().unwrap()).unwrap(), *f);
    }
    assert_eq!(
        Fragment::assemble(1, &fragments[..2]),
        Err(Error::Incomplete)
    );
    let mut reversed = fragments.clone();
    reversed.reverse();
    assert_eq!(Fragment::assemble(1, &reversed).unwrap(), bytes);
    reversed.push(fragments[0].clone());
    assert_eq!(Fragment::assemble(1, &reversed).unwrap(), bytes);
    let mut changed = fragments[0].clone();
    changed.bytes[0] ^= 1;
    reversed.push(changed);
    assert_eq!(Fragment::assemble(1, &reversed), Err(Error::Conflict));
    let mut wrong = fragments.clone();
    wrong[0].author = 2;
    assert_eq!(Fragment::assemble(1, &wrong), Err(Error::Binding));
    let mut wrong = fragments;
    wrong[1].bytes[1] ^= 1;
    assert_eq!(Fragment::assemble(1, &wrong), Err(Error::Binding));
}

#[test]
fn truncated_trailing_unknown_and_oversized_objects_are_refused() {
    let (_, manifest) = fixture(Scheme::Musig2, 2, 2, 0, 1, false);
    let bytes = manifest.encode().unwrap();
    for end in 0..bytes.len() {
        assert!(Manifest::decode(&bytes[..end]).is_err());
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(Manifest::decode(&trailing).is_err());
    let mut future = bytes;
    future[0] += 1;
    assert!(Manifest::decode(&future).is_err());
    assert_eq!(
        Fragment::split(0, &vec![0; MAX_OBJECT_BYTES + 1]),
        Err(Error::Capacity)
    );
    let mut length = Fragment::split(0, &[1]).unwrap().remove(0);
    length.length = u32::MAX;
    assert_eq!(length.encode(), Err(Error::Capacity));
    let mut count = vec![VERSION, 0, 0];
    count.extend(u32::MAX.to_be_bytes());
    assert_eq!(Manifest::decode(&count), Err(Error::Capacity));
}

/// A compressed point encoding whose x-coordinate, 5, is not on secp256k1:
/// 5^3 + 7 is not a square modulo the field prime.
fn off_curve_point() -> [u8; 33] {
    let mut point = [0; 33];
    point[0] = 2;
    point[32] = 5;
    point
}

/// An off-curve point inside an offer is refused even though the offer's
/// owner signed it. The offer is re-signed over its new commitment, so the
/// point is the only thing wrong with it. The same re-signing over a valid
/// replacement pair is accepted.
#[test]
fn an_off_curve_point_in_a_signed_offer_is_refused() {
    assert!(
        PublicKey::from_slice(&off_curve_point()).is_err(),
        "the test point is off the curve"
    );
    let (profile, manifest) = fixture(Scheme::Frost, 3, 2, 0, 1, false);
    manifest.verify_offers(&profile, 0).unwrap();
    let secp = Secp256k1::new();
    let seat = profile
        .owners
        .iter()
        .position(|key| {
            *key == manifest.offers[0]
                .legacy_offer()
                .unwrap()
                .descriptor
                .scope
                .owner
        })
        .unwrap() as u32;
    let resign = |offer: &mut Offer| {
        offer.signature = secp
            .sign_schnorr_no_aux_rand(
                &Message::from_digest(offer.commitment().unwrap()),
                &Keypair::from_secret_key(&secp, &scalar(seat + 1)),
            )
            .serialize();
    };
    let mut valid = manifest.clone();
    valid.offers[0].legacy_offer_mut().unwrap().nonces[0] = nonce(900_000);
    resign(valid.offers[0].legacy_offer_mut().unwrap());
    assert!(
        valid.verify_offers(&profile, 0).is_ok(),
        "a re-signed valid pair is accepted"
    );
    for half in [0..33_usize, 33..66] {
        let mut bad = manifest.clone();
        bad.offers[0].legacy_offer_mut().unwrap().nonces[0][half]
            .copy_from_slice(&off_curve_point());
        resign(bad.offers[0].legacy_offer_mut().unwrap());
        let offer = bad.offers[0].legacy_offer().unwrap();
        assert!(
            offer.commitment().is_some(),
            "the offer is still well formed"
        );
        assert!(
            !offer.verify(&offer.descriptor.scope),
            "an owner signature does not make the point valid"
        );
        assert!(
            bad.validate_layout(&profile, 0).is_ok(),
            "the layout is still valid"
        );
        assert_eq!(bad.verify_offers(&profile, 0), Err(Error::Proof));
    }
}

/// The proposer's own nonce sits in a group input, where no offer signature
/// covers it. An off-curve point there still decodes and keeps a valid
/// layout and valid offers, but the manifest is refused.
#[test]
fn an_off_curve_proposer_nonce_is_refused() {
    let (profile, manifest) = fixture(Scheme::Frost, 3, 2, 0, 1, false);
    for half in [0..33_usize, 33..66] {
        let mut bad = manifest.clone();
        bad.groups[0].inputs[0].proposer_nonce[half].copy_from_slice(&off_curve_point());
        assert_eq!(
            Manifest::decode(&bad.encode().unwrap()).unwrap(),
            bad,
            "decoding alone does not check points"
        );
        assert!(
            bad.validate_layout(&profile, 0).is_ok(),
            "the layout is still valid"
        );
        assert!(
            bad.offers.iter().all(|offer| offer.verify(&offer.scope())),
            "every offer is still valid"
        );
        assert_eq!(bad.verify_offers(&profile, 0), Err(Error::Proof));
    }
}

/// Approval and offer encodings are exact. Every truncation, a trailing
/// byte, an oversized input and a changed version or kind byte are refused.
/// An offer whose nonce list is shorter or longer than its count cannot be
/// encoded at all.
#[test]
fn truncated_or_trailing_approval_and_offer_encodings_are_refused() {
    let (profile, manifest) = fixture(Scheme::Frost, 3, 2, 0, 2, false);
    let approval = Approval {
        manifest: manifest.id().unwrap(),
        author: 1,
        contributions: vec![Contribution {
            group: 3,
            partials: vec![[5; 32]; 2],
        }],
    };
    approval.validate_for(&manifest, &profile, 1).unwrap();
    let bytes = approval.encode().unwrap();
    assert_eq!(Approval::decode(&bytes).unwrap(), approval);
    for end in 0..bytes.len() {
        assert!(
            Approval::decode(&bytes[..end]).is_err(),
            "a truncated approval is refused"
        );
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(Approval::decode(&trailing), Err(Error::Encoding));
    let mut oversized = bytes.clone();
    oversized.resize(MAX_APPROVAL_BYTES + 1, 0);
    assert_eq!(Approval::decode(&oversized), Err(Error::Capacity));
    for position in [0_usize, 1] {
        let mut changed = bytes.clone();
        changed[position] ^= 1;
        assert_eq!(
            Approval::decode(&changed),
            Err(Error::Encoding),
            "another version or kind is refused"
        );
    }

    let offer = manifest.offers[0].legacy_offer().unwrap();
    let bytes = encode_offer(offer).unwrap();
    assert_eq!(decode_offer(&bytes).unwrap(), *offer);
    for end in 0..bytes.len() {
        assert!(
            decode_offer(&bytes[..end]).is_err(),
            "a truncated offer is refused"
        );
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(decode_offer(&trailing), Err(Error::Encoding));
    let mut oversized = bytes.clone();
    oversized.resize(MAX_OFFER_BYTES + 1, 0);
    assert_eq!(decode_offer(&oversized), Err(Error::Capacity));
    for position in [0_usize, 1] {
        let mut changed = bytes.clone();
        changed[position] ^= 1;
        assert_eq!(
            decode_offer(&changed),
            Err(Error::Encoding),
            "another version or kind is refused"
        );
    }
    let mut short = offer.clone();
    short.nonces.pop();
    assert_eq!(
        encode_offer(&short),
        Err(Error::Proof),
        "a missing nonce is refused"
    );
    let mut long = offer.clone();
    long.nonces.push(nonce(9_999));
    assert_eq!(
        encode_offer(&long),
        Err(Error::Proof),
        "an extra nonce is refused"
    );
}

fn tally_claim_fixture(profile: &Profile, mut manifest: Manifest) -> Manifest {
    use roundtable_core::motion::{tally_codec, tally_nonce};
    let secp = Secp256k1::new();
    for (index, offer) in manifest.offers.iter_mut().enumerate() {
        let old = offer.legacy_offer().unwrap();
        let scope = &old.descriptor.scope;
        let owner = profile
            .owners
            .iter()
            .position(|key| *key == scope.owner)
            .unwrap() as u8;
        let mut tally = tally_nonce::Offer {
            header: tally_nonce::Header {
                scheme: scope.scheme,
                owner,
                proposer: scope.proposer,
                count: old.descriptor.count,
                network: [4; 32],
                wallet: scope.wallet,
                configuration: scope.configuration,
                owner_seal: scope.owner,
                publisher: scope.owner,
                history: [5; 32],
                domain: [6; 32],
                policy: [7; 32],
                salt: old.descriptor.salt,
                generation: old.descriptor.generation,
                anchor: 4_000,
                created_height: 100,
                created_block: [8; 32],
                expires_height: 676,
            },
            pairs: old.nonces.clone(),
            tags: (0..old.descriptor.count)
                .map(|slot| {
                    let mut tag = [0; 32];
                    tag[0] = index as u8 + 1;
                    tag[1] = slot;
                    tag
                })
                .collect(),
            signature: [0; 64],
        };
        let message = tally_codec::tagged(b"Roundtable/Tally/v2/offer", &tally.unsigned().unwrap());
        tally.signature = secp
            .sign_schnorr_no_aux_rand(
                &Message::from_digest(message),
                &Keypair::from_secret_key(&secp, &scalar(u32::from(owner) + 1)),
            )
            .serialize();
        tally.verify().unwrap();
        *offer = ManifestOffer::Tally(tally);
    }
    manifest.verify_offers(profile, profile.proposer).unwrap();
    manifest
}

#[test]
fn own_claims_checks_each_slot_alias_and_current_header() {
    for scheme in [Scheme::Musig2, Scheme::Frost] {
        let (members, threshold) = if scheme == Scheme::Frost {
            (5, 3)
        } else {
            (2, 2)
        };
        let (profile, manifest) = fixture(scheme, members, threshold, 0, 2, false);
        manifest.verify_offers(&profile, 0).unwrap();
        #[allow(unused_mut)] // Tally adds the independently authenticated format.
        let mut cases = vec![manifest.clone()];
        cases.push(tally_claim_fixture(&profile, manifest));
        for original in cases {
            let selected = original
                .groups
                .iter()
                .filter(|g| g.mask & 2 != 0)
                .map(|g| g.mask)
                .collect::<Vec<_>>();
            let expected = original.own_claims(1, &selected).unwrap();
            assert_eq!(
                expected.values().map(|mask| mask.count_ones()).sum::<u32>(),
                selected.len() as u32 * 2
            );
            assert_eq!(original.own_claims(1, &selected).unwrap(), expected);
            let first = original.groups[0].inputs[0].others[0];
            let index = usize::from(first.offer);
            let mut duplicate = original.clone();
            duplicate.groups[0].inputs[1].others[0] = first;
            assert_eq!(duplicate.own_claims(1, &selected), Err(Error::Layout));
            // A second offer index with the same header is the same window.
            let mut alias = original.clone();
            let alias_index = alias.offers.len() as u8;
            alias.offers.push(alias.offers[index].clone());
            alias.groups[0].inputs[1].others[0] = NonceRef {
                offer: alias_index,
                index: first.index,
            };
            assert_eq!(alias.own_claims(1, &selected), Err(Error::Layout));
            let mut overrun = original.clone();
            overrun.groups[0].inputs[1].others[0].index = overrun.offers[index].count();
            assert_eq!(overrun.own_claims(1, &selected), Err(Error::Layout));
            let mut missing = original.clone();
            missing.groups[0].inputs[1].others[0].offer = u8::MAX;
            assert_eq!(missing.own_claims(1, &selected), Err(Error::Layout));
            // Public read-model faults; offer authentication remains separate.
            let mut changed = original.clone();
            match &mut changed.offers[index] {
                ManifestOffer::Legacy(o) => o.descriptor.salt[0] ^= 1,
                ManifestOffer::Tally(o) => o.header.salt[0] ^= 1,
            }
            assert_ne!(changed.own_claims(1, &selected).unwrap(), expected);
            let mut invalid = original.clone();
            match &mut invalid.offers[index] {
                ManifestOffer::Legacy(o) => o.descriptor.generation = 0,
                ManifestOffer::Tally(o) => o.header.generation = 0,
            }
            assert_eq!(invalid.own_claims(1, &selected), Err(Error::Binding));
            // This projection visits selected references only; complete manifest
            // authentication/layout admission remains a separate boundary.
            let mut unused = original.clone();
            unused.offers.push(invalid.offers[index].clone());
            assert_eq!(unused.own_claims(1, &selected).unwrap(), expected);
            assert_eq!(
                original.own_claims(1, &[selected[0], selected[0]]),
                Err(Error::Binding)
            );
            assert_eq!(original.own_claims(0, &selected), Err(Error::Binding));
            assert_eq!(original.own_claims(1, &selected).unwrap(), expected);
        }
    }
}

#[test]
fn own_claims_refuses_oversized_nonce_bit_without_panicking() {
    for scheme in [Scheme::Musig2, Scheme::Frost] {
        let (profile, manifest) = fixture(scheme, 2, 2, 0, 2, false);
        #[allow(unused_mut)] // Tally adds the second authenticated format.
        let mut cases = vec![manifest.clone()];
        cases.push(tally_claim_fixture(&profile, manifest));
        let refused = cases
            .into_iter()
            .map(|mut bad| {
                let reference = &mut bad.groups[0].inputs[0].others[0];
                reference.index = 32;
                match &mut bad.offers[usize::from(reference.offer)] {
                    ManifestOffer::Legacy(o) => o.descriptor.count = 33,
                    ManifestOffer::Tally(o) => o.header.count = 33,
                }
                matches!(
                    std::panic::catch_unwind(|| bad.own_claims(1, &[3])),
                    Ok(Err(Error::Layout))
                )
            })
            .collect::<Vec<_>>();
        assert!(
            refused.iter().all(|r| *r),
            "slot32 with a malformed count must return Layout, never panic: {refused:?}"
        );
    }
}
