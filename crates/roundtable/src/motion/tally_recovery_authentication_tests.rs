//! Current original authentication with an already checked public vector.
use super::{tally_manifest_tests::preprocessing, tally_supply_tests::chain_view, *};
use crate::{
    crypto::stream::{Plane, StreamKey},
    envelope::{build, payload::Payload},
    table::fixed_signing::{
        authenticate_approval, authenticate_verified_approval, RecoveredApproval,
    },
};

fn schemes() -> Vec<Scheme> {
    vec![Scheme::Musig2, Scheme::Frost]
}
fn setup(scheme: Scheme, maximum: bool) -> (Rig, Checked, VerifiedApproval, StreamKey, Vec<u8>) {
    let members = if scheme == Scheme::Frost {
        5
    } else if maximum {
        20
    } else {
        3
    };
    let threshold = if scheme == Scheme::Frost { 3 } else { members };
    let mut rig = super::fixture(scheme, members, threshold, 0, if maximum { 32 } else { 3 });
    let (policy, offers) = preprocessing(&mut rig);
    let prepared = rig
        .context
        .prepare_tally_proposal(
            rig.proposal.clone(),
            offers,
            rig.layout.clone(),
            &policy,
            &chain_view(100, &[100]),
        )
        .unwrap();
    let checked = rig
        .context
        .produce(&prepared, rig.keys.secret(0), &mut FixedEntropy(7))
        .unwrap();
    // Each secret nonce is consumed once, entirely before the public checks.
    let approval = approve(&mut rig, &checked, 1);
    let verified = checked.verify_approval(approval, 1).unwrap();
    let stream = StreamKey::derive(Plane::Table, &[45; 32], &checked.profile().wallet).unwrap();
    let original = seal(
        &rig,
        &checked,
        &stream,
        1,
        checked.profile().wallet,
        checked.manifest().proposal.txid().unwrap(),
        verified.approval().encode().unwrap(),
    );
    (rig, checked, verified, stream, original)
}
fn seal(
    rig: &Rig,
    checked: &Checked,
    stream: &StreamKey,
    author: usize,
    wallet_id: [u8; 32],
    unsigned_txid: bitcoin::Txid,
    body: Vec<u8>,
) -> Vec<u8> {
    build::build_seal(
        stream,
        &SealKey(rig.owners[author]),
        &Payload::FixedSigning {
            wallet_id,
            unsigned_txid,
            body,
        },
        &checked.profile().wallet,
        1000,
        &mut FixedEntropy(51),
    )
    .unwrap()
}
fn same(actual: &RecoveredApproval, expected: &RecoveredApproval) {
    assert_eq!(actual.plan(), expected.plan());
    assert_eq!(actual.body(), expected.body());
    assert!(actual.artifact() == expected.artifact());
}

#[test]
fn verified_recovery_authenticates_current_original_and_exact_full_proof_both_schemes() {
    use bitcoin::hashes::Hash;
    for scheme in schemes() {
        let (mut rig, mut checked, verified, stream, original) = setup(scheme, false);
        let other_body = approve(&mut rig, &checked, 2);
        let other = checked.verify_approval(other_body, 2).unwrap();
        let reference = authenticate_approval(&checked, 1, &stream, &original).unwrap();
        let private = private_entry_observer::Capture::start();
        let work = approval_verification_observer::Capture::start();
        same(
            &authenticate_verified_approval(&checked, 1, &stream, &original, &verified).unwrap(),
            &reference,
        );
        assert!(authenticate_verified_approval(&checked, 1, &stream, &original, &other).is_err());
        for author in [0, 2, 255] {
            assert!(authenticate_verified_approval(
                &checked, author, &stream, &original, &verified
            )
            .is_err());
        }
        let wrong_stream =
            StreamKey::derive(Plane::Table, &[46; 32], &checked.profile().wallet).unwrap();
        assert!(
            authenticate_verified_approval(&checked, 1, &wrong_stream, &original, &verified)
                .is_err()
        );
        assert!(authenticate_verified_approval(
            &checked,
            1,
            &stream,
            &original[..original.len() - 1],
            &verified
        )
        .is_err());
        let txid = checked.manifest().proposal.txid().unwrap();
        let wallet = checked.profile().wallet;
        let body = verified.approval().encode().unwrap();
        let mut bad_wallet = wallet;
        bad_wallet[0] ^= 1;
        let mut altered = verified.approval().clone();
        altered
            .contributions
            .last_mut()
            .unwrap()
            .partials
            .last_mut()
            .unwrap()[0] ^= 1;
        for (author, wallet_id, txid, body) in [
            (2, wallet, txid, body.clone()),
            (1, bad_wallet, txid, body.clone()),
            (
                1,
                wallet,
                bitcoin::Txid::from_byte_array([4; 32]),
                body.clone(),
            ),
            (1, wallet, txid, altered.encode().unwrap()),
        ] {
            let different = seal(&rig, &checked, &stream, author, wallet_id, txid, body);
            assert!(
                authenticate_verified_approval(&checked, 1, &stream, &different, &verified)
                    .is_err()
            );
        }
        // The ordinary encoder already rejects malformed approval bodies.
        // Authenticate an invalid received frame through the shared carrier.
        let payload = Payload::FixedSigning {
            wallet_id: wallet,
            unsigned_txid: txid,
            body: body.clone(),
        };
        let mut frame = payload.encode().unwrap();
        let offsets: Vec<_> = frame
            .windows(body.len())
            .enumerate()
            .filter_map(|(i, bytes)| (bytes == body).then_some(i))
            .collect();
        assert_eq!(offsets.len(), 1);
        frame[offsets[0]] ^= 0xff;
        let malformed = build::build_frame_seal(
            &stream,
            &SealKey(rig.owners[1]),
            &frame,
            &wallet,
            1000,
            &mut FixedEntropy(52),
        )
        .unwrap();
        assert!(
            authenticate_verified_approval(&checked, 1, &stream, &malformed, &verified).is_err()
        );
        // Isolate both proof bindings even though ordinary constructors keep
        // these private fields immutable and mutually consistent.
        checked.facts[0] ^= 1;
        assert!(
            authenticate_verified_approval(&checked, 1, &stream, &original, &verified).is_err()
        );
        checked.facts[0] ^= 1;
        checked.id[0] ^= 1;
        assert!(
            authenticate_verified_approval(&checked, 1, &stream, &original, &verified).is_err()
        );
        checked.id[0] ^= 1;
        same(
            &authenticate_verified_approval(&checked, 1, &stream, &original, &verified).unwrap(),
            &reference,
        );
        assert_eq!(
            work.count(),
            0,
            "proof-bound authentication must not repeat partial verification"
        );
        assert!(private.entries().is_empty());
        if verified.approval().contributions.len() > 1 {
            let mut subset = verified.approval().clone();
            subset.contributions.pop();
            let partial_proof = checked.verify_approval(subset.clone(), 1).unwrap();
            let partial_seal = seal(
                &rig,
                &checked,
                &stream,
                1,
                wallet,
                txid,
                subset.encode().unwrap(),
            );
            assert!(authenticate_verified_approval(
                &checked,
                1,
                &stream,
                &partial_seal,
                &partial_proof
            )
            .is_err());
            assert!(authenticate_approval(&checked, 1, &stream, &partial_seal).is_err());
        }
        assert!(private.entries().is_empty());
    }
}

#[test]
#[ignore = "100 public authentication samples; not full recovery/native/G3 qualification"]
fn tally_maximum_recovery_authentication_cost() {
    for scheme in schemes() {
        let (_, checked, verified, stream, original) = setup(scheme, true);
        let profile = if scheme == Scheme::Frost {
            "frost-3of5"
        } else {
            "musig2-20of20"
        };
        let components: usize = verified
            .approval()
            .contributions
            .iter()
            .map(|g| g.partials.len())
            .sum();
        assert_eq!(components, if scheme == Scheme::Frost { 96 } else { 32 });
        assert_eq!(checked.profile().inputs, 32);
        let private = private_entry_observer::Capture::start();
        let work = approval_verification_observer::Capture::start();
        eprintln!("Maximum recovery fixture: profile={profile} inputs=32 components={components} samples=100");
        for sample in 0..100 {
            let before = work.count();
            let start = std::time::Instant::now();
            let reference = authenticate_approval(&checked, 1, &stream, &original).unwrap();
            let full = start.elapsed().as_micros();
            assert_eq!(work.count() - before, components);
            let before = work.count();
            let start = std::time::Instant::now();
            let actual =
                authenticate_verified_approval(&checked, 1, &stream, &original, &verified).unwrap();
            let reused = start.elapsed().as_micros();
            assert_eq!(work.count(), before);
            same(&actual, &reference);
            assert!(private.entries().is_empty());
            eprintln!("Maximum recovery cost: profile={profile} sample={sample} phase=full work_us={full}");
            eprintln!("Maximum recovery cost: profile={profile} sample={sample} phase=verified work_us={reused}");
        }
    }
}
