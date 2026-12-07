//! General production payment/session algebra with actual Tally preprocessing.
//! Approval computation here is the existing primitive test helper, not a
//! qualification of the pending durable private-entry controller.
use super::tally_supply_tests::{chain_view, policy};
use super::*;
use crate::motion::{
    sign_protocol::ManifestOffer,
    tally_nonce::{Header, Offer as TallyOffer},
    tally_policy::Policy,
};
use crate::store::nonce_domain;

pub(super) fn preprocessing(rig: &mut Rig) -> (Policy, Vec<TallyOffer>) {
    let policy = policy(rig);
    let domains = (0..rig.owners.len())
        .map(|i| nonce_domain::Secret::fresh(&mut FixedEntropy(i as u8 + 80)).unwrap())
        .collect::<Vec<_>>();
    rig.nonces.clear();
    let mut offers = Vec::new();
    for legacy in &rig.offers {
        let d = &legacy.descriptor;
        let owner = policy
            .roster
            .iter()
            .position(|p| p.0 == d.scope.owner)
            .unwrap() as u8;
        let h = Header {
            scheme: d.scope.scheme,
            owner,
            proposer: d.scope.proposer,
            count: d.count,
            network: policy.network,
            wallet: policy.wallet,
            configuration: policy.configuration,
            owner_seal: policy.roster[owner as usize].0,
            publisher: policy.roster[owner as usize].1,
            history: policy.history,
            domain: domains[owner as usize].id(),
            policy: policy.id().unwrap(),
            salt: d.salt,
            generation: d.generation,
            anchor: 1_700_000_000,
            created_height: 100,
            created_block: [23; 32],
            expires_height: policy.timing.expiry(100).unwrap(),
        };
        let source = factory(rig, owner);
        let offer = source
            .tally_offer(h.clone(), &policy, &domains[owner as usize])
            .unwrap();
        let id = ManifestOffer::Tally(offer.clone()).id().unwrap();
        let nonces = (0..h.count)
            .map(|index| {
                source
                    .tally_nonce(&h, &policy, &domains[owner as usize], index)
                    .unwrap()
            })
            .collect::<Vec<_>>();
        for (index, nonce) in nonces.into_iter().enumerate() {
            assert_eq!(nonce.public(), offer.pairs[index]);
            assert!(rig.nonces.insert((owner, id, index as u8), nonce).is_none());
        }
        offers.push(offer);
    }
    (policy, offers)
}
pub(super) fn tally_proposal(rig: &mut Rig) -> (Policy, Checked) {
    let (policy, offers) = preprocessing(rig);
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
        .produce(
            &prepared,
            rig.keys.secret(rig.proposal.proposer),
            &mut FixedEntropy(7),
        )
        .unwrap();
    (policy, checked)
}

#[test]
fn tally_manifests_bind_real_nonces_across_general_musig2_and_frost_layouts() {
    for (scheme, n, t, proposer, inputs) in [
        (Scheme::Musig2, 2, 2, 0, 2),
        (Scheme::Musig2, 20, 20, 19, 32),
        (Scheme::Frost, 3, 2, 1, 2),
        (Scheme::Frost, 5, 3, 4, 32),
    ] {
        let mut rig = fixture(scheme, n, t, proposer, inputs);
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
        assert_eq!(&prepared.template.encode().unwrap()[..2], &[2, 0]);
        assert!(rig
            .context
            .restore_proposal(&prepared.template.encode().unwrap())
            .is_err());
        let checked = rig
            .context
            .produce(&prepared, rig.keys.secret(proposer), &mut FixedEntropy(7))
            .unwrap();
        let bytes = checked.manifest.encode().unwrap();
        let decoded = Manifest::decode(&bytes).unwrap();
        assert_eq!(decoded.encode().unwrap(), bytes);
        assert!(rig.context.check(decoded.clone(), proposer).is_err());
        let receiver = rig.context.check_tally(decoded, proposer, &policy).unwrap();
        assert_eq!(checked.id, receiver.id);
        let mut approvals = Vec::new();
        for seat in (0..n).rev().filter(|s| *s != proposer) {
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
            rig.nonces.is_empty(),
            "every general-layout resource moved once"
        );
        for offer in &checked.manifest.offers {
            assert!(offer.legacy_descriptor().is_err());
        }
    }
}

#[test]
fn tally_manifest_admission_refuses_wrong_policy_mixed_modes_and_stale_naming() {
    let mut rig = fixture(Scheme::Musig2, 3, 3, 0, 2);
    let (policy, offers) = preprocessing(&mut rig);
    let prepare = |p: &Policy, height| {
        rig.context.prepare_tally_proposal(
            rig.proposal.clone(),
            offers.clone(),
            rig.layout.clone(),
            p,
            &chain_view(height, &[100]),
        )
    };
    assert!(prepare(&policy, 100 + policy.timing.lifetime - policy.timing.naming).is_err());
    let mut wrong = policy.clone();
    wrong.history[0] ^= 1;
    assert!(prepare(&wrong, 100).is_err());
    let prepared = prepare(&policy, 100).unwrap();
    let checked = rig
        .context
        .produce(&prepared, rig.keys.secret(0), &mut FixedEntropy(7))
        .unwrap();
    assert!(rig
        .context
        .check_tally(checked.manifest.clone(), 0, &wrong)
        .is_err());
    let (_, _, _directory, mut ledger, marker) =
        durable_rig(Scheme::Musig2, "tally-legacy-refusal");
    let before = ledger.nonce_windows().unwrap();
    assert!(matches!(
        crate::table::fixed_signing::approve(
            &mut ledger,
            &marker,
            &checked,
            1,
            &own_groups(&checked, 1),
            b"Tally evidence cannot enter the legacy private path",
            &factory(&rig, 1),
        ),
        Err(crate::table::fixed_signing::Error::Binding)
    ));
    assert_eq!(ledger.nonce_windows().unwrap(), before);

    let mut mixed = checked.manifest.clone();
    mixed.offers[0] = ManifestOffer::Legacy(rig.offers[0].clone());
    assert!(mixed.encode().is_err());
    assert!(rig.context.check_tally(mixed, 0, &policy).is_err());
    let mut bytes = checked.manifest.encode().unwrap();
    bytes[0] = 1;
    assert!(Manifest::decode(&bytes).is_err());
    // Expiry does not invalidate already verified public signatures/plans.
    assert!(rig
        .context
        .check_tally(checked.manifest.clone(), 0, &policy)
        .is_ok());
}
