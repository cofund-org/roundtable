//! First public step of the upstream ChillDKG 0.7.0 participant vector.
#[path = "../src/wallet/signers/chilldkg.rs"]
mod chilldkg;
#[path = "../src/wallet/signers/frost.rs"]
mod frost;
#[path = "../src/wallet/signers/frost_dkg.rs"]
mod frost_dkg;
use bitcoin::{hex::FromHex, secp256k1::SecretKey};
use roundtable::wallet_signer::formation::FrostParticipant;
use roundtable_core::spend_verification::frost::dkg::SessionParameters;
#[test]
fn browser_dkg_emits_upstream_round_one_vector() {
    let key = SecretKey::from_slice(
        &<[u8; 32]>::from_hex("ADE179B2C56CB75868D44B333C16C89CB00DFDE378AD79C84D0CCE856E4F9207")
            .unwrap(),
    )
    .unwrap();
    let entropy =
        <[u8; 32]>::from_hex("42B53D62E27380D6F7096EDA1C28C57DDB89FCD4CE5B843EDAC220E165B5A7EC")
            .unwrap();
    let roster = [
        "03AED316469060698D774150EFD7F8F406A2BAB516DD7D22CB258323C59C6417F3",
        "03AEB5AE20783D4858F6767747963F144C7DB8ABA328625CC8A87F7676D8CDEEE7",
        "021A48BBCCAC751AE9EC1EA7A7F8D421D5FD60AAB44E6D2F37B31873098A77B7A3",
    ]
    .map(|k| <[u8; 33]>::from_hex(k).unwrap())
    .to_vec();
    let host = frost_dkg::Host(key);
    let (state, message) = host
        .begin(&SessionParameters::new(2, roster).unwrap(), entropy)
        .unwrap();
    assert_eq!(
        state.parameters().host_public_keys()[state.participant_id() as usize],
        host.host_public()
    );
    assert_eq!(message,Vec::<u8>::from_hex("036BEE122EF60CBBB5DFC3572FE6D3A9AC0B35BB427E250F42C38F7C8229889CAB03E99E34AA2A0646563DF90F2407D0D0E345EAE2CF7F07F9F6561302F724EFA74708AE5A94BBDD3FC53924623E0D6764E089D679048F699118D7807884AD13CF484866D8210BCB76DAEB103AD6BA1CED0DBFE78F1E8A44F26FC69D5464BF23324D0260537C74BC2B79676CDE217FFA7D48236D4A309954153DEB39A31AADF6B369CCC6C144287B356EF70378A7F1054FF00354A01352587DC076554A82CD324B66A17006774A86C116C19F2C021793EAB87DF19EE3A978C60F757BA192DA23BAE5F56A3612D0720F35828FCFBA9DFEA790883B185A8B75A27449AF23169C919B47C7").unwrap());
}

#[test]
fn browser_participants_reopen_their_own_continuation_and_sign_as_a_subset() {
    use roundtable::wallet_signer::formation::StorageScope;
    use roundtable_core::spend_verification::frost::{dkg, PublicNonce, Session};
    let hosts = [1, 2, 3].map(|n| frost_dkg::Host(SecretKey::from_slice(&[n; 32]).unwrap()));
    let params =
        SessionParameters::new(2, hosts.iter().map(FrostParticipant::host_public).collect())
            .unwrap();
    let scope = |id: u8| StorageScope {
        history: [7; 32],
        setup: [4; 32],
        context: vec![9, id],
    };
    let (states, round1): (Vec<_>, Vec<_>) = hosts
        .iter()
        .enumerate()
        .map(|(i, h)| h.begin(&params, [20 + i as u8; 32]).unwrap())
        .unzip();
    let (coordinator, message) = dkg::coordinator_step1(&params, &round1).unwrap();
    let (ciphertexts, signatures): (Vec<_>, Vec<_>) = hosts
        .iter()
        .zip(states)
        .enumerate()
        .map(|(i, (host, state))| {
            host.respond(
                &scope(i as u8),
                state,
                &message,
                [40 + i as u8; 32],
                [60 + i as u8; 32],
            )
            .unwrap()
        })
        .unzip();
    let (certificate, recovery) = dkg::coordinator_finalize(coordinator, &signatures).unwrap();
    let mut acks = Vec::new();
    let mut shares = Vec::new();
    for (i, host) in hosts.iter().enumerate() {
        assert!(host
            .finalize(&scope((i + 1) as u8), &ciphertexts[i], &certificate)
            .is_err());
        let restored = host
            .finalize(&scope(i as u8), &ciphertexts[i], &certificate)
            .unwrap();
        assert_eq!(restored.recovery, recovery);
        assert_eq!(restored.participant_id as usize, i);
        assert_eq!(
            restored.share.public_share(),
            host.recover(&recovery).unwrap().share.public_share()
        );
        acks.push(host.acknowledge(&recovery, [70 + i as u8; 32]).unwrap());
        shares.push(restored.share);
    }
    dkg::recovery_acks_verify(&recovery, &acks).unwrap();
    let message = [31; 32];
    let info = recovery.threshold_info();
    let mut output = info.root();
    output[0] = 2;
    let nonces = [0u8, 2u8].map(|seat| {
        let nonce = shares[seat as usize]
            .nonce(
                [100 + seat; 32],
                b"browser subset fixture",
                output,
                Some(message),
            )
            .unwrap();
        (seat, nonce)
    });
    let public = nonces
        .iter()
        .map(|(seat, nonce)| {
            (
                u32::from(*seat),
                PublicNonce::from_bytes(nonce.public()).unwrap(),
            )
        })
        .collect();
    let session = Session::new(info.clone(), public, vec![], message.to_vec()).unwrap();
    let partials = nonces
        .into_iter()
        .map(|(seat, nonce)| {
            let partial = nonce.sign(seat, &session).unwrap();
            session.verify_partial(u32::from(seat), partial).unwrap();
            (u32::from(seat), partial)
        })
        .collect::<Vec<_>>();
    session.aggregate(&partials).unwrap();
}
