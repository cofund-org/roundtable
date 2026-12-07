use super::*;
use super::{codec, types::Cbor};
use bitcoin::secp256k1::SecretKey;
use std::collections::BTreeMap;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
fn hex(b: &[u8]) -> String {
    crate::socket::event::lower_hex(b)
}
fn secret(n: u8) -> SecretKey {
    let mut b = [0; 32];
    b[31] = n;
    SecretKey::from_slice(&b).unwrap()
}
fn fixtures() -> serde_json::Value {
    serde_json::from_str(include_str!(
        "../../../../roundtable-core/tests/fixtures/negotiation/message_vectors.json"
    ))
    .unwrap()
}
fn records() -> BTreeMap<String, Wire> {
    let f = fixtures();
    f["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .chain(f["valid_variants"].as_array().unwrap())
        .map(|r| {
            (
                r["name"].as_str().unwrap().to_owned(),
                Wire::decode(&unhex(r["cbor_hex"].as_str().unwrap())).unwrap(),
            )
        })
        .collect()
}
#[test]
fn independent_canonical_cbor_vectors() {
    let f: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../roundtable-core/tests/fixtures/negotiation/cbor_vectors.json"
    ))
    .unwrap();
    for r in f["valid"].as_array().unwrap() {
        let b = unhex(r["cbor_hex"].as_str().unwrap());
        assert_eq!(
            codec::encode(&codec::decode(&b, 65536).unwrap()),
            b,
            "{}",
            r["name"]
        );
    }
    for r in f["invalid"].as_array().unwrap() {
        let b = unhex(r["cbor_hex"].as_str().unwrap());
        assert!(codec::decode(&b, 65536).is_err(), "{}", r["name"]);
    }
}
#[test]
fn independent_authenticated_message_vectors() {
    let rs = records();
    let intent = &rs["intent"];
    let claims = [rs["founder_claim"].clone(), rs["invitee_claim"].clone()];
    let f = fixtures();
    for r in f["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .chain(f["valid_variants"].as_array().unwrap())
    {
        let name = r["name"].as_str().unwrap();
        let w = &rs[name];
        assert_eq!(hex(&w.encode()), r["cbor_hex"], "{name}");
        w.verify(intent, &claims)
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(
            w.subject()
                .map(|s| serde_json::Value::String(hex(&s.id)))
                .unwrap_or(serde_json::Value::Null),
            r["semantic_id"],
            "{name}"
        );
    }
    assert_eq!(
        formation_commitment(
            &unhex(f["formation_secret_hex"].as_str().unwrap())
                .try_into()
                .unwrap()
        ),
        intent.intent().unwrap().nonce
    );
    assert_eq!(
        root_commitment(
            &unhex(f["table_root_hex"].as_str().unwrap())
                .try_into()
                .unwrap()
        ),
        intent.intent().unwrap().root_commitment
    );
    assert_eq!(
        rs["candidate"].subject(),
        rs["candidate_box_variant"].subject()
    );
    assert_eq!(
        rs["invitee_claim"].subject(),
        rs["claim_signature_variant"].subject()
    );
    assert_eq!(
        rs["invitation_rejection"].subject(),
        rs["member_rejection"].subject()
    );
}
#[test]
fn signatures_match_independent_bip340_implementation() {
    let r = records();
    let i = &r["intent"];
    assert_eq!(
        sign_intent(i.intent().unwrap().clone(), &secret(1)).unwrap(),
        *i
    );
    assert_eq!(
        sign_claim(i, 0, &secret(1), &secret(2), None).unwrap(),
        r["founder_claim"]
    );
    assert_eq!(
        sign_claim(i, 1, &secret(4), &secret(5), Some(&secret(3))).unwrap(),
        r["invitee_claim"]
    );
    let c = match &r["founder_account_offer"] {
        Wire::Offer { core, .. } => core.clone(),
        _ => unreachable!(),
    };
    assert_eq!(
        sign_offer(c, &secret(1), i, &r["founder_claim"]).unwrap(),
        r["founder_account_offer"]
    );
}
#[test]
fn signature_and_context_substitution_are_rejected() {
    let r = records();
    let i = &r["intent"];
    let claims = [r["founder_claim"].clone(), r["invitee_claim"].clone()];
    let mut bad_intent = i.clone();
    if let Wire::Intent { signature, .. } = &mut bad_intent {
        *signature = [0; 64];
    }
    assert!(r["founder_account_offer"]
        .verify(&bad_intent, &claims)
        .is_err());
    let mut bad_claims = claims.clone();
    if let Wire::Claim { coordination, .. } = &mut bad_claims[0] {
        *coordination = [0; 64];
    }
    assert!(r["founder_account_offer"].verify(i, &bad_claims).is_err());
    assert!(r["founder_account_offer"]
        .verify(&r["founder_account_offer"], &claims)
        .is_err());
    for kind in [
        "founder_account_offer",
        "founder_approval",
        "invitation_rejection",
        "founder_receipt",
    ] {
        let mut w = r[kind].clone();
        match &mut w {
            Wire::Offer { signature, .. }
            | Wire::Approval { signature, .. }
            | Wire::Reject { signature, .. }
            | Wire::Receipt { signature, .. } => signature[10] ^= 1,
            _ => unreachable!(),
        }
        assert!(w.verify(i, &claims).is_err(), "{kind}");
    }
    let mut w = r["candidate"].clone();
    if let Wire::Candidate { root_boxes, .. } = &mut w {
        root_boxes[0][10] ^= 1;
    }
    assert!(w.verify(i, &claims).is_err());
    let mut archive = r["agreement_archive"].clone();
    if let Wire::Agreement { approvals, .. } = &mut archive {
        approvals[1] = approvals[0].clone();
    }
    assert!(archive.verify(i, &[]).is_err());
}

#[test]
fn confidential_invitation_binds_both_capabilities() {
    let r = records();
    let i = r["intent"].clone();
    let invitation = PrivateInvitation::new(i.clone(), 1, secret(3), [0xb2; 32]).unwrap();
    assert_eq!(
        PrivateInvitation::decode(&invitation.encode())
            .unwrap()
            .encode(),
        invitation.encode()
    );
    assert!(PrivateInvitation::new(i.clone(), 1, secret(4), [0xb2; 32]).is_err());
    assert!(PrivateInvitation::new(i.clone(), 1, secret(3), [0xb3; 32]).is_err());
    assert!(PrivateInvitation::new(i, 0, secret(3), [0xb2; 32]).is_err());
    assert!(!format!("{invitation:?}").contains("b2b2"));
}

fn app_profile_invitation_size(
    members: u8,
    threshold: u8,
    network: crate::Network,
    formation_routes: Vec<String>,
    wallet_routes: Vec<String>,
) -> usize {
    let founder = secret(1);
    let invitation_keys = (0..members - 1)
        .map(|seat| secret(10 + seat))
        .collect::<Vec<_>>();
    let formation_secret = [0x42; 32];
    let core = IntentCore {
        nonce: formation_commitment(&formation_secret),
        wallet: [0x24; 32],
        chain: network.negotiation_chain(),
        name: "n".repeat(64),
        formation_routes,
        wallet_routes,
        root_commitment: [0x44; 32],
        threshold,
        members,
        founder: public_key(&founder),
        invitations: invitation_keys.iter().map(public_key).collect(),
        choice: Choice::P2wshHd,
        behaviors: vec![0],
        minimums: Minimums::default(),
        required_recipients: vec![0, 1, 2, 3, 4],
        table_created: 1_800_000_000,
    };
    let intent = sign_intent(core, &founder).unwrap();
    PrivateInvitation::new(intent, 1, invitation_keys[0], formation_secret)
        .unwrap()
        .encode()
        .len()
}

/// Native evidence for the exact bearer size the reference applications hand
/// to the QR transport. The codec keeps a conservative 2,678-byte ceiling, but
/// the connector-valid 255-byte route profile reaches only the final values
/// pinned here.
#[test]
fn v3_application_invitation_sizes_are_stable_for_qr_transport() {
    let default_formation = vec![
        "wss://relay.wellorder.net/".to_owned(),
        "wss://nostr.4rs.nl/".to_owned(),
        "wss://relay.minibolt.info/".to_owned(),
    ];
    let default_wallet = vec![
        "wss://relay.damus.io/".to_owned(),
        "wss://nos.lol/".to_owned(),
        "wss://relay.primal.net/".to_owned(),
    ];
    let default_sizes = [(2, 2), (3, 2), (5, 3)].map(|(members, threshold)| {
        app_profile_invitation_size(
            members,
            threshold,
            crate::Network::Signet,
            default_formation.clone(),
            default_wallet.clone(),
        )
    });
    let default_five_seat_network_sizes = [
        crate::Network::Regtest,
        crate::Network::Mutinynet,
        crate::Network::Signet,
    ]
    .map(|network| {
        app_profile_invitation_size(
            5,
            3,
            network,
            default_formation.clone(),
            default_wallet.clone(),
        )
    });

    let longest_routes = |purpose: &str, maximum: usize| {
        (0..4)
            .map(|index| {
                let mut url = format!("wss://relay-{purpose}-{index}.invalid/");
                url.push_str(&"x".repeat(maximum - url.len()));
                assert_eq!(url.len(), maximum);
                url
            })
            .collect::<Vec<_>>()
    };
    let connector_routes = |purpose: &str| {
        let routes = longest_routes(purpose, crate::websocket::MAX_CONNECTOR_RELAY_URL_BYTES);
        for url in &routes {
            assert!(crate::websocket::RelayConnectTarget::parse(url).is_ok());
            let mut one_past = url.clone();
            one_past.push('x');
            assert!(crate::websocket::RelayConnectTarget::parse(&one_past).is_err());
        }
        routes
    };
    let boundary_sizes = [
        crate::Network::Regtest,
        crate::Network::Mutinynet,
        crate::Network::Signet,
    ]
    .map(|network| {
        app_profile_invitation_size(
            5,
            3,
            network,
            connector_routes("formation"),
            connector_routes("wallet"),
        )
    });
    // Negotiation's text schema remains one byte wider than the shipping connector's guard.
    // Keep that conservative transport ceiling pinned independently so a connector change cannot
    // silently strand a still-decodable V3 invitation.
    let schema_boundary_sizes = [
        crate::Network::Regtest,
        crate::Network::Mutinynet,
        crate::Network::Signet,
    ]
    .map(|network| {
        app_profile_invitation_size(
            5,
            3,
            network,
            longest_routes("formation", 256),
            longest_routes("wallet", 256),
        )
    });

    assert_eq!(default_sizes, [645, 679, 747]);
    assert_eq!(default_five_seat_network_sizes, [675, 713, 747]);
    assert_eq!(boundary_sizes, [2_594, 2_632, 2_666]);
    assert_eq!(schema_boundary_sizes, [2_610, 2_648, 2_682]);
}

fn offer(r: &BTreeMap<String, Wire>, name: &str) -> OfferCore {
    match &r[name] {
        Wire::Offer { core, .. } => core.clone(),
        _ => panic!("not offer"),
    }
}
#[test]
fn selection_uses_all_seats_and_actual_bitcoin_capacity() {
    let r = records();
    let i = &r["intent"];
    let claims = [r["founder_claim"].clone(), r["invitee_claim"].clone()];
    let founder = r["founder_account_offer"].clone();
    let invitee = r["invitee_account_offer"].clone();
    assert!(matches!(
        select(i, &claims, &[founder.clone()]).unwrap(),
        Selection::Pending { .. }
    ));
    let selected = match select(i, &claims, &[invitee.clone(), founder.clone()]).unwrap() {
        Selection::Selected(s) => s,
        s => panic!("{s:?}"),
    };
    assert_eq!(selected.configuration.choice, Choice::P2wshHd);
    assert!(selected.minimum_psbt_bytes > 300);
    let mut o = offer(&r, "invitee_account_offer");
    o.option.as_mut().unwrap().limits.psbt_bytes = 1;
    let too_small = sign_offer(o, &secret(4), i, &claims[1]).unwrap();
    assert!(matches!(
        select(i, &claims, &[founder.clone(), too_small]).unwrap(),
        Selection::Incompatible(RejectReason::NoCommonOffer)
    ));
    let mut o = offer(&r, "invitee_account_offer");
    o.option = None;
    let empty = sign_offer(o, &secret(4), i, &claims[1]).unwrap();
    assert!(matches!(
        select(i, &claims, &[empty]).unwrap(),
        Selection::Incompatible(RejectReason::NoCommonOffer)
    ));
    let mut o = offer(&r, "invitee_account_offer");
    o.behaviors.clear();
    let no_behavior = sign_offer(o, &secret(4), i, &claims[1]).unwrap();
    assert!(matches!(
        select(i, &claims, &[no_behavior]).unwrap(),
        Selection::Incompatible(RejectReason::NoCommonBehavior)
    ));
}
#[test]
fn both_hd_accounts_have_real_child_origins_and_cannot_count_twice() {
    let r = records();
    let intent = r["intent"].intent().unwrap();
    let founder = offer(&r, "founder_account_offer").option.unwrap().key;
    let peer = offer(&r, "invitee_account_offer").option.unwrap().key;
    let policy = project_policy(intent, Choice::P2wshHd, &[founder.clone(), peer.clone()]).unwrap();
    for branch in [0, 1] {
        for index in [0, 1, 1000] {
            let derived = policy.derive(branch, index).unwrap();
            assert_eq!(derived.origins.len(), 2);
            for key in [&founder, &peer] {
                assert!(derived
                    .origins
                    .contains_key(&key.derive(branch, index).unwrap()));
            }
        }
    }
    assert!(project_policy(intent, Choice::P2wshHd, &[peer.clone(), peer]).is_err());
}
#[test]
fn key_origin_metadata_is_not_invented_or_truncated() {
    let r = records();
    let mut hd = offer(&r, "invitee_account_offer").option.unwrap().key;
    if let KeyBinding::Hd { origin, .. } = &mut hd {
        *origin = bitcoin::bip32::DerivationPath::master();
    }
    assert!(KeyBinding::parse(&hd.value()).is_err());
}

struct Entropy(u8);
impl crate::socket::seams::Entropy for Entropy {
    fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
        self.0 = self.0.wrapping_add(1);
        bytes.fill(self.0);
        Some(())
    }
}
fn layout(label: &str) -> crate::table::seams::StoreLayout {
    let dir = std::env::temp_dir().join(format!("negotiation-{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    crate::table::seams::StoreLayout::beside(&dir, "table")
}
#[test]
fn carrier_encrypts_on_separate_lanes_and_obeys_padding_bounds() {
    let r = records();
    let channels = carrier::Channels::new(&r["intent"], &[0xb2; 32]).unwrap();
    assert_ne!(
        channels.stream(false).public(),
        channels.stream(true).public()
    );
    let member = crate::table::member::SealKey::from_secret(secret(1));
    for name in [
        "intent",
        "founder_account_offer",
        "candidate",
        "invitation_rejection",
        "founder_receipt",
    ] {
        let w = &r[name];
        let f = carrier::encode_frame(w).unwrap();
        assert_eq!(carrier::decode_frame(&f).unwrap(), *w);
        let mut dirty = f.clone();
        *dirty.last_mut().unwrap() = 1;
        assert!(carrier::decode_frame(&dirty).is_err());
        let event = channels
            .wrap(w, &member, 1_800_000_000, &mut Entropy(9))
            .unwrap();
        assert!(event.event.len() < 65536);
        let event: serde_json::Value = serde_json::from_slice(&event.event).unwrap();
        let content = event["content"].as_str().unwrap();
        assert_eq!(channels.open(w.kind() >= 5, content).unwrap(), *w);
        assert!(channels.open(w.kind() < 5, content).is_err());
    }
    assert!(carrier::encode_frame(&r["agreement_archive"]).is_err());
    let mut padded = carrier::encode_frame(&r["intent"]).unwrap();
    padded.resize(carrier::FRAME_CLASSES[1], 0);
    assert!(carrier::decode_frame(&padded).is_err());
}
#[test]
fn a_setup_message_padded_around_its_signed_fields_is_refused() {
    // Anything written around a seal's signed fields would verify, so any
    // member forwarding a setup message could pad it. A received seal must be
    // exactly the writer's bytes.
    let r = records();
    let channels = carrier::Channels::new(&r["intent"], &[0xb2; 32]).unwrap();
    let member = crate::table::member::SealKey::from_secret(secret(1));
    let event = channels
        .wrap(&r["intent"], &member, 1_800_000_000, &mut Entropy(9))
        .unwrap();
    let event: serde_json::Value = serde_json::from_slice(&event.event).unwrap();
    let stream = channels.stream(false);
    let seal =
        crate::envelope::open::decrypt(stream.conversation(), event["content"].as_str().unwrap())
            .unwrap();
    let rewrap = |seal: &str| {
        crate::envelope::build::encrypt(stream.conversation(), seal.as_bytes(), &mut Entropy(10))
            .unwrap()
    };
    assert_eq!(channels.open(false, &rewrap(&seal)).unwrap(), r["intent"]);
    let padded = seal.replacen('}', ",\"pad\":\"p\"}", 1);
    assert!(matches!(
        channels.open(false, &rewrap(&padded)),
        Err(Error::Unauthorized)
    ));
    // The channel reports every refusal the same way; the reader says why.
    let wallet = r["intent"].intent().unwrap().wallet;
    assert!(crate::envelope::open::open_frame_seal(stream, &wallet, seal.as_bytes()).is_ok());
    assert_eq!(
        crate::envelope::open::open_frame_seal(stream, &wallet, padded.as_bytes()).unwrap_err(),
        crate::envelope::open::OpenError::SealShape
    );
}
#[test]
fn candidate_boxes_are_private_to_the_bound_invitee() {
    let r = records();
    let i = &r["intent"];
    let claims = [r["founder_claim"].clone(), r["invitee_claim"].clone()];
    let boxes = carrier::root_boxes(i, &claims, &[0xa1; 32], &secret(1), &mut Entropy(4)).unwrap();
    let selected = match select(
        i,
        &claims,
        &[
            r["founder_account_offer"].clone(),
            r["invitee_account_offer"].clone(),
        ],
    )
    .unwrap()
    {
        Selection::Selected(s) => s,
        _ => panic!(),
    };
    let c = sign_candidate(
        selected.configuration,
        selected.offers,
        boxes,
        &secret(1),
        i,
    )
    .unwrap();
    assert_eq!(
        carrier::open_root(i, &c, 1, &secret(4)).unwrap(),
        [0xa1; 32]
    );
    assert_eq!(
        carrier::open_root(i, &c, 0, &secret(1)).unwrap(),
        [0xa1; 32]
    );
    assert!(carrier::open_root(i, &c, 0, &secret(4)).is_err());
    assert!(carrier::open_root(i, &c, 1, &secret(3)).is_err());
    assert!(carrier::open_root(i, &c, 1, &secret(2)).is_err());
}
#[test]
fn early_refusal_is_durable_and_forbids_later_approval() {
    use crate::store::orderings::Ledger;
    use session::{Outcome, Session};
    let path = layout("early-refusal");
    let r = records();
    let mut ledger = Ledger::open(&path, &mut Entropy(9)).unwrap();
    let mut s = Session::start(
        &mut ledger,
        r["intent"].clone(),
        1,
        [0xb2; 32],
        Some(secret(3)),
        vec![],
        None,
        100,
    )
    .unwrap();
    let refusal = s
        .reject(&mut ledger, None, RejectReason::NoCommonOffer, 101)
        .unwrap();
    assert_eq!(s.outcome().unwrap(), Outcome::Rejected);
    drop(s);
    drop(ledger);
    let mut ledger = Ledger::open(&path, &mut Entropy(44)).unwrap();
    let mut s = Session::reopen(&mut ledger).unwrap().unwrap();
    assert_eq!(s.outcome().unwrap(), Outcome::Rejected);
    assert!(s.decided());
    assert_eq!(
        s.reject(&mut ledger, None, RejectReason::UserRefused, 999)
            .unwrap(),
        refusal
    );
    assert!(s.approve(&mut ledger, &secret(4), 999).is_err());
    assert!(s
        .next_publication(&mut ledger, None, 7 * 86400 + 102, |_| Ok(55059))
        .unwrap()
        .is_none());
    s.retry_delivery(&mut ledger, 7 * 86400 + 103).unwrap();
    assert!(s
        .next_publication(&mut ledger, None, 7 * 86400 + 103, |_| Ok(55059))
        .unwrap()
        .is_some());
}
#[test]
fn reordered_formation_requires_local_admission_and_explicit_approval() {
    use crate::store::orderings::Ledger;
    use session::{Outcome, Session};
    let path = layout("formation-founder");
    let join_path = layout("formation-joiner");
    let r = records();
    let mut a = Ledger::open(&path, &mut Entropy(9)).unwrap();
    let mut b = Ledger::open(&join_path, &mut Entropy(10)).unwrap();
    let mut founder = Session::start(
        &mut a,
        r["intent"].clone(),
        0,
        [0xb2; 32],
        None,
        vec![secret(3)],
        Some([0xa1; 32]),
        100,
    )
    .unwrap();
    let mut joiner = Session::start(
        &mut b,
        r["intent"].clone(),
        1,
        [0xb2; 32],
        Some(secret(3)),
        vec![],
        None,
        100,
    )
    .unwrap();
    founder
        .enroll(
            &mut a,
            &secret(1),
            &secret(2),
            offer(&r, "founder_account_offer"),
            100,
        )
        .unwrap();
    joiner
        .enroll(
            &mut b,
            &secret(4),
            &secret(5),
            offer(&r, "invitee_account_offer"),
            100,
        )
        .unwrap();
    founder
        .receive(&mut a, r["invitee_account_offer"].clone(), 101)
        .unwrap();
    assert!(matches!(
        founder.selection().unwrap(),
        Selection::Pending { .. }
    ));
    founder
        .receive(&mut a, r["invitee_claim"].clone(), 102)
        .unwrap();
    let candidate = founder
        .propose(&mut a, &secret(1), &mut Entropy(10), 103)
        .unwrap()
        .unwrap();
    joiner.receive(&mut b, candidate.clone(), 103).unwrap();
    assert!(!joiner.decided());
    assert!(joiner.approve(&mut b, &secret(4), 103).is_err());
    joiner
        .receive(&mut b, r["founder_account_offer"].clone(), 104)
        .unwrap();
    joiner
        .receive(&mut b, r["founder_claim"].clone(), 104)
        .unwrap();
    assert_eq!(
        joiner
            .admit(&mut b, &secret(4), |_| Admission::Pending, 105)
            .unwrap(),
        Admission::Pending
    );
    assert!(!joiner.decided());
    assert!(joiner.approve(&mut b, &secret(4), 106).is_err());
    joiner
        .admit(&mut b, &secret(4), |_| Admission::Accepted, 106)
        .unwrap();
    founder
        .admit(&mut a, &secret(1), |_| Admission::Accepted, 106)
        .unwrap();
    let yes_a = founder.approve(&mut a, &secret(1), 107).unwrap();
    let yes_b = joiner.approve(&mut b, &secret(4), 107).unwrap();
    assert!(founder
        .reject(&mut a, Some(&secret(1)), RejectReason::UserRefused, 108)
        .is_err());
    founder.receive(&mut a, yes_b, 108).unwrap();
    joiner.receive(&mut b, yes_a, 108).unwrap();
    assert!(matches!(founder.outcome().unwrap(), Outcome::Formed(_)));
    assert!(founder.activated_configuration().unwrap().is_none());
    let archive = founder.commit_recovery(&mut a, 109).unwrap();
    let recovered = Wire::decode(&archive).unwrap();
    recovered.verify(&r["intent"], &[]).unwrap();
    assert!(founder.activated_configuration().unwrap().is_some());
    match &recovered {
        Wire::Agreement { candidate, .. } => {
            assert_eq!(
                carrier::open_root(&r["intent"], candidate, 0, &secret(1)).unwrap(),
                [0xa1; 32]
            );
            assert_eq!(
                carrier::open_root(&r["intent"], candidate, 1, &secret(4)).unwrap(),
                [0xa1; 32]
            );
        }
        _ => panic!("recovery archive must carry the candidate"),
    }
    {
        let path = layout("formation-restore-founder");
        let mut ledger = Ledger::open(&path, &mut Entropy(21)).unwrap();
        assert!(Session::restore(&mut ledger, recovered.clone(), 0, &secret(4), 200).is_err());
        let restored =
            Session::restore(&mut ledger, recovered.clone(), 0, &secret(1), 200).unwrap();
        assert_eq!(restored.root(), Some([0xa1; 32]));
        assert!(matches!(restored.outcome().unwrap(), Outcome::Formed(_)));
        assert!(restored.activated_configuration().unwrap().is_some());
        assert!(restored.channels().is_err());
        drop(restored);
        let restored = Session::reopen(&mut ledger).unwrap().unwrap();
        assert_eq!(restored.root(), Some([0xa1; 32]));
        assert!(restored.activated_configuration().unwrap().is_some());
    }
    {
        let path = layout("formation-restore-joiner");
        let mut ledger = Ledger::open(&path, &mut Entropy(22)).unwrap();
        let restored = Session::restore(&mut ledger, recovered, 1, &secret(4), 200).unwrap();
        assert_eq!(restored.root(), Some([0xa1; 32]));
        assert!(restored.activated_configuration().unwrap().is_some());
        assert!(restored.channels().is_err());
    }
    // Setup ended when the certificate completed, so a later contradiction
    // from an invitation authority is not read: the formed wallet stays formed
    // here and after a restart. Only the members' own keys can spend from it.
    founder
        .receive(&mut a, r["invitation_rejection"].clone(), 110)
        .unwrap();
    assert!(matches!(founder.outcome().unwrap(), Outcome::Formed(_)));
    assert!(founder.activated_configuration().unwrap().is_some());
    drop(founder);
    drop(a);
    let mut a = Ledger::open(&path, &mut Entropy(44)).unwrap();
    let founder = Session::reopen(&mut a).unwrap().unwrap();
    assert!(matches!(founder.outcome().unwrap(), Outcome::Formed(_)));
    assert!(founder.activated_configuration().unwrap().is_some());
}

/// The ceremony up to a formed founder, stopping just before the certificate is
/// exported. Returns the ledger and session so a test can carry on from there.
fn formed_founder(
    label: &str,
) -> (
    crate::table::seams::StoreLayout,
    crate::store::orderings::Ledger,
    session::Session,
    BTreeMap<String, Wire>,
) {
    use crate::store::orderings::Ledger;
    use session::Session;
    let path = layout(label);
    let join_path = layout(&format!("{label}-joiner"));
    let r = records();
    let mut a = Ledger::open(&path, &mut Entropy(9)).unwrap();
    let mut b = Ledger::open(&join_path, &mut Entropy(10)).unwrap();
    let mut founder = Session::start(
        &mut a,
        r["intent"].clone(),
        0,
        [0xb2; 32],
        None,
        vec![secret(3)],
        Some([0xa1; 32]),
        100,
    )
    .unwrap();
    let mut joiner = Session::start(
        &mut b,
        r["intent"].clone(),
        1,
        [0xb2; 32],
        Some(secret(3)),
        vec![],
        None,
        100,
    )
    .unwrap();
    founder
        .enroll(
            &mut a,
            &secret(1),
            &secret(2),
            offer(&r, "founder_account_offer"),
            100,
        )
        .unwrap();
    joiner
        .enroll(
            &mut b,
            &secret(4),
            &secret(5),
            offer(&r, "invitee_account_offer"),
            100,
        )
        .unwrap();
    founder
        .receive(&mut a, r["invitee_account_offer"].clone(), 101)
        .unwrap();
    founder
        .receive(&mut a, r["invitee_claim"].clone(), 102)
        .unwrap();
    let candidate = founder
        .propose(&mut a, &secret(1), &mut Entropy(10), 103)
        .unwrap()
        .unwrap();
    joiner.receive(&mut b, candidate, 103).unwrap();
    joiner
        .receive(&mut b, r["founder_account_offer"].clone(), 104)
        .unwrap();
    joiner
        .receive(&mut b, r["founder_claim"].clone(), 104)
        .unwrap();
    joiner
        .admit(&mut b, &secret(4), |_| Admission::Accepted, 106)
        .unwrap();
    founder
        .admit(&mut a, &secret(1), |_| Admission::Accepted, 106)
        .unwrap();
    founder.approve(&mut a, &secret(1), 107).unwrap();
    let yes_b = joiner.approve(&mut b, &secret(4), 107).unwrap();
    founder.receive(&mut a, yes_b, 108).unwrap();
    (path, a, founder, r)
}

/// Messages that each switched a formed wallet off before setup had an end.
/// Every one verifies against this setup, and none repeats what the formed
/// founder already holds.
fn late_setup_messages(r: &BTreeMap<String, Wire>) -> Vec<(&'static str, Wire)> {
    vec![
        (
            "refusal under an invitation key",
            r["invitation_rejection"].clone(),
        ),
        (
            "refusal under the founder key",
            r["founder_rejection"].clone(),
        ),
        ("refusal under a member key", r["member_rejection"].clone()),
        (
            "second claim for the invitee's seat",
            sign_claim(&r["intent"], 1, &secret(6), &secret(7), Some(&secret(3))).unwrap(),
        ),
        (
            "invitee approval naming another configuration",
            sign_approval([0x77; 32], &r["intent"], &r["invitee_claim"], &secret(4)).unwrap(),
        ),
    ]
}

#[test]
fn a_formed_seat_reads_no_further_setup_message() {
    use session::{Outcome, Session};

    let (path, mut a, mut founder, r) = formed_founder("formed-reads-nothing");
    founder.commit_recovery(&mut a, 109).unwrap();
    let formed = founder.activated_configuration().unwrap().unwrap().id();
    assert_eq!(founder.sealed(), Some(formed));
    let frozen = founder.originals().unwrap();
    for (tick, (what, wire)) in (110..).zip(late_setup_messages(&r)) {
        founder.receive(&mut a, wire, tick).unwrap();
        assert_eq!(
            founder.outcome().unwrap(),
            Outcome::Formed(formed),
            "{what} was read"
        );
        assert_eq!(founder.originals().unwrap(), frozen, "{what} was retained");
        assert_eq!(
            founder.activated_configuration().unwrap().map(|c| c.id()),
            Some(formed)
        );
    }
    drop(founder);
    drop(a);
    let mut a = crate::store::orderings::Ledger::open(&path, &mut Entropy(45)).unwrap();
    let founder = Session::reopen(&mut a).unwrap().unwrap();
    assert_eq!(founder.sealed(), Some(formed));
    assert_eq!(founder.originals().unwrap(), frozen);
    assert_eq!(founder.outcome().unwrap(), Outcome::Formed(formed));
    assert_eq!(
        founder.activated_configuration().unwrap().map(|c| c.id()),
        Some(formed)
    );
}

#[test]
fn a_setup_rejected_before_its_certificate_still_stops_that_seat() {
    use session::{Outcome, Session};
    // The same rejection, arriving before the certificate completes instead of
    // after it. Giving setup an end must not weaken this.
    let r = records();
    let mut b = crate::store::orderings::Ledger::open(
        &layout("stopped-before-certificate"),
        &mut Entropy(11),
    )
    .unwrap();
    let mut seat = Session::start(
        &mut b,
        r["intent"].clone(),
        0,
        [0xb2; 32],
        None,
        vec![secret(3)],
        Some([0xa1; 32]),
        100,
    )
    .unwrap();
    seat.enroll(
        &mut b,
        &secret(1),
        &secret(2),
        offer(&r, "founder_account_offer"),
        100,
    )
    .unwrap();
    seat.receive(&mut b, r["invitee_account_offer"].clone(), 101)
        .unwrap();
    seat.receive(&mut b, r["invitee_claim"].clone(), 102)
        .unwrap();
    seat.receive(&mut b, r["invitation_rejection"].clone(), 103)
        .unwrap();
    assert_eq!(seat.outcome().unwrap(), Outcome::Rejected);
    assert!(seat.activated_configuration().unwrap().is_none());
    // The hold is sticky, so this seat can never approve and no certificate
    // that includes it can exist.
    assert!(seat.approve(&mut b, &secret(1), 104).is_err());
    drop(seat);
    let seat = Session::reopen(&mut b).unwrap().unwrap();
    assert_eq!(seat.outcome().unwrap(), Outcome::Rejected);
    assert!(seat.activated_configuration().unwrap().is_none());
}


#[test]
fn ambiguous_snapshot_commit_recovers_original_decision_from_protected_log() {
    use crate::store::orderings::Ledger;
    use session::{Outcome, Session};
    let path = layout("ambiguous-refusal");
    let r = records();
    let mut ledger = Ledger::open(&path, &mut Entropy(9)).unwrap();
    let mut s = Session::start(
        &mut ledger,
        r["intent"].clone(),
        1,
        [0xb2; 32],
        Some(secret(3)),
        vec![],
        None,
        100,
    )
    .unwrap();
    ledger.connection().execute_batch("CREATE TRIGGER fail_snapshot BEFORE UPDATE ON negotiation_state BEGIN SELECT RAISE(ABORT,'injected commit failure'); END;").unwrap();
    assert_eq!(
        s.reject(&mut ledger, None, RejectReason::UserRefused, 101),
        Err(Error::Storage)
    );
    assert!(!s.decided());
    assert!(ledger.ensure_usable().is_err());
    ledger
        .connection()
        .execute_batch("DROP TRIGGER fail_snapshot;")
        .unwrap();
    drop(s);
    drop(ledger);
    let mut ledger = Ledger::open(&path, &mut Entropy(10)).unwrap();
    let mut s = Session::reopen(&mut ledger).unwrap().unwrap();
    assert!(s.decided());
    assert_eq!(s.outcome().unwrap(), Outcome::Rejected);
    assert!(s
        .reject(&mut ledger, None, RejectReason::NoCommonOffer, 102)
        .is_ok());
    assert!(s.approve(&mut ledger, &secret(4), 102).is_err());
}

#[test]
fn losing_snapshot_cannot_reset_a_protected_decision() {
    use crate::store::orderings::Ledger;
    use session::Session;
    let path = layout("lost-snapshot");
    let r = records();
    let mut ledger = Ledger::open(&path, &mut Entropy(11)).unwrap();
    let mut s = Session::start(
        &mut ledger,
        r["intent"].clone(),
        1,
        [0xb2; 32],
        Some(secret(3)),
        vec![],
        None,
        100,
    )
    .unwrap();
    s.reject(&mut ledger, None, RejectReason::UserRefused, 101)
        .unwrap();
    drop(s);
    drop(ledger);
    let db = rusqlite::Connection::open(&path.database).unwrap();
    db.execute("DELETE FROM negotiation_state", []).unwrap();
    drop(db);
    let mut ledger = Ledger::open(&path, &mut Entropy(12)).unwrap();
    assert!(matches!(Session::reopen(&mut ledger), Err(Error::Storage)));
    assert!(matches!(
        Session::start(
            &mut ledger,
            r["intent"].clone(),
            1,
            [0xb2; 32],
            Some(secret(3)),
            vec![],
            None,
            102
        ),
        Err(Error::Storage)
    ));
}

#[test]
fn observed_expiry_survives_clock_rollback_and_reopen() {
    use crate::store::orderings::Ledger;
    use session::Session;
    let path = layout("clock-high-water");
    let r = records();
    let mut ledger = Ledger::open(&path, &mut Entropy(13)).unwrap();
    let mut s = Session::start(
        &mut ledger,
        r["intent"].clone(),
        1,
        [0xb2; 32],
        Some(secret(3)),
        vec![],
        None,
        100,
    )
    .unwrap();
    let deadline = s.service_deadline();
    s.observe_time(&mut ledger, deadline).unwrap();
    assert!(!s.service_active(100));
    drop(s);
    drop(ledger);
    let mut ledger = Ledger::open(&path, &mut Entropy(14)).unwrap();
    let mut s = Session::reopen(&mut ledger).unwrap().unwrap();
    assert!(!s.service_active(100));
    s.retry_delivery(&mut ledger, deadline + 1).unwrap();
    assert!(s.service_active(deadline + 1));
    assert!(!s.decided());
}

#[test]
fn alias_registry_uses_scripts_and_chain_instead_of_new_setup_identity() {
    let r = records();
    let mut intent = r["intent"].intent().unwrap().clone();
    let configuration = match &r["candidate"] {
        Wire::Candidate { configuration, .. } => configuration.clone(),
        _ => panic!("candidate fixture"),
    };
    let path = layout("policy-registry");
    let mut registry = WalletRegistry::open(&path).unwrap();
    let first = registry.claim(&intent, &configuration, [10; 32]).unwrap();
    assert_eq!(first, (intent.wallet, [10; 32]));
    // Identical public wallet identity does not permit a fresh signing store.
    assert_eq!(
        registry.claim(&intent, &configuration, [11; 32]).unwrap(),
        first
    );
    let identity = policy_identity(&intent, &configuration).unwrap();
    intent.wallet = [99; 32];
    let mut alias = configuration.clone();
    alias.setup = intent.id();
    for (claim, _) in &mut alias.members {
        claim.setup = intent.id();
    }
    assert_eq!(policy_identity(&intent, &alias).unwrap(), identity);
    assert_eq!(registry.claim(&intent, &alias, [11; 32]).unwrap(), first);
    drop(registry);
    let mut registry = WalletRegistry::open(&path).unwrap();
    assert_eq!(registry.claim(&intent, &alias, [11; 32]).unwrap(), first);
    intent.chain.genesis[0] ^= 1;
    alias.setup = intent.id();
    for (claim, _) in &mut alias.members {
        claim.setup = intent.id();
    }
    assert_ne!(policy_identity(&intent, &alias).unwrap(), identity);
    assert_eq!(
        registry.claim(&intent, &alias, [11; 32]).unwrap(),
        (intent.wallet, [11; 32])
    );
}

fn musig2_identity_fixture() -> (IntentCore, Configuration) {
    use bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
    let r = records();
    let mut intent = r["intent"].intent().unwrap().clone();
    intent.chain = crate::Network::Regtest.negotiation_chain();
    intent.choice = Choice::Musig2Tally;
    intent.threshold = intent.members;
    let Wire::Candidate {
        mut configuration, ..
    } = r["candidate"].clone()
    else {
        panic!("candidate");
    };
    configuration.choice = Choice::Musig2Tally;
    configuration.setup = intent.id();
    for (seat, (claim, key)) in configuration.members.iter_mut().enumerate() {
        claim.setup = intent.id();
        let master = Xpriv::new_master(bitcoin::Network::Regtest, &[seat as u8 + 71; 32]).unwrap();
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let origin: DerivationPath = "m/86h/1h/0h".parse().unwrap();
        let child = master.derive_priv(&secp, &origin).unwrap();
        let xpub = Xpub::from_priv(&secp, &child);
        *key = KeyBinding::Hd {
            xpub,
            fingerprint: master.fingerprint(&secp),
            origin,
        };
    }
    (intent, configuration)
}
#[test]
fn musig2_aliases_ignore_unused_chain_codes_and_origins() {
    use bitcoin::bip32::ChainCode;
    let (intent, configuration) = musig2_identity_fixture();
    let identity = policy_identity(&intent, &configuration).unwrap();
    let mut registry = WalletRegistry::open(&layout("musig-alias-v2")).unwrap();
    let owner = registry.claim(&intent, &configuration, [10; 32]).unwrap();
    let mut alias = configuration.clone();
    if let KeyBinding::Hd {
        xpub, fingerprint, ..
    } = &mut alias.members[0].1
    {
        let mut code = xpub.chain_code.to_bytes();
        code[0] ^= 1;
        xpub.chain_code = ChainCode::from(code);
        *fingerprint = bitcoin::bip32::Fingerprint::from([8; 4]);
    }
    assert_eq!(policy_identity(&intent, &alias).unwrap(), identity);
    assert_eq!(registry.claim(&intent, &alias, [11; 32]).unwrap(), owner);
    let keys = |c: &Configuration| c.members.iter().map(|(_, k)| k.clone()).collect::<Vec<_>>();
    let first = project_policy(&intent, configuration.choice, &keys(&configuration)).unwrap();
    let second = project_policy(&intent, alias.choice, &keys(&alias)).unwrap();
    for branch in [0, 1] {
        assert_eq!(
            first.descriptor(branch).unwrap(),
            second.descriptor(branch).unwrap()
        );
    }
}



#[test]
fn a_frost_message_on_another_kind_of_table_is_handled_not_fatal() {
    use session::Session;
    // Tracker FR9: an unsigned FROST message on a P2WSH setup used to abort the
    // relay page on every poll. It is now an ordinary bad message.
    let r = records();
    let mut a =
        crate::store::orderings::Ledger::open(&layout("fr9-p2wsh"), &mut Entropy(12)).unwrap();
    let mut seat = Session::start(
        &mut a,
        r["intent"].clone(),
        0,
        [0xb2; 32],
        None,
        vec![secret(3)],
        Some([0xa1; 32]),
        100,
    )
    .unwrap();
    let stray = Wire::Frost {
        core: frost::FrostCore {
            setup: r["intent"].intent().unwrap().id(),
            seat: 1,
            claim: [0; 32],
            action: frost::FrostAction::SetupAccept {
                setup_digest: [1; 32],
            },
        },
        signature: [0; 64],
    };
    assert_eq!(
        stray.verify(&r["intent"], &[r["founder_claim"].clone()]),
        Err(Error::Unauthorized)
    );
    let (_, _, handled) = seat
        .receive_page(&mut a, 0, vec![([9; 32], Some(stray))], &[], 101)
        .unwrap();
    assert!(handled.contains(&[9; 32]));
}

#[test]
fn only_the_untimed_operating_profile_is_admitted() {
    let records = records();
    let intent = records["intent"].intent().unwrap();
    assert_eq!(intent.behaviors, [0]);
    for invalid in [vec![], vec![1], vec![0, 1], vec![0, 2]] {
        let mut changed = intent.clone();
        changed.behaviors = invalid;
        assert!(IntentCore::parse(&changed.value()).is_err());
    }
    let config = Configuration::parse(
        &codec::decode(
            &unhex(fixtures()["configuration"]["cbor_hex"].as_str().unwrap()),
            65536,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(config.behaviors, [0]);
    for invalid in [vec![], vec![1], vec![0, 1]] {
        let mut changed = config.clone();
        changed.behaviors = invalid;
        assert!(Configuration::parse(&changed.value()).is_err());
    }
}
