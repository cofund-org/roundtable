use super::super::codec::{a, b, u, Value};
use super::*;
use crate::Network;

fn key(identity: bool) -> [u8; 49] {
    let mut k = [7u8; 49];
    k[0] = 0x01;
    if identity {
        k[33..].fill(0);
    }
    k
}

fn binding() -> KeyBinding {
    KeyBinding::P2mr {
        rules_version: P2MR_RULES_VERSION,
        device: [2u8; 20],
        static_key: key(false),
        identity_key: key(true),
    }
}

#[test]
fn choice_9_is_the_post_quantum_profile() {
    assert_eq!(Choice::parse(&u(9u8)), Ok(Choice::P2mrShrincs));
    assert!(Choice::P2mrShrincs.p2mr() && !Choice::P2mrShrincs.tally());
    assert_eq!(Choice::parse(&u(10u8)), Err(Error::Malformed));
}

#[test]
fn p2mr_key_binding_round_trips_and_checks_roles() {
    let value = binding().value();
    assert_eq!(KeyBinding::parse(&value), Ok(binding()));
    assert_eq!(binding().derive(0, 0), Err(Error::Unsupported));

    let encode =
        |rules: u8, s: [u8; 49], i: [u8; 49]| a([u(3u8), u(rules), b([2u8; 20]), a([b(s), b(i)])]);
    // Roles swapped, an unknown key type, and an unknown rules version.
    assert_eq!(
        KeyBinding::parse(&encode(1, key(true), key(false))),
        Err(Error::Malformed)
    );
    let mut hybrid = key(false);
    hybrid[0] = 0x03;
    assert_eq!(
        KeyBinding::parse(&encode(1, hybrid, key(true))),
        Err(Error::Malformed)
    );
    assert_eq!(
        KeyBinding::parse(&encode(2, key(false), key(true))),
        Err(Error::Unsupported)
    );
    // Five elements are still out of bounds for any key binding.
    assert_eq!(
        KeyBinding::parse(&a([
            u(3u8),
            u(1u8),
            b([2u8; 20]),
            b(key(false)),
            b(key(true))
        ])),
        Err(Error::Bounds)
    );
}

#[test]
fn shrincsnet_is_its_own_chain() {
    let chain = Network::Shrincsnet.negotiation_chain();
    assert_eq!(chain.network, 2);
    assert_ne!(chain, Network::Mutinynet.negotiation_chain());
    assert_eq!(
        Network::from_negotiation_chain(&chain),
        Some(Network::Shrincsnet)
    );
    assert_eq!(Chain::parse(&chain.value()), Ok(chain));
    assert_eq!(Network::Shrincsnet.bitcoin(), bitcoin::Network::Signet);
}

#[test]
fn post_quantum_offers_only_on_its_chains() {
    let mut intent = records()["intent"].intent().unwrap().clone();
    intent.choice = Choice::P2mrShrincs;
    let option = PolicyOption {
        choice: Choice::P2mrShrincs,
        key: binding(),
        peer_origins: PeerOrigins::Any,
        limits: Limits::CEILINGS,
        recipients: vec![],
    };
    for (network, ok) in [
        (Network::Shrincsnet, true),
        (Network::Regtest, true),
        (Network::Mutinynet, false),
        (Network::Signet, false),
        (Network::Bitcoin, false),
    ] {
        intent.chain = network.negotiation_chain();
        assert_eq!(option.check(&intent).is_ok(), ok, "{network:?}");
    }
    // A P2MR key cannot stand in another profile.
    intent.chain = Network::Shrincsnet.negotiation_chain();
    let mut other = option.clone();
    other.choice = Choice::P2wshHd;
    intent.choice = Choice::P2wshHd;
    assert_eq!(other.check(&intent), Err(Error::Malformed));
}

fn p2mr_script() -> bitcoin::ScriptBuf {
    let mut bytes = vec![0x52, 0x20];
    bytes.extend_from_slice(&[9u8; 32]);
    bitcoin::ScriptBuf::from_bytes(bytes)
}

fn replaced(value: &Value, index: usize, field: Value) -> Value {
    let Value::Array(mut fields) = value.clone() else {
        panic!("an array")
    };
    fields[index] = field;
    Value::Array(fields)
}

#[test]
fn recipient_code_5_is_p2mr() {
    assert_eq!(recipient_type(&p2mr_script()), Some(5));
    // Other witness v2 programs are not P2MR; the same program at v1 is P2TR.
    let mut short = vec![0x52, 0x14];
    short.extend_from_slice(&[9u8; 20]);
    assert_eq!(recipient_type(&bitcoin::ScriptBuf::from_bytes(short)), None);
    let mut v1 = p2mr_script().into_bytes();
    v1[0] = 0x51;
    assert_eq!(recipient_type(&bitcoin::ScriptBuf::from_bytes(v1)), Some(4));
    assert_eq!(Choice::P2mrShrincs.max_recipient(), 5);
    for choice in [Choice::P2wshHd, Choice::Musig2Tally, Choice::FrostTally] {
        assert_eq!(choice.max_recipient(), 4, "{choice:?}");
    }
}

/// Design 6.2: the existing types keep refusing witness v2 recipients. Their recipient sets
/// stop at 4, with exactly the old errors, so no existing table can agree code 5.
#[test]
fn existing_profiles_refuse_p2mr_recipients() {
    let with = |codes: &[u8]| a(codes.iter().map(|c| u(*c)));
    let mut option = PolicyOption {
        choice: Choice::P2mrShrincs,
        key: binding(),
        peer_origins: PeerOrigins::Any,
        limits: Limits::CEILINGS,
        recipients: vec![0, 1, 2, 3, 4, 5],
    };
    assert_eq!(PolicyOption::parse(&option.value()), Ok(option.clone()));
    option.recipients = vec![5];
    assert_eq!(PolicyOption::parse(&option.value()), Ok(option.clone()));
    let seven = option.value();
    assert_eq!(
        PolicyOption::parse(&replaced(&seven, 4, with(&[0, 1, 2, 3, 4, 5, 6]))),
        Err(Error::Bounds)
    );

    // An HD option with code 5 fails exactly as any out-of-range code did before.
    let rs = records();
    let Wire::Offer { core, .. } = &rs["founder_account_offer"] else {
        panic!("offer")
    };
    let hd = core.option.clone().unwrap();
    assert_eq!(hd.choice, Choice::P2wshHd);
    let value = hd.value();
    assert_eq!(
        PolicyOption::parse(&replaced(&value, 4, with(&[2, 5]))),
        Err(Error::Malformed)
    );
    assert_eq!(
        PolicyOption::parse(&replaced(&value, 4, with(&[0, 1, 2, 3, 4, 5]))),
        Err(Error::Bounds)
    );

    // The Intent's required recipients.
    let intent = rs["intent"].intent().unwrap().clone();
    assert_eq!(intent.choice, Choice::P2wshHd);
    let value = intent.value();
    assert_eq!(
        IntentCore::parse(&replaced(&value, 14, with(&[5]))),
        Err(Error::Malformed)
    );
    let mut p2mr_intent = intent.clone();
    p2mr_intent.choice = Choice::P2mrShrincs;
    p2mr_intent.required_recipients = vec![5];
    assert_eq!(IntentCore::parse(&p2mr_intent.value()), Ok(p2mr_intent));

    // An Offer's required recipients follow its option's profile.
    let value = core.value();
    assert_eq!(
        OfferCore::parse(&replaced(&value, 5, with(&[5]))),
        Err(Error::Malformed)
    );
    let mut p2mr_offer = core.clone();
    p2mr_offer.option = Some(option.clone());
    p2mr_offer.required_recipients = vec![5];
    assert_eq!(OfferCore::parse(&p2mr_offer.value()), Ok(p2mr_offer));

    // The Configuration.
    let configuration = rs["agreement_archive"]
        .archive_configuration()
        .unwrap()
        .clone();
    assert_eq!(configuration.choice, Choice::P2wshHd);
    let value = configuration.value();
    assert_eq!(
        Configuration::parse(&replaced(&value, 4, with(&[0, 5]))),
        Err(Error::Malformed)
    );
    let mut p2mr_configuration = configuration.clone();
    p2mr_configuration.choice = Choice::P2mrShrincs;
    for (seat, (_, key)) in p2mr_configuration.members.iter_mut().enumerate() {
        let mut static_key = [seat as u8 + 1; 49];
        static_key[0] = 0x01;
        let mut identity_key = static_key;
        identity_key[33..].fill(0);
        *key = KeyBinding::P2mr {
            rules_version: P2MR_RULES_VERSION,
            device: [seat as u8 + 1; 20],
            static_key,
            identity_key,
        };
    }
    p2mr_configuration.recipients = vec![0, 1, 2, 3, 4, 5];
    assert_eq!(
        Configuration::parse(&p2mr_configuration.value()),
        Ok(p2mr_configuration)
    );
}

#[test]
fn p2mr_projection_validates_the_tables_keys() {
    let member = |seat: u8| {
        let mut static_key = [seat + 1; 49];
        static_key[0] = 0x01;
        let mut identity_key = static_key;
        identity_key[33..].fill(0);
        KeyBinding::P2mr {
            rules_version: P2MR_RULES_VERSION,
            device: [seat + 1; 20],
            static_key,
            identity_key,
        }
    };
    let mut intent = records()["intent"].intent().unwrap().clone();
    intent.choice = Choice::P2mrShrincs;
    intent.chain = Network::Regtest.negotiation_chain();
    intent.threshold = 2;
    intent.members = 3;
    let keys: Vec<KeyBinding> = (0..3).map(member).collect();
    let policy = project_policy(&intent, Choice::P2mrShrincs, &keys).unwrap();
    assert_eq!(policy.threshold(), 2);
    // Addresses need the table's address secret, which selection does not hold.
    assert!(policy.descriptor(0).is_err() && policy.derive(0, 0).is_err());

    let refused = |intent: &IntentCore, keys: &[KeyBinding]| {
        assert_eq!(
            project_policy(intent, Choice::P2mrShrincs, keys).map(|_| ()),
            Err(Error::Unsupported)
        );
    };
    // A key repeated across seats, and a device id repeated across seats.
    let mut repeated = keys.clone();
    repeated[2] = keys[0].clone();
    refused(&intent, &repeated);
    let mut devices = keys.clone();
    if let KeyBinding::P2mr { device, .. } = &mut devices[1] {
        *device = [1; 20];
    }
    refused(&intent, &devices);
    // An identity key standing as a static key is malformed before it is a policy.
    let mut roles = keys.clone();
    if let KeyBinding::P2mr {
        static_key,
        identity_key,
        ..
    } = &mut roles[0]
    {
        *static_key = *identity_key;
    }
    assert_eq!(
        project_policy(&intent, Choice::P2mrShrincs, &roles).map(|_| ()),
        Err(Error::Malformed)
    );
    // Quorums other than 2-of-2, 2-of-3 and 3-of-5, and chains other than Shrincsnet and regtest.
    let mut quorum = intent.clone();
    quorum.threshold = 3;
    refused(&quorum, &keys);
    let mut chain = intent.clone();
    chain.chain = Network::Mutinynet.negotiation_chain();
    refused(&chain, &keys);
    // P2MR keys stand for no other profile.
    assert_eq!(
        project_policy(&intent, Choice::P2wshHd, &keys).map(|_| ()),
        Err(Error::Unsupported)
    );
}
