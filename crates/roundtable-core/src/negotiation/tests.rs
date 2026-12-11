use super::*;
use bitcoin::hashes::hex::FromHex;
use std::collections::BTreeMap;

fn unhex(s: &str) -> Vec<u8> {
    Vec::from_hex(s.trim()).unwrap()
}
fn vectors() -> serde_json::Value {
    serde_json::from_str(include_str!(
        "../../tests/fixtures/negotiation/message_vectors.json"
    ))
    .unwrap()
}
fn records() -> BTreeMap<String, Wire> {
    let f = vectors();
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
fn batch_verification_binds_exact_signed_dependencies_and_each_receipt() {
    let messages = records();
    let intent = &messages["intent"];
    let claims = [
        messages["founder_claim"].clone(),
        messages["invitee_claim"].clone(),
    ];
    let setup = VerifiedSetup::new(intent, &claims).unwrap();
    for wire in messages.values() {
        assert_eq!(setup.verify(wire), wire.verify(intent, &claims));
    }
    let mut forged_claims = claims.clone();
    let Wire::Claim { coordination, .. } = &mut forged_claims[1] else {
        panic!()
    };
    coordination[0] ^= 1;
    assert!(VerifiedSetup::new(intent, &forged_claims).is_err());
    assert!(setup.verify(&forged_claims[1]).is_err());
    let mut receipt = messages["founder_receipt"].clone();
    let Wire::Receipt { signature, .. } = &mut receipt else {
        panic!()
    };
    signature[0] ^= 1;
    assert!(setup.verify(&receipt).is_err());
}

#[test]
fn portable_agreement_preserves_independent_canonical_and_signed_vectors() {
    let rs = records();
    let claims = [rs["founder_claim"].clone(), rs["invitee_claim"].clone()];
    let f = vectors();
    for r in f["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .chain(f["valid_variants"].as_array().unwrap())
    {
        let name = r["name"].as_str().unwrap();
        let wire = &rs[name];
        assert_eq!(wire.encode(), unhex(r["cbor_hex"].as_str().unwrap()));
        wire.verify(&rs["intent"], &claims).unwrap();
        let decoded = PublicArchive::decode(&wire.encode());
        if name == "agreement_archive" {
            assert_eq!(decoded.unwrap().as_wire(), wire);
        } else {
            assert_eq!(decoded.unwrap_err(), Error::Malformed, "{name}");
        }
    }
}

#[test]
fn portable_agreement_rejects_noncanonical_and_bounded_decode_failures() {
    let f: serde_json::Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/negotiation/cbor_vectors.json"
    ))
    .unwrap();
    for r in f["valid"].as_array().unwrap() {
        let raw = unhex(r["cbor_hex"].as_str().unwrap());
        assert_eq!(codec::encode(&codec::decode(&raw, 65536).unwrap()), raw);
    }
    for r in f["invalid"].as_array().unwrap() {
        assert!(codec::decode(&unhex(r["cbor_hex"].as_str().unwrap()), 65536).is_err());
    }
    let raw = records()["agreement_archive"].encode();
    let mut trailing = raw.clone();
    trailing.push(0);
    assert!(PublicArchive::decode(&trailing).is_err());
    assert!(PublicArchive::decode(&raw[..raw.len() - 1]).is_err());
    assert_eq!(
        PublicArchive::decode(&vec![0; 65537]).unwrap_err(),
        Error::Bounds
    );
}

#[test]
fn portable_agreement_requires_original_signatures_claim_order_and_approvals() {
    let archive = records()["agreement_archive"].clone();
    for change in 0..6 {
        let mut wire = archive.clone();
        let Wire::Agreement {
            intent,
            configuration,
            claims,
            approvals,
            candidate,
        } = &mut wire
        else {
            panic!()
        };
        match change {
            0 => {
                if let Wire::Intent { core, .. } = intent.as_mut() {
                    core.chain.genesis[0] ^= 1;
                }
            }
            1 => {
                claims.swap(0, 1);
            }
            2 => {
                approvals.pop();
            }
            3 => {
                if let Wire::Approval { signature, .. } = &mut approvals[0] {
                    signature[0] ^= 1;
                }
            }
            4 => {
                if let Wire::Candidate { root_boxes, .. } = candidate.as_mut() {
                    root_boxes[0][0] ^= 1;
                }
            }
            5 => {
                configuration.members[0].0.coordination[0] ^= 1;
            }
            _ => unreachable!(),
        }
        assert!(
            PublicArchive::decode(&wire.encode()).is_err(),
            "change {change}"
        );
    }
}

fn frost_archives() -> Vec<Vec<u8>> {
    [
        include_str!("../../tests/fixtures/negotiation/frost-2of2.hex"),
        include_str!("../../tests/fixtures/negotiation/frost-2of3.hex"),
        include_str!("../../tests/fixtures/negotiation/frost-3of5.hex"),
    ]
    .map(unhex)
    .to_vec()
}

#[cfg(feature = "experimental-frost")]
#[test]
fn portable_agreement_preserves_all_frozen_native_frost_quorums() {
    for (raw, (threshold, members)) in frost_archives().into_iter().zip([(2, 2), (2, 3), (3, 5)]) {
        let archive = PublicArchive::decode(&raw).unwrap();
        assert_eq!(archive.as_wire().encode(), raw);
        let intent = archive.as_wire().archive_intent().unwrap();
        assert_eq!((intent.threshold, intent.members), (threshold, members));
        let configuration = archive.as_wire().archive_configuration().unwrap();
        let policy = frost::project(intent, configuration).unwrap();
        assert_eq!(policy.threshold_info().threshold(), threshold as u32);
    }
}

#[cfg(feature = "experimental-frost")]
#[test]
fn portable_agreement_frost_cache_cannot_accept_modified_or_incomplete_evidence() {
    for raw in frost_archives() {
        let archive = PublicArchive::decode(&raw).unwrap().into_wire();
        for kind in 0..8 {
            let mut wire = archive.clone();
            let Wire::FrostAgreement { artifacts, .. } = &mut wire else {
                panic!()
            };
            let found = artifacts
                .iter_mut()
                .find(|w| matches!(w,Wire::Frost{core,..} if core.action.kind()==kind))
                .unwrap();
            if let Wire::Frost { signature, .. } = found {
                signature[0] ^= 1;
            }
            assert!(
                PublicArchive::decode(&wire.encode()).is_err(),
                "stage {kind}"
            );
        }
        for change in 0..3 {
            let mut wire = archive.clone();
            let Wire::FrostAgreement {
                claims, artifacts, ..
            } = &mut wire
            else {
                panic!()
            };
            match change {
                0 => {
                    artifacts.pop();
                }
                1 => {
                    artifacts.swap(0, 1);
                }
                2 => {
                    claims.swap(0, 1);
                }
                _ => unreachable!(),
            }
            assert!(
                PublicArchive::decode(&wire.encode()).is_err(),
                "change {change}"
            );
        }
        assert_eq!(PublicArchive::decode(&raw).unwrap().as_wire(), &archive);
    }
}

#[cfg(not(feature = "experimental-frost"))]
#[test]
fn portable_agreement_refuses_frost_when_the_feature_is_disabled() {
    for raw in frost_archives() {
        assert_eq!(PublicArchive::decode(&raw).unwrap_err(), Error::Unsupported);
    }
}

#[test]
fn an_intent_names_one_wallet_and_a_seat_can_offer_at_most_one_account() {
    use super::codec::{a, encode, u, Value};
    let records = records();
    for choices in [vec![], vec![u(0u8), u(7u8)]] {
        let mut intent = records["intent"].value();
        let Value::Array(envelope) = &mut intent else { panic!("intent envelope") };
        let Value::Array(core) = &mut envelope[1] else { panic!("intent core") };
        core[11] = a(choices);
        assert!(Wire::decode(&encode(&intent)).is_err());
    }

    let mut offered = records["founder_account_offer"].value();
    let Value::Array(envelope) = &mut offered else { panic!("offer envelope") };
    let Value::Array(core) = &mut envelope[1] else { panic!("offer core") };
    let Value::Array(options) = &mut core[6] else { panic!("seat option") };
    options.push(options[0].clone());
    assert!(Wire::decode(&encode(&offered)).is_err());
}

#[test]
fn retired_profile_ids_cannot_enter_negotiation() {
    for retired in [1u8, 2, 3, 5, 6] {
        assert_eq!(
            Choice::parse(&super::codec::u(retired)),
            Err(Error::Unsupported)
        );
    }
}

#[test]
fn invitation_intent_and_recovery_archive_reject_retired_profile_tags() {
    use super::codec::{a, encode, u, Value};
    let messages = records();
    for retired in [1u8, 2, 3, 5, 6] {
        let mut intent = messages["intent"].value();
        let Value::Array(envelope) = &mut intent else {
            panic!("intent envelope")
        };
        let Value::Array(core) = &mut envelope[1] else {
            panic!("intent core")
        };
        core[11] = a([u(retired)]);
        assert_eq!(
            Wire::decode(&encode(&intent)).unwrap_err(),
            Error::Unsupported
        );

        let mut archive = messages["agreement_archive"].value();
        let Value::Array(fields) = &mut archive else {
            panic!("archive")
        };
        let Value::Array(configuration) = &mut fields[2] else {
            panic!("configuration")
        };
        configuration[1] = u(retired);
        assert_eq!(
            PublicArchive::decode(&encode(&archive)).unwrap_err(),
            Error::Unsupported
        );
    }
}

mod p2mr;
