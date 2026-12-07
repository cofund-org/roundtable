//! Frozen cross-language vectors plus adversarial public admission checks.
use super::{
    nonce_window::Scheme,
    sign_protocol,
    tally_checkpoint::{self, Checkpoint, Delta, Window},
    tally_codec::{tagged, Error},
    tally_nonce::{Header, Offer},
    tally_policy::{Policy, Timing},
};
use crate::{
    addressing::{Addressing, CheckpointSlot, TableStream},
    crypto::stream::{Plane, StreamKey},
    envelope::{build, open, payload::Payload, tally},
    socket::{
        event,
        seams::{Entropy, StreamSigner},
    },
    Network,
};
use bitcoin::{
    hashes::Hash,
    hex::FromHex,
    secp256k1::{Keypair, Message, PublicKey, Secp256k1, SecretKey, XOnlyPublicKey},
    Txid,
};
use serde_json::Value;

fn bytes(value: &Value) -> Vec<u8> {
    Vec::<u8>::from_hex(value.as_str().unwrap()).unwrap()
}
fn id(value: &Value) -> [u8; 32] {
    bytes(value).try_into().unwrap()
}
fn fixture() -> Value {
    serde_json::from_str(include_str!("../../tests/fixtures/tally/p0-vectors.json")).unwrap()
}
fn policy(p: &Value) -> Policy {
    Policy {
        network: id(&p["network"]),
        wallet: id(&p["wallet"]),
        configuration: id(&p["configuration"]),
        history: id(&p["history"]),
        relays: p["relays"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().to_owned())
            .collect(),
        roster: p["roster"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| (id(&x[0]), id(&x[1])))
            .collect(),
        page: p["page"].as_u64().unwrap() as u16,
        max_page: p["max_page"].as_u64().unwrap() as u16,
        max_pages: p["max_pages"].as_u64().unwrap() as u32,
        max_events: p["max_events"].as_u64().unwrap() as u32,
        max_bytes: p["max_bytes"].as_u64().unwrap(),
        timeout_ms: p["timeout_ms"].as_u64().unwrap() as u32,
        timing: Timing {
            lifetime: p["lifetime"].as_u64().unwrap() as u32,
            naming: p["naming"].as_u64().unwrap() as u32,
            refill: p["refill"].as_u64().unwrap() as u32,
        },
    }
}
fn base() -> (Policy, Checkpoint) {
    let f = fixture();
    let v = &f["profiles"][0];
    (
        policy(&v["policy"]),
        Checkpoint::decode(&bytes(&v["checkpoint_bytes"])).unwrap(),
    )
}
fn reference_vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../tests/fixtures/tally/binding-vectors.json"
    ))
    .unwrap()
}

#[test]
fn tally_policy_checkpoint_and_slots_match_independent_python_for_both_cadences() {
    let f = fixture();
    for v in f["profiles"].as_array().unwrap() {
        let p = policy(&v["policy"]);
        let pb = bytes(&v["policy_bytes"]);
        assert_eq!(p.encode().unwrap(), pb);
        assert_eq!(Policy::decode(&pb).unwrap(), p);
        assert_eq!(p.id().unwrap(), id(&v["policy_id"]));
        assert_eq!(p.slot(1).unwrap(), id(&v["slot"]));
        let cb = bytes(&v["checkpoint_bytes"]);
        let c = Checkpoint::decode(&cb).unwrap();
        c.validate_for(&p, 1).unwrap();
        assert_eq!(c.encode().unwrap(), cb);
        assert_eq!(c.digest().unwrap(), id(&v["checkpoint_id"]));
        assert!(c.validate_for(&p, 0).is_err());
        let mut wrong = p.clone();
        wrong.history[0] ^= 1;
        assert!(c.validate_for(&wrong, 1).is_err());
    }
}
#[test]
fn tally_headers_match_all_six_reference_vectors_with_explicit_scheme_mapping() {
    for v in reference_vectors()["vectors"].as_array().unwrap() {
        let raw = bytes(&v["header"]);
        let h = Header::decode(&raw).unwrap();
        assert_eq!(raw.len(), super::tally_nonce::HEADER_BYTES);
        assert_eq!(h.encode().unwrap(), raw);
        assert_eq!(h.id().unwrap(), id(&v["header_hash"]));
        assert_eq!(
            h.scheme,
            if v["scheme"] == 1 {
                Scheme::Frost
            } else {
                Scheme::Musig2
            }
        );
        h.validate_for(&policy(&v["policy"])).unwrap();
        let mut wrong = policy(&v["policy"]);
        wrong.timing = Timing::from_interval(30).unwrap();
        assert!(h.validate_for(&wrong).is_err());
        for n in 0..raw.len() {
            assert!(Header::decode(&raw[..n]).is_err(), "header truncation {n}");
        }
        let mut trailing = raw.clone();
        trailing.push(0);
        assert!(Header::decode(&trailing).is_err());
        let mut legacy = raw;
        legacy[0] = 1;
        assert!(Header::decode(&legacy).is_err());
    }
}
#[test]
fn tally_timing_uses_exact_chain_and_never_signet_encoding_or_unknown_defaults() {
    let bitcoin = Timing::from_interval(600).unwrap();
    let mutiny = Timing::from_interval(30).unwrap();
    assert_eq!(
        bitcoin,
        Timing {
            lifetime: 576,
            naming: 144,
            refill: 144
        }
    );
    assert_eq!(
        mutiny,
        Timing {
            lifetime: 11520,
            naming: 2880,
            refill: 2880
        }
    );
    for network in [
        Network::Bitcoin,
        Network::Testnet,
        Network::Testnet4,
        Network::Signet,
    ] {
        assert_eq!(
            Timing::for_chain(&network.negotiation_chain(), None).unwrap(),
            bitcoin
        );
    }
    assert_eq!(Network::Signet.bitcoin(), Network::Mutinynet.bitcoin());
    assert_eq!(
        Timing::for_chain(&Network::Mutinynet.negotiation_chain(), None).unwrap(),
        mutiny
    );
    assert!(Timing::for_chain(&Network::Regtest.negotiation_chain(), None).is_err());
    assert_eq!(
        Timing::for_chain(&Network::Regtest.negotiation_chain(), Some(bitcoin)).unwrap(),
        bitcoin
    );
    let mut unknown = Network::Mutinynet.negotiation_chain();
    unknown.signet_challenge.push(0);
    assert!(Timing::for_chain(&unknown, Some(bitcoin)).is_err());
    assert!(Timing::from_interval(0).is_err());
    assert!(Timing::from_interval(u32::MAX).is_err());
    assert_eq!(Timing::from_interval(37).unwrap().lifetime, 9341);
    assert!(bitcoin.expiry(u32::MAX - 575).is_err());
    assert_eq!(mutiny.expiry(100).unwrap(), 11620);
    for timing in [
        Timing {
            lifetime: 576,
            naming: 0,
            refill: 0,
        },
        Timing {
            lifetime: 144,
            naming: 144,
            refill: 144,
        },
        Timing {
            lifetime: 576,
            naming: 144,
            refill: 1,
        },
    ] {
        assert!(timing.validate().is_err());
    }
}
#[test]
fn tally_policy_rejects_truncation_aliases_duplicate_identities_and_other_carriers() {
    let (p, _) = base();
    let b = p.encode().unwrap();
    for n in 0..b.len() {
        assert!(Policy::decode(&b[..n]).is_err(), "policy truncation {n}");
    }
    let mut bad = b.clone();
    bad.push(0);
    assert!(Policy::decode(&bad).is_err());
    for prefix in [[2, 5], [3, 4], [1, 5]] {
        let mut bad = b.clone();
        bad[..2].copy_from_slice(&prefix);
        assert!(Policy::decode(&bad).is_err());
    }
    for url in [
        "wss://R1.example/",
        "wss://r1.example",
        "wss://r1.example/?x=1",
        "wss://user@r1.example/",
        "ws://r1.example/",
        "wss://r1.example/#x",
    ] {
        let mut bad = p.clone();
        bad.relays = vec![url.to_owned()];
        assert!(bad.encode().is_err(), "{url}");
    }
    let mut bad = p.clone();
    bad.relays.reverse();
    assert!(bad.encode().is_err());
    let mut bad = p.clone();
    bad.roster[1].0 = bad.roster[0].0;
    assert!(bad.encode().is_err());
    let mut bad = p.clone();
    bad.roster[1].1 = bad.roster[0].1;
    assert!(bad.encode().is_err());
    let mut bad = p;
    bad.network = [0; 32];
    assert!(bad.encode().is_err());
}
#[test]
fn tally_checkpoint_bounds_and_delta_membership_fail_before_admission() {
    let (_, c) = base();
    let b = c.encode().unwrap();
    for n in 0..b.len() {
        assert!(
            Checkpoint::decode(&b[..n]).is_err(),
            "checkpoint truncation {n}"
        );
    }
    let mut extra = b;
    extra.push(0);
    assert!(Checkpoint::decode(&extra).is_err());
    let mut mutations = Vec::new();
    let mut x = c.clone();
    x.windows.push(x.windows[0].clone());
    mutations.push(x);
    let mut x = c.clone();
    x.windows[0].count = 1;
    mutations.push(x);
    let mut x = c.clone();
    x.delta[0].mask = 2;
    mutations.push(x);
    let mut x = c.clone();
    x.delta[0].header = [99; 32];
    mutations.push(x);
    let mut x = c.clone();
    x.delta.push(x.delta[0].clone());
    mutations.push(x);
    let mut x = c.clone();
    x.context = [0; 32];
    mutations.push(x);
    let mut x = c.clone();
    x.previous = [1; 32];
    mutations.push(x);
    let mut x = c.clone();
    x.sequence = 2;
    mutations.push(x);
    let mut x = c.clone();
    x.runtime = [0; 32];
    mutations.push(x);
    for x in mutations {
        assert!(x.encode().is_err());
    }
    // The inherited bit 4 is not attributed to the latest plan's delta bit 1.
    assert_eq!(c.windows[0].unavailable, 5);
    assert_eq!(c.delta[0].mask, 1);
    assert_eq!(tally_checkpoint::full_mask(32).unwrap(), u32::MAX);
    assert!(tally_checkpoint::full_mask(0).is_err());
    assert!(tally_checkpoint::full_mask(33).is_err());
}
#[test]
fn tally_maximum_checkpoint_fits_smallest_payload_without_truncating_windows() {
    let (p, mut c) = base();
    c.windows = (1..=76)
        .map(|n| Window {
            header: [n; 32],
            count: 32,
            unavailable: u32::MAX,
        })
        .collect();
    c.delta = (1..=4)
        .map(|n| Delta {
            header: [n; 32],
            mask: 1,
        })
        .collect();
    assert_eq!(c.encode().unwrap().len(), 3291);
    assert_eq!(tally_checkpoint::MAX_BYTES, 3291);
    let body = sign_protocol::encode_checkpoint(&c).unwrap();
    let payload = Payload::FixedSigning {
        wallet_id: p.wallet,
        unsigned_txid: Txid::all_zeros(),
        body,
    };
    let padded = payload.encode().unwrap();
    assert_eq!(padded.len(), 5007);
    assert_eq!(Payload::decode(&padded).unwrap(), payload);
    let (live_policy, mut live_checkpoint, stream, member, publisher) = live();
    live_checkpoint.windows = c.windows.clone();
    live_checkpoint.delta = c.delta.clone();
    let event = tally::build_original(
        &stream,
        &live_policy,
        1,
        &member,
        &publisher,
        &live_checkpoint,
        &mut Random(1),
    )
    .unwrap();
    assert!(event.event.len() <= event::MAX_EVENT_BYTES);
    tally::open_original(
        &event.event,
        &stream,
        &live_policy,
        1,
        publisher.public(),
        time(&live_checkpoint),
    )
    .unwrap();
    c.windows.push(Window {
        header: [77; 32],
        count: 32,
        unavailable: 0,
    });
    assert!(c.encode().is_err());
    c.windows.pop();
    c.delta.push(Delta {
        header: [5; 32],
        mask: 1,
    });
    assert!(c.encode().is_err());
}

struct Signer(SecretKey);
impl StreamSigner for Signer {
    fn public(&self) -> XOnlyPublicKey {
        self.0.x_only_public_key(&Secp256k1::new()).0
    }
    fn sign(&self, digest: &[u8; 32]) -> Option<[u8; 64]> {
        Some(
            Secp256k1::new()
                .sign_schnorr_no_aux_rand(
                    &Message::from_digest(*digest),
                    &Keypair::from_secret_key(&Secp256k1::new(), &self.0),
                )
                .serialize(),
        )
    }
}
fn signer(n: u32) -> Signer {
    let mut b = [0; 32];
    b[28..].copy_from_slice(&n.to_be_bytes());
    Signer(SecretKey::from_slice(&b).unwrap())
}
struct Random(u8);
impl Entropy for Random {
    fn fill(&mut self, out: &mut [u8]) -> Option<()> {
        self.0 = self.0.wrapping_add(1);
        out.fill(self.0);
        Some(())
    }
}
fn live() -> (Policy, Checkpoint, StreamKey, Signer, Signer) {
    let (mut p, mut c) = base();
    let member = signer(1001);
    let publisher = signer(2001);
    p.roster = (0..3)
        .map(|n| {
            (
                signer(1000 + n).public().serialize(),
                signer(2000 + n).public().serialize(),
            )
        })
        .collect();
    c.owner = member.public().serialize();
    c.policy = p.id().unwrap();
    let stream = StreamKey::derive(Plane::Table, &[52; 32], &p.wallet).unwrap();
    (p, c, stream, member, publisher)
}
fn time(c: &Checkpoint) -> event::Window {
    event::Window {
        table_created: u64::from(c.timestamp) - 1000,
        backdate_margin: 7200,
        now: u64::from(c.timestamp),
    }
}
fn raw_original(
    p: &Policy,
    c: &Checkpoint,
    stream: &StreamKey,
    member: &Signer,
    publisher: &Signer,
    sealed_at: u64,
    outer_at: u64,
) -> event::Minted {
    let payload = Payload::FixedSigning {
        wallet_id: p.wallet,
        unsigned_txid: Txid::all_zeros(),
        body: sign_protocol::encode_checkpoint(c).unwrap(),
    };
    let mut entropy = Random(1);
    let seal =
        build::build_seal(stream, member, &payload, &p.wallet, sealed_at, &mut entropy).unwrap();
    let content = build::encrypt(stream.conversation(), &seal, &mut entropy).unwrap();
    let slot = CheckpointSlot::new(p, 1, publisher.public()).unwrap();
    event::mint(
        publisher,
        crate::ROUNDTABLE_KIND,
        &slot.event_tags(),
        &content,
        outer_at,
    )
    .unwrap()
}
#[test]
fn tally_original_binds_outer_publisher_inner_owner_scope_and_all_timestamps() {
    let (p, c, stream, member, publisher) = live();
    let at = u64::from(c.timestamp);
    let e = tally::build_original(&stream, &p, 1, &member, &publisher, &c, &mut Random(1)).unwrap();
    let head =
        tally::open_original(&e.event, &stream, &p, 1, publisher.public(), time(&c)).unwrap();
    assert_eq!(head.id(), e.id);
    assert_eq!(head.checkpoint(), &c);
    assert!(
        tally::build_original(&stream, &p, 0, &member, &publisher, &c, &mut Random(1)).is_err()
    );
    for (member, publisher, sealed_at, outer_at) in [
        (signer(1000), signer(2001), at, at),
        (signer(1001), signer(2000), at, at),
        (signer(1001), signer(2001), at + 1, at + 1),
        (signer(1001), signer(2001), at, at + 1),
    ] {
        let bad = raw_original(&p, &c, &stream, &member, &publisher, sealed_at, outer_at);
        assert!(
            tally::open_original(&bad.event, &stream, &p, 1, signer(2001).public(), time(&c))
                .is_err()
        );
    }
    let mut bad = c.clone();
    bad.policy[0] ^= 1;
    let bad = raw_original(&p, &bad, &stream, &member, &publisher, at, at);
    assert!(
        tally::open_original(&bad.event, &stream, &p, 1, publisher.public(), time(&c)).is_err()
    );
}
#[test]
fn relayed_checkpoint_keeps_the_publishers_signed_bytes() {
    let (policy, checkpoint, stream, member, publisher) = live();
    let event = tally::build_original(
        &stream,
        &policy,
        1,
        &member,
        &publisher,
        &checkpoint,
        &mut Random(1),
    )
    .unwrap();
    let open = |bytes: &[u8]| {
        tally::open_original(
            bytes,
            &stream,
            &policy,
            1,
            publisher.public(),
            time(&checkpoint),
        )
    };
    let mut fields: Value = serde_json::from_slice(&event.event).unwrap();
    let relayed = serde_json::to_vec(&fields).unwrap();
    assert_ne!(relayed, event.event);
    let original = open(&relayed).unwrap();
    assert_eq!(original.id(), event.id);
    assert_eq!(original.event(), event.event);
    assert_eq!(original.seal(), open(&event.event).unwrap().seal());

    fields["sig"] = Value::String("00".repeat(64));
    assert!(open(&serde_json::to_vec(&fields).unwrap()).is_err());
}

#[test]
fn tally_original_and_forwarded_evidence_have_separate_discovery_classes() {
    let (p, c, stream, member, publisher) = live();
    let e = tally::build_original(&stream, &p, 1, &member, &publisher, &c, &mut Random(1)).unwrap();
    let normal = TableStream::participants(
        publisher.public(),
        p.roster
            .iter()
            .map(|(_, k)| XOnlyPublicKey::from_slice(k).unwrap())
            .collect(),
    )
    .unwrap();
    assert_eq!(
        event::admit(&e.event, &normal, time(&c)),
        Err(event::Rejected::BadTags)
    );
    let original = open::open_minted_wrap(&stream, &p.wallet, &e).unwrap();
    let forwarded = build::wrap_retained_seal(
        &stream,
        &signer(2000),
        &p.wallet,
        &original.seal_json,
        u64::from(c.timestamp) + 1,
        &mut Random(3),
    )
    .unwrap();
    event::admit(&forwarded.event, &normal, time(&c)).unwrap();
    assert!(tally::open_original(
        &forwarded.event,
        &stream,
        &p,
        1,
        publisher.public(),
        time(&c)
    )
    .is_err());
    assert_eq!(
        open::open_minted_wrap(&stream, &p.wallet, &forwarded)
            .unwrap()
            .logical_id,
        original.logical_id
    );
    let slot = CheckpointSlot::new(&p, 1, publisher.public()).unwrap();
    let q: Value = serde_json::from_str(&slot.current_filter().to_string()).unwrap();
    assert_eq!(q["limit"], 1);
    assert_eq!(q["kinds"], serde_json::json!([9389]));
    assert_eq!(
        q["authors"],
        serde_json::json!([event::lower_hex(&p.roster[1].1)])
    );
    assert_eq!(
        q["#c"],
        serde_json::json!([event::lower_hex(&p.slot(1).unwrap())])
    );
    assert!(q.get("since").is_none());
    assert!(q.get("until").is_none());
    assert_eq!(normal.event_tags(), "[]");
}

#[test]
fn tally_discovery_rejects_signed_tag_aliases_and_wrong_kind() {
    let (p, c, stream, member, publisher) = live();
    let original =
        tally::build_original(&stream, &p, 1, &member, &publisher, &c, &mut Random(1)).unwrap();
    let object: Value = serde_json::from_slice(&original.event).unwrap();
    let tag = event::lower_hex(&p.slot(1).unwrap());
    for tags in [
        serde_json::json!([["c", tag.to_uppercase()]]),
        serde_json::json!([["c", tag], ["c", tag]]),
        serde_json::json!([["d", tag]]),
        serde_json::json!([["c", tag], ["d", tag]]),
        serde_json::json!([["c", tag, "extra"]]),
    ] {
        let event = event::mint(
            &publisher,
            crate::ROUNDTABLE_KIND,
            &tags.to_string(),
            object["content"].as_str().unwrap(),
            u64::from(c.timestamp),
        )
        .unwrap();
        assert!(
            tally::open_original(&event.event, &stream, &p, 1, publisher.public(), time(&c))
                .is_err()
        );
    }
    let other_kind = event::mint(
        &publisher,
        30078,
        &object["tags"].to_string(),
        object["content"].as_str().unwrap(),
        u64::from(c.timestamp),
    )
    .unwrap();
    assert!(tally::open_original(
        &other_kind.event,
        &stream,
        &p,
        1,
        publisher.public(),
        time(&c)
    )
    .is_err());
}
#[test]
fn tally_payload_control_routing_rejects_version_aliases_and_payment_attribution() {
    let (p, c) = base();
    let body = sign_protocol::encode_checkpoint(&c).unwrap();
    let payload = Payload::FixedSigning {
        wallet_id: p.wallet,
        unsigned_txid: Txid::all_zeros(),
        body: body.clone(),
    };
    assert_eq!(payload.proposal_txid(), None);
    for prefix in [[1, 7], [2, 7], [3, 3], [3, 1]] {
        let mut b = body.clone();
        b[..2].copy_from_slice(&prefix);
        assert!(Payload::FixedSigning {
            wallet_id: p.wallet,
            unsigned_txid: Txid::all_zeros(),
            body: b
        }
        .encode()
        .is_err());
    }
    assert!(Payload::FixedSigning {
        wallet_id: p.wallet,
        unsigned_txid: Txid::from_byte_array([1; 32]),
        body: body.clone()
    }
    .encode()
    .is_err());
    assert!(Payload::FixedSigning {
        wallet_id: [1; 32],
        unsigned_txid: Txid::all_zeros(),
        body
    }
    .encode()
    .is_err());
}
fn offer(scheme: Scheme) -> Offer {
    let reference = reference_vectors();
    let v = reference["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["scheme"] == if scheme == Scheme::Frost { 1 } else { 2 })
        .unwrap();
    let header = Header::decode(&bytes(&v["header"])).unwrap();
    let pairs = (0..32)
        .map(|n| {
            let mut pair = [0; 66];
            pair[..33].copy_from_slice(
                &PublicKey::from_secret_key(&Secp256k1::new(), &signer(2 * n + 1).0).serialize(),
            );
            pair[33..].copy_from_slice(
                &PublicKey::from_secret_key(&Secp256k1::new(), &signer(2 * n + 2).0).serialize(),
            );
            pair
        })
        .collect();
    let mut value = Offer {
        header,
        pairs,
        tags: (1..=32).map(|n| [n; 32]).collect(),
        signature: [0; 64],
    };
    value.signature = signer(1001)
        .sign(&tagged(
            b"Roundtable/Tally/v2/offer",
            &value.unsigned().unwrap(),
        ))
        .unwrap();
    value
}
#[test]
fn tally_offers_verify_real_owner_signatures_and_bound_pairs_tags_and_size() {
    for scheme in [Scheme::Musig2, Scheme::Frost] {
        let o = offer(scheme);
        let b = o.encode().unwrap();
        assert_eq!(b.len(), 3547);
        assert_eq!(b.len(), super::tally_nonce::MAX_OFFER_BYTES);
        assert_eq!(Offer::decode(&b).unwrap(), o);
        assert!(b.len() * 76 > sign_protocol::MAX_OBJECT_BYTES);
        let mut wrong = o.clone();
        wrong.signature[0] ^= 1;
        assert!(Offer::decode(&wrong.encode().unwrap()).is_err());
        let mut wrong = o.clone();
        wrong.pairs[1] = wrong.pairs[0];
        assert!(wrong.encode().is_err());
        let mut wrong = o.clone();
        wrong.tags[1] = wrong.tags[0];
        assert!(wrong.encode().is_err());
        let mut wrong = o.clone();
        wrong.pairs[0] = [0; 66];
        assert!(wrong.encode().is_err());
        let mut wrong = o.clone();
        wrong.header.publisher[0] ^= 1;
        assert!(wrong.verify().is_err());
        assert!(Offer::decode(&b[..b.len() - 1]).is_err());
        let mut trailing = b;
        trailing.push(0);
        assert!(Offer::decode(&trailing).is_err());
        assert_eq!(Error::Unsupported, Header::decode(&[1]).unwrap_err());
    }
}
