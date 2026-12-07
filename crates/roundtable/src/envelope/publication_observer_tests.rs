// The observer deliberately has no reset. Run the two process-history tests in
// fresh processes so unrelated adversarial mint tests cannot poison their history.
fn isolated(name: &str) -> bool {
    const KEY: &str = "MDK_PUBLICATION_OBSERVER_TEST_CHILD";
    if std::env::var(KEY).ok().as_deref() == Some(name) {
        return true;
    }
    let full = format!("envelope::publication_observer::tests::{name}");
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &full, "--test-threads=1"])
        .env(KEY, name)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed; 0 ignored"));
    false
}

use super::*;
use crate::{
    crypto::stream::Plane,
    envelope::{build, tally},
    motion::{
        nonce_window::Scheme,
        sign_protocol::{Group, Input, Proposal},
        signing_layout::NonceRef,
        tally_nonce::{Header, Offer},
        tally_policy::{Policy, Timing},
    },
    socket::seams::{Entropy, StreamSigner},
};
use bitcoin::{
    absolute,
    secp256k1::{Keypair, Message, PublicKey, Secp256k1, SecretKey, XOnlyPublicKey},
    transaction, Amount, OutPoint, Psbt, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
};

struct Signer(Keypair);
impl Signer {
    fn new(seed: u8) -> Self {
        Self(Keypair::from_secret_key(
            &Secp256k1::new(),
            &SecretKey::from_slice(&[seed; 32]).unwrap(),
        ))
    }
}
impl StreamSigner for Signer {
    fn public(&self) -> XOnlyPublicKey {
        self.0.x_only_public_key().0
    }
    fn sign(&self, digest: &Id) -> Option<[u8; 64]> {
        Some(
            Secp256k1::new()
                .sign_schnorr_no_aux_rand(&Message::from_digest(*digest), &self.0)
                .serialize(),
        )
    }
}
struct Random(u8);
impl Entropy for Random {
    fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
        self.0 += 1;
        bytes.fill(self.0);
        Some(())
    }
}
fn fixture() -> (StreamKey, Policy, Checkpoint) {
    let policy = Policy {
        network: [1; 32],
        wallet: [91; 32],
        configuration: [2; 32],
        history: [3; 32],
        relays: vec!["ws://127.0.0.1:12345/".into()],
        roster: vec![
            (
                Signer::new(71).public().serialize(),
                Signer::new(72).public().serialize(),
            ),
            (
                Signer::new(73).public().serialize(),
                Signer::new(74).public().serialize(),
            ),
        ],
        page: 128,
        max_page: 8192,
        max_pages: 16,
        max_events: 8192,
        max_bytes: 8 * 1024 * 1024,
        timeout_ms: 60000,
        timing: Timing::from_interval(600).unwrap(),
    };
    let cp = Checkpoint {
        network: policy.network,
        wallet: policy.wallet,
        configuration: policy.configuration,
        policy: policy.id().unwrap(),
        owner: policy.roster[0].0,
        sequence: 1,
        timestamp: 10000,
        previous: [0; 32],
        runtime: [4; 32],
        attempt: [5; 32],
        context: [0; 32],
        plan: [0; 32],
        windows: vec![crate::motion::tally_checkpoint::Window {
            header: [6; 32],
            count: 32,
            unavailable: 0,
        }],
        delta: vec![],
    };
    (
        StreamKey::derive(Plane::Table, &[92; 32], &policy.wallet).unwrap(),
        policy,
        cp,
    )
}
fn opened(stream: &StreamKey, wallet: &Id, event: &Minted) -> Record {
    Record::opened(
        event.id,
        open::open_minted_wrap(stream, wallet, event).unwrap(),
    )
    .unwrap()
    .unwrap()
}
fn checkpoint_record() -> Record {
    let (stream, policy, cp) = fixture();
    let event = tally::build_original(
        &stream,
        &policy,
        0,
        &Signer::new(71),
        &Signer::new(72),
        &cp,
        &mut Random(0),
    )
    .unwrap();
    opened(&stream, &policy.wallet, &event)
}

#[test]
fn actual_original_ordinary_and_retained_wrappers_keep_author_and_checkpoint() {
    if !isolated("actual_original_ordinary_and_retained_wrappers_keep_author_and_checkpoint") {
        return;
    }
    let (stream, policy, cp) = fixture();
    let mut entropy = Random(9);
    let original = tally::build_original(
        &stream,
        &policy,
        0,
        &Signer::new(71),
        &Signer::new(72),
        &cp,
        &mut entropy,
    )
    .unwrap();
    let original_open = open::open_minted_wrap(&stream, &policy.wallet, &original).unwrap();
    let ordinary = build::build_wrap(
        &stream,
        &Signer::new(72),
        &Signer::new(71),
        &original_open.payload,
        &policy.wallet,
        10000,
        &mut entropy,
    )
    .unwrap();
    let retained = build::wrap_retained_seal(
        &stream,
        &Signer::new(74),
        &policy.wallet,
        &original_open.seal_json,
        10009,
        &mut entropy,
    )
    .unwrap();
    assert_ne!(retained.id, original.id);
    let records = snapshot().unwrap();
    for event in [&original, &ordinary, &retained] {
        let actual = records
            .iter()
            .find(|r| r.event == event.id)
            .expect("every actual mint path observed");
        let mut expected = opened(&stream, &policy.wallet, event);
        expected.original_seat = if event.id == original.id {
            Some(0)
        } else {
            None
        };
        assert_eq!(*actual, expected);
        assert_eq!(actual.author, policy.roster[0].0);
        assert_eq!(actual.proof, Proof::Checkpoint(Box::new(cp.clone())));
        assert_eq!(actual.sealed_at, 10000);
        let json = actual.json().unwrap();
        assert_eq!(json["proof"]["sequence"], 1);
        assert_eq!(json["original_seat"], json!(expected.original_seat));
        assert_eq!(json["proof"]["windows"][0]["header"], lower_hex(&[6; 32]));
        assert_eq!(
            json["proof"]["sha256"],
            lower_hex(&sha256::Hash::hash(&cp.encode().unwrap()).to_byte_array())
        );
    }
    assert_eq!(
        opened(&stream, &policy.wallet, &retained).logical,
        original_open.logical_id
    );
    let wire: Value = serde_json::from_str(&snapshot_json().unwrap()).unwrap();
    assert_eq!(wire["complete"], true);
    assert_eq!(
        count().unwrap(),
        wire["total_publications"].as_u64().unwrap() as usize
    );
    assert_eq!(
        wire["total_publications"].as_u64().unwrap() as usize,
        wire["publications"].as_array().unwrap().len()
    );
}

#[test]
fn bounded_history_is_atomic_duplicate_stable_and_sticky_unavailable() {
    let record = checkpoint_record();
    let mut state = State::new();
    state.record(Ok(Some(record.clone())));
    let before = state.snapshot().unwrap();
    assert_eq!(state.count(), Ok(1));
    state.record(Ok(Some(record.clone())));
    assert_eq!(state.snapshot().unwrap(), before);
    let bytes = state.bytes;
    let mut conflict = record.clone();
    conflict.logical = [8; 32];
    state.record(Ok(Some(conflict)));
    assert_eq!(state.snapshot(), Err(Unavailable));
    assert_eq!(state.count(), Err(Unavailable));
    state.record(Ok(None));
    state.record(Ok(Some(record.clone())));
    assert_eq!(state.snapshot(), Err(Unavailable));
    assert_eq!(state.bytes, bytes);
    assert_eq!(before, vec![record.clone()]);
    let mut state = State::new();
    for n in 0..MAX_RECORDS {
        let mut r = record.clone();
        r.event[..8].copy_from_slice(&(n as u64).to_be_bytes());
        state.record(Ok(Some(r)));
    }
    assert_eq!(state.snapshot().unwrap().len(), MAX_RECORDS);
    assert_eq!(state.count(), Ok(MAX_RECORDS));
    state.record(Ok(Some(record.clone())));
    assert_eq!(state.snapshot(), Err(Unavailable));
    assert_eq!(state.count(), Err(Unavailable));
    let mut state = State::new();
    state.bytes = MAX_BYTES - record.bytes;
    state.record(Ok(Some(record.clone())));
    assert!(state.snapshot().is_ok());
    let mut another = record;
    another.event = [99; 32];
    state.record(Ok(Some(another)));
    assert_eq!(state.snapshot(), Err(Unavailable));
    let mut state = State::new();
    state.record(Err(Unavailable));
    assert_eq!(state.snapshot(), Err(Unavailable));
}

#[test]
fn poison_and_bad_inner_bindings_never_become_complete_empty_history() {
    let mutex = Mutex::new(State::new());
    let _ = std::panic::catch_unwind(|| {
        let _guard = mutex.lock().unwrap();
        panic!("fixture poison")
    });
    assert!(mutex.lock().is_err());
    let (stream, policy, cp) = fixture();
    let event = tally::build_original(
        &stream,
        &policy,
        0,
        &Signer::new(71),
        &Signer::new(72),
        &cp,
        &mut Random(0),
    )
    .unwrap();
    let original = open::open_minted_wrap(&stream, &policy.wallet, &event).unwrap();
    for n in 0..3 {
        let mut wrong = original.clone();
        match n {
            0 => wrong.author = Signer::new(73).public(),
            1 => wrong.sealed_at += 1,
            _ => {
                if let Payload::FixedSigning {
                    ref mut unsigned_txid,
                    ..
                } = wrong.payload
                {
                    *unsigned_txid = Txid::from_byte_array([1; 32]);
                }
            }
        }
        assert_eq!(Record::opened(event.id, wrong), Err(Unavailable));
    }
}

fn manifest(policy: &Policy) -> Manifest {
    let mut psbt = Psbt::from_unsigned_tx(Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: Txid::from_byte_array([1; 32]),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(100),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
        }],
    })
    .unwrap();
    psbt.unknown.insert(
        bitcoin::psbt::raw::Key {
            type_value: 0xfd,
            key: vec![1],
        },
        vec![7; 16000],
    );
    let mut pair = [0; 66];
    for i in 0..2 {
        pair[i * 33..(i + 1) * 33].copy_from_slice(
            &PublicKey::from_secret_key(
                &Secp256k1::new(),
                &SecretKey::from_slice(&[i as u8 + 1; 32]).unwrap(),
            )
            .serialize(),
        );
    }
    let header = Header {
        scheme: Scheme::Musig2,
        owner: 1,
        proposer: 0,
        count: 1,
        network: policy.network,
        wallet: policy.wallet,
        configuration: policy.configuration,
        owner_seal: policy.roster[1].0,
        publisher: policy.roster[1].1,
        history: policy.history,
        domain: [10; 32],
        policy: policy.id().unwrap(),
        salt: [11; 32],
        generation: 1,
        anchor: 10000,
        created_height: 100,
        created_block: [12; 32],
        expires_height: 676,
    };
    let mut offer = Offer {
        header,
        pairs: vec![pair],
        tags: vec![[13; 32]],
        signature: [0; 64],
    };
    offer.signature = Signer::new(73)
        .sign(&crate::motion::tally_codec::tagged(
            b"Roundtable/Tally/v2/offer",
            &offer.unsigned().unwrap(),
        ))
        .unwrap();
    assert!(offer.verify().is_ok());
    Manifest {
        proposal: Proposal {
            proposer: 0,
            psbt: psbt.serialize(),
            origin_stamp: vec![1],
            memo: "qualification".into(),
            replaces: None,
        },
        offers: vec![ManifestOffer::Tally(offer)],
        groups: vec![Group {
            mask: 3,
            inputs: vec![Input {
                others: vec![NonceRef { offer: 0, index: 0 }],
                proposer_nonce: pair,
                proposer_partial: [0; 32],
            }],
        }],
    }
}

#[test]
fn real_fragment_copies_reassemble_exact_manifest_and_refuse_missing_or_foreign_bindings() {
    if !isolated(
        "real_fragment_copies_reassemble_exact_manifest_and_refuse_missing_or_foreign_bindings",
    ) {
        return;
    }
    let (stream, policy, _) = fixture();
    let manifest = manifest(&policy);
    let object = manifest.id().unwrap();
    let parts = Fragment::split(0, &manifest.encode().unwrap()).unwrap();
    assert_eq!(parts.len(), 2);
    let mut entropy = Random(30);
    let mut records = Vec::new();
    for part in &parts {
        let payload = Payload::FixedSigning {
            wallet_id: policy.wallet,
            unsigned_txid: manifest.proposal.txid().unwrap(),
            body: part.encode().unwrap(),
        };
        let event = build::build_wrap(
            &stream,
            &Signer::new(72),
            &Signer::new(71),
            &payload,
            &policy.wallet,
            10000,
            &mut entropy,
        )
        .unwrap();
        let seal = open::open_minted_wrap(&stream, &policy.wallet, &event)
            .unwrap()
            .seal_json;
        let copy = build::wrap_retained_seal(
            &stream,
            &Signer::new(74),
            &policy.wallet,
            &seal,
            10010,
            &mut entropy,
        )
        .unwrap();
        records.extend([
            opened(&stream, &policy.wallet, &event),
            opened(&stream, &policy.wallet, &copy),
        ]);
    }
    let member = policy.roster[0].0;
    let (actual, copies) = read_manifest(&records, policy.wallet, member, 0, object).unwrap();
    assert_eq!(actual, manifest);
    assert_eq!(copies.len(), 4);
    let wire: Value =
        serde_json::from_str(&manifest_json(policy.wallet, member, 0, object).unwrap()).unwrap();
    assert_eq!(wire["copies"].as_array().unwrap().len(), 4);
    assert_eq!(
        wire["groups"][0]["inputs"][0][0],
        json!({"offer":0,"index":0})
    );
    assert_eq!(
        wire["offers"][0]["header"],
        lower_hex(&manifest.offers[0].window_commitment().unwrap())
    );
    assert_eq!(wire["txid"], manifest.proposal.txid().unwrap().to_string());
    for (wallet, author, seat, id) in [
        ([99; 32], member, 0, object),
        (policy.wallet, [99; 32], 0, object),
        (policy.wallet, member, 1, object),
        (policy.wallet, member, 0, [99; 32]),
    ] {
        assert_eq!(
            read_manifest(&records, wallet, author, seat, id),
            Err(Unavailable)
        );
    }
    assert_eq!(
        read_manifest(&records[..2], policy.wallet, member, 0, object),
        Err(Unavailable)
    );
    let mut wrong = records.clone();
    wrong[1].txid = Txid::from_byte_array([2; 32]);
    assert_eq!(
        read_manifest(&wrong, policy.wallet, member, 0, object),
        Err(Unavailable)
    );
    let mut wrong = records.clone();
    if let Proof::Fragment(f) = &mut wrong[1].proof {
        f.bytes[0] ^= 1;
    }
    assert_eq!(
        read_manifest(&wrong, policy.wallet, member, 0, object),
        Err(Unavailable)
    );
}

#[test]
fn approval_metadata_tracks_authentic_carriers_without_claiming_partial_validity() {
    if !isolated("approval_metadata_tracks_authentic_carriers_without_claiming_partial_validity") {
        return;
    }
    let (stream, policy, _) = fixture();
    // Deliberately only structural partial bytes: this observer must not claim
    // mathematical verification, approval admission, or signing permission.
    let a = Approval {
        manifest: [17; 32],
        author: 1,
        contributions: vec![sign_protocol::Contribution {
            group: 3,
            partials: vec![[18; 32]],
        }],
    };
    let payload = Payload::FixedSigning {
        wallet_id: policy.wallet,
        unsigned_txid: Txid::from_byte_array([19; 32]),
        body: a.encode().unwrap(),
    };
    let mut entropy = Random(60);
    let original = build::build_wrap(
        &stream,
        &Signer::new(74),
        &Signer::new(73),
        &payload,
        &policy.wallet,
        10000,
        &mut entropy,
    )
    .unwrap();
    let original_open = open::open_minted_wrap(&stream, &policy.wallet, &original).unwrap();
    let forwarded = build::wrap_retained_seal(
        &stream,
        &Signer::new(72),
        &policy.wallet,
        &original_open.seal_json,
        10010,
        &mut entropy,
    )
    .unwrap();
    let records = snapshot().unwrap();
    for event in [&original, &forwarded] {
        let r = records.iter().find(|r| r.event == event.id).unwrap();
        assert_eq!(r.proof, Proof::Approval(a.clone()));
        assert_eq!(r.author, policy.roster[1].0);
        assert_eq!(r.original_seat, None);
        assert_eq!(r.sealed_at, 10000);
        assert_eq!(r.logical, original_open.logical_id);
        assert_eq!(
            r.json().unwrap()["proof"],
            json!({"kind":"approval",
            "sha256":lower_hex(&sha256::Hash::hash(&a.encode().unwrap()).to_byte_array()),
            "author":1,"manifest":lower_hex(&[17;32]),
            "contributions":[{"group":3,"partials":1}]})
        );
    }
    for mutation in 1..3 {
        let mut wrong = original_open.clone();
        if let Payload::FixedSigning {
            ref mut unsigned_txid,
            ref mut body,
            ..
        } = wrong.payload
        {
            if mutation == 1 {
                *unsigned_txid = Txid::all_zeros();
            }
            if mutation == 2 {
                body.truncate(2);
            }
        }
        assert_eq!(Record::opened(original.id, wrong), Err(Unavailable));
    }
}

#[test]
fn real_nonce_offer_forwarding_preserves_header_body_and_later_seal_time() {
    if !isolated("real_nonce_offer_forwarding_preserves_header_body_and_later_seal_time") {
        return;
    }
    let (stream, policy, _) = fixture();
    let ManifestOffer::Tally(offer) = manifest(&policy).offers.remove(0) else {
        panic!("Tally fixture required")
    };
    assert_eq!(offer.header.anchor, 10000);
    let payload = Payload::FixedSigning {
        wallet_id: policy.wallet,
        unsigned_txid: Txid::all_zeros(),
        body: offer.encode().unwrap(),
    };
    let mut entropy = Random(70);
    let original = build::build_wrap(
        &stream,
        &Signer::new(74),
        &Signer::new(73),
        &payload,
        &policy.wallet,
        10013,
        &mut entropy,
    )
    .unwrap();
    let opened = open::open_minted_wrap(&stream, &policy.wallet, &original).unwrap();
    let forwarded = build::wrap_retained_seal(
        &stream,
        &Signer::new(72),
        &policy.wallet,
        &opened.seal_json,
        10099,
        &mut entropy,
    )
    .unwrap();
    assert_ne!(original.id, forwarded.id);
    let forwarded_open = open::open_minted_wrap(&stream, &policy.wallet, &forwarded).unwrap();
    assert_eq!(opened.seal_json, forwarded_open.seal_json);
    let records = snapshot().unwrap();
    assert_eq!(records.len(), 2);
    for event in [&original, &forwarded] {
        let record = records.iter().find(|r| r.event == event.id).unwrap();
        assert_eq!(record.proof, Proof::NonceOffer(Box::new(offer.clone())));
        assert_eq!(record.author, policy.roster[1].0);
        assert_eq!(record.original_seat, None);
        assert_eq!(record.sealed_at, 10013);
        assert_eq!(record.logical, opened.logical_id);
        assert_eq!(
            record.json().unwrap()["proof"],
            json!({
                "kind":"nonce_offer",
                "sha256":lower_hex(&sha256::Hash::hash(&offer.encode().unwrap()).to_byte_array()),
                "header":lower_hex(&offer.header.encode().unwrap()),
            })
        );
    }
    for mutation in [0, 2, 3, 4, 5] {
        let mut wrong = opened.clone();
        if mutation == 0 {
            wrong.author = Signer::new(71).public();
        }
        if let Payload::FixedSigning {
            ref mut wallet_id,
            ref mut unsigned_txid,
            ref mut body,
        } = wrong.payload
        {
            match mutation {
                2 => *wallet_id = [12; 32],
                3 => *unsigned_txid = Txid::from_byte_array([13; 32]),
                4 => body.truncate(2),
                5 => *body.last_mut().unwrap() ^= 1,
                _ => {}
            }
        }
        assert_eq!(Record::opened(original.id, wrong), Err(Unavailable));
    }
}
