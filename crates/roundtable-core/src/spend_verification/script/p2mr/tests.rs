use std::sync::OnceLock;

use bitcoin::absolute::LockTime;
use bitcoin::hashes::Hash;
use bitcoin::{Amount, ScriptBuf, Sequence, TxIn, Txid, Witness};
use roundtable_p2mr::signing::SigningPath;
use roundtable_p2mr::{AccountKey, StaticKey};

use super::*;

const SETUP: SetupId = [7u8; 32];
/// 1 sat/vB.
const RATE: u64 = 1_000;

/// A key with the right form for its role. It cannot sign, which the address and review tests
/// do not need; real keys cost seconds each.
fn fake_key(tag: u8, identity: bool) -> [u8; 49] {
    let mut key = [tag; 49];
    key[0] = 0x01;
    if identity {
        key[33..].fill(0);
    }
    key
}

fn binding(static_key: [u8; 49], tag: u8) -> KeyBinding {
    KeyBinding::P2mr {
        rules_version: P2MR_RULES_VERSION,
        device: [tag; 20],
        static_key,
        identity_key: fake_key(tag + 100, true),
    }
}

fn fake_members() -> Vec<KeyBinding> {
    (1..=3u8).map(|i| binding(fake_key(i, false), i)).collect()
}

fn secret() -> AddressSecret {
    AddressSecret::derive(&SETUP, &[9u8; 32])
}

fn table(records: &[DeviceRecord]) -> P2mrTable {
    P2mrTable::new(SETUP, 2, &fake_members(), secret(), records).unwrap()
}

fn at(keychain: Keychain, lane: u8, position: u32) -> Coordinates {
    Coordinates {
        keychain,
        lane,
        position,
    }
}

fn key(bytes: [u8; 49]) -> P2mrKey {
    P2mrKey::from_slice(&bytes).unwrap()
}

/// Seat 1's first device record: a new key from receive position 5 and change position 2 of
/// lane 0, and from position 0 of lane 1's receive keychain.
fn record(epoch: u32, tag: u8, starts: [(u32, u32); 3]) -> DeviceRecord {
    DeviceRecord {
        setup_id: SETUP,
        seat: 1,
        epoch,
        device: DeviceId([tag; 20]),
        static_key: key(fake_key(tag, false)),
        starts: starts
            .iter()
            .map(|(receive, change)| LaneStarts {
                receive: *receive,
                change: *change,
            })
            .collect(),
    }
}

fn first_record() -> DeviceRecord {
    record(1, 50, [(5, 2), (0, 0), (9, 9)])
}

#[test]
fn addresses_per_coordinates() {
    let table = table(&[]);
    let keys: Vec<P2mrKey> = (1..=3).map(|i| key(fake_key(i, false))).collect();
    let here = at(Keychain::Receive, 0, 0);
    let expected = P2mrAddress::new(MultisigLeaf::new(2, keys).unwrap(), &secret(), here);
    let address = table.address(here).unwrap();
    assert_eq!(address, expected);
    let script = address.script_pubkey();
    assert_eq!(&script.as_bytes()[..2], &[0x52, 0x20]);
    assert_eq!(recipient_type(&script), Some(5));
    // Every coordinate gives its own address, over the same leaf.
    for other in [
        at(Keychain::Receive, 0, 1),
        at(Keychain::Receive, 1, 0),
        at(Keychain::Change, 0, 0),
    ] {
        let other = table.address(other).unwrap();
        assert_eq!(other.leaf, address.leaf);
        assert_ne!(other.script_pubkey(), script);
    }
    assert_eq!(table.candidates(here).unwrap(), vec![address]);
    // Lanes stop at the last seat.
    assert_eq!(
        table.address(at(Keychain::Receive, 3, 0)),
        Err(P2mrError::Coordinates)
    );
    assert_eq!((table.threshold(), table.members()), (2, 3));
}

#[test]
fn key_choice_follows_device_record_starts() {
    let table = table(&[first_record()]);
    let old = key(fake_key(2, false));
    let new = key(fake_key(50, false));
    for (here, expected) in [
        (at(Keychain::Receive, 0, 4), old),
        (at(Keychain::Receive, 0, 5), new),
        (at(Keychain::Receive, 0, 900), new),
        (at(Keychain::Change, 0, 1), old),
        (at(Keychain::Change, 0, 2), new),
        (at(Keychain::Receive, 1, 0), new),
        (at(Keychain::Receive, 2, 8), old),
        (at(Keychain::Receive, 2, 9), new),
    ] {
        assert_eq!(table.static_key(1, here).unwrap(), expected, "{here:?}");
        // Other seats keep their Offer keys.
        assert_eq!(table.static_key(0, here).unwrap(), key(fake_key(1, false)));
        assert!(table.leaf(here).unwrap().keys().contains(&expected));
    }
    // Before the start one script is watched; from it, the new and the previous one.
    assert_eq!(
        table.candidates(at(Keychain::Receive, 0, 4)).unwrap().len(),
        1
    );
    let both = table.candidates(at(Keychain::Receive, 0, 5)).unwrap();
    assert_eq!(both.len(), 2);
    assert!(both[0].leaf.keys().contains(&new));
    assert!(both[1].leaf.keys().contains(&old));
    assert_eq!(
        table.static_key(3, at(Keychain::Receive, 0, 0)),
        Err(P2mrError::Coordinates)
    );
}

#[test]
fn an_address_with_history_keeps_its_script() {
    let before = table(&[]);
    let mut after = table(&[first_record()]);
    // Lane 1's receive position 0 received coins under the Offer keys; the record then moved
    // seat 1's key there.
    let here = at(Keychain::Receive, 1, 0);
    let funded = before.address(here).unwrap();
    assert_ne!(after.address(here).unwrap(), funded);
    // Both candidates are watched, so the funded script is found and kept.
    assert_eq!(
        after
            .address_with_history(here, &funded.script_pubkey())
            .unwrap(),
        funded
    );
    after.pin_history(here, funded.leaf.clone()).unwrap();
    assert_eq!(after.address(here).unwrap(), funded);
    assert_eq!(after.history(here), Some(&funded.leaf));
    after.pin_history(here, funded.leaf.clone()).unwrap();
    // History never changes, and a leaf must be one accepted key per seat at k.
    let current = after.leaf(here).unwrap();
    assert_eq!(
        after.pin_history(here, current.clone()),
        Err(P2mrError::History)
    );
    let elsewhere = at(Keychain::Receive, 1, 1);
    let wrong_k = MultisigLeaf::new(3, current.keys().to_vec()).unwrap();
    assert_eq!(
        after.pin_history(elsewhere, wrong_k),
        Err(P2mrError::History)
    );
    let two_of_seat_1 = MultisigLeaf::new(
        2,
        vec![
            key(fake_key(1, false)),
            key(fake_key(2, false)),
            key(fake_key(50, false)),
        ],
    )
    .unwrap();
    assert_eq!(
        after.pin_history(elsewhere, two_of_seat_1),
        Err(P2mrError::History)
    );
    let foreign = MultisigLeaf::new(
        2,
        vec![
            key(fake_key(1, false)),
            key(fake_key(2, false)),
            key(fake_key(77, false)),
        ],
    )
    .unwrap();
    assert_eq!(
        after.pin_history(elsewhere, foreign),
        Err(P2mrError::History)
    );
}

#[test]
fn table_material_is_validated() {
    let members = fake_members();
    let build = |members: &[KeyBinding], records: &[DeviceRecord]| {
        P2mrTable::new(SETUP, 2, members, secret(), records).map(|_| ())
    };
    assert_eq!(build(&members, &[]), Ok(()));
    // Bad thresholds and sizes.
    assert!(P2mrTable::new(SETUP, 0, &members, secret(), &[]).is_err());
    assert!(P2mrTable::new(SETUP, 4, &members, secret(), &[]).is_err());
    assert_eq!(build(&members[..1], &[]), Err(P2mrError::Policy));
    // A repeated key, a reused device id, and an unknown rules version.
    let mut repeated = members.clone();
    repeated[2] = binding(fake_key(1, false), 3);
    assert_eq!(build(&repeated, &[]), Err(P2mrError::Policy));
    let mut same_device = members.clone();
    same_device[2] = KeyBinding::P2mr {
        rules_version: P2MR_RULES_VERSION,
        device: [2; 20],
        static_key: fake_key(3, false),
        identity_key: fake_key(103, true),
    };
    assert_eq!(build(&same_device, &[]), Err(P2mrError::Policy));
    let mut rules = members.clone();
    if let KeyBinding::P2mr { rules_version, .. } = &mut rules[0] {
        *rules_version = 2;
    }
    assert_eq!(build(&rules, &[]), Err(P2mrError::Policy));

    // Records must chain from the Offer.
    let first = first_record();
    assert_eq!(build(&members, &[first.clone()]), Ok(()));
    let skipped = record(2, 51, [(5, 2), (0, 0), (9, 9)]);
    assert_eq!(build(&members, &[skipped.clone()]), Err(P2mrError::Policy));
    assert_eq!(build(&members, &[first.clone(), skipped]), Ok(()));
    let lower = record(2, 51, [(4, 2), (0, 0), (9, 9)]);
    assert_eq!(
        build(&members, &[first.clone(), lower]),
        Err(P2mrError::Policy)
    );
    let mut reused_device = record(2, 51, [(5, 2), (0, 0), (9, 9)]);
    reused_device.device = DeviceId([3; 20]);
    assert_eq!(
        build(&members, &[first.clone(), reused_device]),
        Err(P2mrError::Policy)
    );
    let mut copied_key = record(2, 51, [(5, 2), (0, 0), (9, 9)]);
    copied_key.static_key = key(fake_key(3, false));
    assert_eq!(
        build(&members, &[first.clone(), copied_key]),
        Err(P2mrError::Policy)
    );
    let mut other_table = first.clone();
    other_table.setup_id = [8u8; 32];
    assert_eq!(build(&members, &[other_table]), Err(P2mrError::Policy));
    let mut no_seat = first;
    no_seat.seat = 3;
    assert_eq!(build(&members, &[no_seat]), Err(P2mrError::Policy));
}

fn outpoint(i: u32) -> OutPoint {
    OutPoint {
        txid: Txid::from_byte_array([0xAB; 32]),
        vout: i,
    }
}

fn input(table: &P2mrTable, i: u32, here: Coordinates, sat: u64) -> P2mrInput {
    P2mrInput {
        outpoint: outpoint(i),
        txout: TxOut {
            value: Amount::from_sat(sat),
            script_pubkey: table.address(here).unwrap().script_pubkey(),
        },
        at: here,
    }
}

fn p2wpkh() -> ScriptBuf {
    let mut bytes = vec![0x00, 0x14];
    bytes.extend_from_slice(&[0x11; 20]);
    ScriptBuf::from_bytes(bytes)
}

fn transaction(inputs: &[P2mrInput], outputs: Vec<TxOut>) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::from_height(100).unwrap(),
        input: inputs
            .iter()
            .map(|i| TxIn {
                previous_output: i.outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            })
            .collect(),
        output: outputs,
    }
}

const PROPOSER: u8 = 1;

fn change_at() -> Coordinates {
    at(Keychain::Change, PROPOSER, 3)
}

/// Two inputs, a payment and change in the proposer's lane, with a fee well above the floor.
fn good_spend(table: &P2mrTable) -> (Transaction, Vec<P2mrInput>) {
    let inputs = vec![
        input(table, 0, at(Keychain::Receive, 0, 0), 100_000),
        input(table, 1, at(Keychain::Change, 2, 7), 50_000),
    ];
    let outputs = vec![
        TxOut {
            value: Amount::from_sat(60_000),
            script_pubkey: p2wpkh(),
        },
        TxOut {
            value: Amount::from_sat(80_000),
            script_pubkey: table.address(change_at()).unwrap().script_pubkey(),
        },
    ];
    (transaction(&inputs, outputs), inputs)
}

const RECIPIENTS: [u8; 5] = [0, 1, 2, 3, 4];

fn review_spend(
    table: &P2mrTable,
    tx: &Transaction,
    inputs: &[P2mrInput],
) -> Result<P2mrPaymentReview, P2mrError> {
    table.review_payment(tx, inputs, PROPOSER, &[(1, change_at())], &RECIPIENTS, RATE)
}

#[test]
fn review_accepts_a_good_spend() {
    let table = table(&[]);
    let (tx, inputs) = good_spend(&table);
    let review = review_spend(&table, &tx, &inputs).unwrap();
    assert_eq!(review.fee_sat(), 10_000);
    let worst = weight::fixed_weight(2, 2)
        + 2 * weight::worst_case_input_weight(2, 3)
        + 4 * (8 + 1 + 22)
        + 4 * (8 + 1 + 34);
    assert_eq!(review.worst_case_weight_wu(), worst);
    assert_eq!(review.fee_floor_sat(), weight::vsize(worst));
    assert!(review.stateful_weight_wu() < worst);
    assert_eq!(review.outputs()[0].kind(), P2mrOutput::Recipient(2));
    assert_eq!(review.outputs()[1].kind(), P2mrOutput::Change(change_at()));
    assert_eq!(
        review.input_coordinates(1),
        Some(at(Keychain::Change, 2, 7))
    );
    assert_eq!(
        review.input_address(0),
        Some(&table.address(at(Keychain::Receive, 0, 0)).unwrap())
    );
    assert_ne!(review.sighash(0).unwrap(), review.sighash(1).unwrap());
    // Exactly at the floor is enough.
    let mut at_floor = tx.clone();
    at_floor.output[1].value = Amount::from_sat(90_000 - review.fee_floor_sat());
    assert_eq!(
        review_spend(&table, &at_floor, &inputs).map(|r| r.fee_sat()),
        Ok(review.fee_floor_sat())
    );
}

#[test]
fn review_refuses_version_limits_and_inputs() {
    let table = table(&[]);
    let (tx, inputs) = good_spend(&table);

    let mut version_one = tx.clone();
    version_one.version = Version::ONE;
    assert_eq!(
        review_spend(&table, &version_one, &inputs),
        Err(P2mrError::Version)
    );

    // 30 inputs fit a 2-of-3; 31 do not.
    let many: Vec<P2mrInput> = (0..31)
        .map(|i| input(&table, i, at(Keychain::Receive, 0, i), 100_000))
        .collect();
    let outputs = |total: u64| {
        vec![
            TxOut {
                value: Amount::from_sat(total),
                script_pubkey: p2wpkh(),
            },
            tx.output[1].clone(),
        ]
    };
    let fits = transaction(&many[..30], outputs(30 * 100_000 - 80_000 - 100_000));
    assert!(review_spend(&table, &fits, &many[..30]).is_ok());
    let too_many = transaction(&many, outputs(31 * 100_000 - 80_000 - 100_000));
    assert_eq!(review_spend(&table, &too_many, &many), Err(P2mrError::Limits));
    let mut too_many_outputs = tx.clone();
    too_many_outputs.output = vec![tx.output[0].clone(); 33];
    assert_eq!(
        review_spend(&table, &too_many_outputs, &inputs),
        Err(P2mrError::Limits)
    );

    // Prevouts must match the inputs one for one.
    assert_eq!(review_spend(&table, &tx, &inputs[..1]), Err(P2mrError::Inputs));
    let mut swapped = inputs.clone();
    swapped.swap(0, 1);
    assert_eq!(review_spend(&table, &tx, &swapped), Err(P2mrError::Inputs));
    let mut repeated = tx.clone();
    repeated.input[1].previous_output = outpoint(0);
    let mut repeated_inputs = inputs.clone();
    repeated_inputs[1].outpoint = outpoint(0);
    assert_eq!(
        review_spend(&table, &repeated, &repeated_inputs),
        Err(P2mrError::Inputs)
    );

    // An input at other coordinates than stated is not a table address there.
    let mut moved = inputs.clone();
    moved[1].at.position = 8;
    assert_eq!(
        review_spend(&table, &tx, &moved),
        Err(P2mrError::Input { input: 1 })
    );
    let mut no_lane = inputs.clone();
    no_lane[0].at.lane = 3;
    assert_eq!(
        review_spend(&table, &tx, &no_lane),
        Err(P2mrError::Input { input: 0 })
    );

    // Outputs above the inputs.
    let mut overspent = tx.clone();
    overspent.output[0].value = Amount::from_sat(80_000);
    assert_eq!(review_spend(&table, &overspent, &inputs), Err(P2mrError::Amount));
}

#[test]
fn review_recomputes_every_salt() {
    let table = table(&[]);
    let (tx, mut inputs) = good_spend(&table);
    // An input whose sibling is not the salt of its coordinates: a hidden subtree, perhaps.
    let here = inputs[0].at;
    let forged = P2mrAddress {
        leaf: table.leaf(here).unwrap(),
        salt: [0x42; 32],
    };
    inputs[0].txout.script_pubkey = forged.script_pubkey();
    assert_eq!(
        review_spend(&table, &tx, &inputs),
        Err(P2mrError::Input { input: 0 })
    );

    // The same for change.
    let (mut tx, inputs) = good_spend(&table);
    let forged = P2mrAddress {
        leaf: table.leaf(change_at()).unwrap(),
        salt: [0x42; 32],
    };
    tx.output[1].script_pubkey = forged.script_pubkey();
    assert_eq!(
        review_spend(&table, &tx, &inputs),
        Err(P2mrError::Change { output: 1 })
    );
}

#[test]
fn review_checks_change_recipients_dust_and_fee() {
    let table = table(&[]);
    let (tx, inputs) = good_spend(&table);
    let declare = |change: &[(usize, Coordinates)], recipients: &[u8], rate: u64| {
        table.review_payment(&tx, &inputs, PROPOSER, change, recipients, rate)
    };

    // Change in another member's lane, or on the receive keychain.
    assert_eq!(
        declare(&[(1, at(Keychain::Change, 0, 3))], &RECIPIENTS, RATE),
        Err(P2mrError::ChangeLane { output: 1 })
    );
    assert_eq!(
        declare(
            &[(1, at(Keychain::Receive, PROPOSER, 3))],
            &RECIPIENTS,
            RATE
        ),
        Err(P2mrError::ChangeLane { output: 1 })
    );
    // The change script recomputed at another position does not match.
    assert_eq!(
        declare(&[(1, at(Keychain::Change, PROPOSER, 4))], &RECIPIENTS, RATE),
        Err(P2mrError::Change { output: 1 })
    );
    // A declaration twice or beyond the outputs.
    assert_eq!(
        declare(&[(1, change_at()), (1, change_at())], &RECIPIENTS, RATE),
        Err(P2mrError::Change { output: 1 })
    );
    assert_eq!(
        declare(&[(1, change_at()), (2, change_at())], &RECIPIENTS, RATE),
        Err(P2mrError::Change { output: 2 })
    );
    // A proposer outside the table.
    assert_eq!(
        table.review_payment(&tx, &inputs, 3, &[], &RECIPIENTS, RATE),
        Err(P2mrError::Coordinates)
    );
    // Undeclared change is a P2MR payment, open only if the table agreed code 5.
    assert_eq!(
        declare(&[], &RECIPIENTS, RATE),
        Err(P2mrError::Recipient { output: 1 })
    );
    let review = declare(&[], &[0, 1, 2, 3, 4, 5], RATE).unwrap();
    assert_eq!(review.outputs()[1].kind(), P2mrOutput::Recipient(5));
    // A P2WPKH payment needs code 2.
    assert_eq!(
        declare(&[(1, change_at())], &[0, 1, 3, 4], RATE),
        Err(P2mrError::Recipient { output: 0 })
    );

    // Dust: 330 sat for P2MR change, 546 for P2PKH.
    let mut dusty = tx.clone();
    dusty.output[1].value = Amount::from_sat(329);
    dusty.output[0].value = Amount::from_sat(140_000 - 329);
    assert_eq!(
        review_spend(&table, &dusty, &inputs),
        Err(P2mrError::Dust { output: 1 })
    );
    dusty.output[1].value = Amount::from_sat(330);
    dusty.output[0].value = Amount::from_sat(140_000 - 330);
    assert!(review_spend(&table, &dusty, &inputs).is_ok());
    let p2pkh = ScriptBuf::new_p2pkh(&bitcoin::PubkeyHash::from_byte_array([3; 20]));
    let mut small_p2pkh = tx.clone();
    small_p2pkh.output[0] = TxOut {
        value: Amount::from_sat(545),
        script_pubkey: p2pkh,
    };
    assert_eq!(
        review_spend(&table, &small_p2pkh, &inputs),
        Err(P2mrError::Dust { output: 0 })
    );

    // The fee floor scales with the live minimum: 10,000 sat covers 1 sat/vB, not 2.
    let worst = review_spend(&table, &tx, &inputs).unwrap().worst_case_weight_wu();
    assert_eq!(
        declare(&[(1, change_at())], &RECIPIENTS, 2 * RATE),
        Err(P2mrError::FeeBelowFloor {
            fee: 10_000,
            floor: weight::fee_floor(2 * RATE, worst),
        })
    );
}

#[test]
fn review_spends_an_address_with_history() {
    let before = table(&[]);
    let after = table(&[first_record()]);
    // Coins at lane 1 position 0 under the Offer keys stay spendable after the record moved
    // seat 1's key there.
    let here = at(Keychain::Receive, 1, 0);
    let inputs = vec![input(&before, 0, here, 100_000)];
    let tx = transaction(
        &inputs,
        vec![TxOut {
            value: Amount::from_sat(90_000),
            script_pubkey: p2wpkh(),
        }],
    );
    let review = after
        .review_payment(&tx, &inputs, PROPOSER, &[], &RECIPIENTS, RATE)
        .unwrap();
    assert_eq!(
        review.input_address(0),
        Some(&before.address(here).unwrap())
    );
    // Seat 1 signs that input with its old key.
    assert_eq!(
        after.seat_key(review.input_address(0).unwrap(), 1),
        Ok(key(fake_key(2, false)))
    );
}

/// Real static keys for seats 0 and 1; seat 2 keeps a form-only key.
fn signers() -> &'static [StaticKey] {
    static KEYS: OnceLock<Vec<StaticKey>> = OnceLock::new();
    KEYS.get_or_init(|| {
        (1..=2u8)
            .map(|i| AccountKey::from_bytes([i; 32]).static_key(&SETUP, &DeviceId([i; 20])))
            .collect()
    })
}

fn signing_table() -> P2mrTable {
    let mut members = fake_members();
    for (seat, key) in signers().iter().enumerate() {
        members[seat] = binding(*key.key().as_bytes(), seat as u8 + 1);
    }
    P2mrTable::new(SETUP, 2, &members, secret(), &[]).unwrap()
}

#[test]
fn signatures_are_checked_and_finalized() {
    let table = signing_table();
    let (tx, inputs) = good_spend(&table);
    let review = review_spend(&table, &tx, &inputs).unwrap();
    let sign = |seat: usize, input: usize, position: u64| {
        signing::sign(
            &signers()[seat],
            &review.sighash(input).unwrap(),
            SigningPath::Stateful { position },
        )
        .unwrap()
    };
    let signatures: Vec<Vec<(u8, Vec<u8>)>> = (0..2)
        .map(|input| {
            (0..2)
                .map(|seat| (seat as u8, sign(seat, input, input as u64)))
                .collect()
        })
        .collect();

    // Each signature verifies for its own seat and input only.
    let (seat, signature) = &signatures[0][0];
    assert_eq!(
        table.verify_signature(&review, 0, *seat, signature),
        Ok(signers()[0].key())
    );
    assert_eq!(
        table.verify_signature(&review, 0, 1, signature),
        Err(P2mrError::Signature)
    );
    assert_eq!(
        table.verify_signature(&review, 1, 0, signature),
        Err(P2mrError::Signature)
    );
    assert_eq!(
        table.verify_signature(&review, 0, 2, signature),
        Err(P2mrError::Signature)
    );
    assert_eq!(
        table.verify_signature(&review, 2, 0, signature),
        Err(P2mrError::Inputs)
    );
    let mut corrupted = signature.clone();
    corrupted[10] ^= 1;
    assert_eq!(
        table.verify_signature(&review, 0, 0, &corrupted),
        Err(P2mrError::Signature)
    );

    // Finalizing needs k verified signatures for every input.
    let mut one_short = signatures.clone();
    one_short[1].pop();
    assert_eq!(
        table.finalize(&review, &one_short),
        Err(P2mrError::NotEnoughSignatures)
    );
    let mut bad = signatures.clone();
    bad[0][1].1 = corrupted;
    assert_eq!(table.finalize(&review, &bad), Err(P2mrError::Signature));
    assert_eq!(
        table.finalize(&review, &signatures[..1]),
        Err(P2mrError::Inputs)
    );

    let signed = table.finalize(&review, &signatures).unwrap();
    assert_eq!(signed.compute_txid(), tx.compute_txid());
    for (index, txin) in signed.input.iter().enumerate() {
        let address = review.input_address(index).unwrap();
        // One item per key, then the leaf and the control block with the recomputed salt.
        assert_eq!(txin.witness.len(), 3 + 2);
        assert_eq!(
            txin.witness.nth(3).unwrap(),
            address.leaf.script().as_bytes()
        );
        assert_eq!(txin.witness.nth(4).unwrap(), &address.control_block()[..]);
        let filled = (0..3)
            .filter(|i| !txin.witness.nth(*i).unwrap().is_empty())
            .count();
        assert_eq!(filled, 2);
    }
    let weight = signed.weight().to_wu();
    assert!(weight <= review.stateful_weight_wu(), "{weight}");
    assert!(weight + 8 >= review.stateful_weight_wu(), "{weight}");
}
