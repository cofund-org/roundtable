//! A 2-of-3 table end to end: keys, an address, a spend signed by one stateful and one
//! stateless member, device records, checkpoints and the recovery file.

use std::sync::OnceLock;

use bitcoin::absolute::LockTime;
use bitcoin::hashes::{sha256, sha512, Hash};
use bitcoin::transaction::Version;
use bitcoin::{Amount, KnownHrp, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};
use roundtable_p2mr::keys::check_member_keys;
use roundtable_p2mr::records::{
    decode_watch_only, encode_watch_only, fingerprint_word_indexes, reservation_tag,
};
use roundtable_p2mr::signing::{self, signature_position, SigningPath};
use roundtable_p2mr::weight;
use roundtable_p2mr::{
    AccountKey, AddressSecret, Checkpoint, Coordinates, Counter, DeviceId, DeviceRecord, Error,
    IdentityKey, Keychain, LaneStarts, MultisigLeaf, P2mrAddress, RecoveryFile, SetupId, StaticKey,
};

const SETUP: SetupId = [7u8; 32];

struct Member {
    account: AccountKey,
    device: DeviceId,
    static_key: StaticKey,
    identity: IdentityKey,
}

fn bip39_seed(i: u8) -> [u8; 64] {
    sha512::Hash::hash(&[b'm', i]).to_byte_array()
}

fn members() -> &'static [Member] {
    static MEMBERS: OnceLock<Vec<Member>> = OnceLock::new();
    MEMBERS.get_or_init(|| {
        (0..3u8)
            .map(|i| {
                let account = AccountKey::from_bip39_seed(&bip39_seed(i));
                let device = DeviceId([i + 1; 20]);
                let static_key = account.static_key(&SETUP, &device);
                let identity = account.identity_key(&SETUP);
                Member {
                    account,
                    device,
                    static_key,
                    identity,
                }
            })
            .collect()
    })
}

fn leaf() -> MultisigLeaf {
    MultisigLeaf::new(2, members().iter().map(|m| m.static_key.key()).collect()).unwrap()
}

fn secret() -> AddressSecret {
    AddressSecret::derive(&SETUP, &[9u8; 32])
}

#[test]
fn keys_and_address() {
    let m = members();
    let pairs: Vec<_> = m
        .iter()
        .map(|m| (m.static_key.key(), m.identity.key()))
        .collect();
    check_member_keys(&pairs).unwrap();
    // Roles are checked: an identity key in a static seat, and a repeated key, fail.
    let mut swapped = pairs.clone();
    swapped[0] = (pairs[0].1, pairs[0].0);
    assert_eq!(check_member_keys(&swapped), Err(Error::InvalidKey));
    let mut repeated = pairs.clone();
    repeated[1].0 = pairs[0].0;
    assert_eq!(check_member_keys(&repeated), Err(Error::DuplicateKey));

    // Derivation is deterministic and separated by device id and setup id.
    let again = m[0].account.static_key(&SETUP, &m[0].device);
    assert_eq!(again.key(), m[0].static_key.key());
    assert_ne!(
        m[0].account.identity_key(&[8u8; 32]).key(),
        m[0].identity.key()
    );

    let leaf = leaf();
    let script = leaf.script();
    assert_eq!(script.len(), 51 * 3 + 2);
    assert_eq!(MultisigLeaf::decode(&script).unwrap(), leaf);

    let at = Coordinates {
        keychain: Keychain::Receive,
        lane: 0,
        position: 0,
    };
    let address = P2mrAddress::new(leaf.clone(), &secret(), at);
    let text = address.address(KnownHrp::Testnets).to_string();
    assert!(text.starts_with("tb1z"), "{text}");
    assert_eq!(address.script_pubkey().len(), 34);

    // Each position, lane and keychain gives a different address.
    let other = P2mrAddress::new(leaf.clone(), &secret(), Coordinates { position: 1, ..at });
    assert_ne!(other.merkle_root(), address.merkle_root());
    let change = P2mrAddress::new(
        leaf,
        &secret(),
        Coordinates {
            keychain: Keychain::Change,
            ..at
        },
    );
    assert_ne!(change.merkle_root(), address.merkle_root());
}

#[test]
fn leaf_decoding_is_strict() {
    let script = leaf().script();
    let mut bytes = script.to_bytes();
    // Unsorted keys.
    let mut unsorted = bytes.clone();
    unsorted[1..50].swap_with_slice(&mut bytes.clone()[52..101]);
    assert!(MultisigLeaf::decode(&ScriptBuf::from_bytes(unsorted)).is_err());
    // A k of zero (OP_0 is not a number opcode here).
    let at = bytes.len() - 2;
    bytes[at] = 0x50;
    assert!(MultisigLeaf::decode(&ScriptBuf::from_bytes(bytes.clone())).is_err());
    // k greater than n.
    bytes[at] = 0x54;
    assert!(MultisigLeaf::decode(&ScriptBuf::from_bytes(bytes)).is_err());
    assert!(MultisigLeaf::new(0, vec![]).is_err());
}

#[test]
fn spend_two_of_three() {
    let m = members();
    let at = Coordinates {
        keychain: Keychain::Receive,
        lane: 1,
        position: 4,
    };
    let address = P2mrAddress::new(leaf(), &secret(), at);
    let change = P2mrAddress::new(
        leaf(),
        &secret(),
        Coordinates {
            keychain: Keychain::Change,
            lane: 0,
            position: 0,
        },
    );
    let prevout = TxOut {
        value: Amount::from_sat(100_000),
        script_pubkey: address.script_pubkey(),
    };
    let mut tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::from_height(200).unwrap(),
        input: vec![TxIn {
            previous_output: OutPoint::new(
                bitcoin::Txid::from_byte_array(sha256::Hash::hash(b"funding").to_byte_array()),
                0,
            ),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: vec![
            TxOut {
                value: Amount::from_sat(60_000),
                script_pubkey: change.script_pubkey(),
            },
            TxOut {
                value: Amount::from_sat(39_000),
                script_pubkey: address.script_pubkey(),
            },
        ],
    };
    let sighash = signing::sighash(&tx, 0, &[prevout], &address).unwrap();

    let small = signing::sign(
        &m[0].static_key,
        &sighash,
        SigningPath::Stateful { position: 3 },
    )
    .unwrap();
    let large = signing::sign(&m[2].static_key, &sighash, SigningPath::Stateless).unwrap();
    assert_eq!(small.len(), signing::STATEFUL_SIGNATURE_SIZE);
    assert_eq!(large.len(), signing::STATELESS_SIGNATURE_SIZE);
    assert_eq!(signature_position(&small), Some(3));
    assert_eq!(signature_position(&large), None);
    assert!(signing::verify(&m[0].static_key.key(), &sighash, &small));
    assert!(!signing::verify(&m[1].static_key.key(), &sighash, &small));
    // A different hash type byte is refused.
    let mut wrong = small.clone();
    *wrong.last_mut().unwrap() = 0x02;
    assert!(!signing::verify(&m[0].static_key.key(), &sighash, &wrong));
    // Past the tree, a stateful request is refused rather than silently stateless.
    assert_eq!(
        signing::sign(
            &m[0].static_key,
            &sighash,
            SigningPath::Stateful { position: 1 << 16 }
        ),
        Err(Error::Exhausted)
    );

    let sigs = vec![
        (m[2].static_key.key(), large.clone()),
        (m[0].static_key.key(), small.clone()),
    ];
    let witness = signing::witness(&address, &sigs).unwrap();
    assert_eq!(witness.len(), 3 + 2);
    tx.input[0].witness = witness;
    let expected =
        weight::transaction_weight(&[weight::input_weight(3, &[small.len(), large.len()])], 2);
    assert_eq!(tx.weight().to_wu(), expected);

    // With a third, smaller signature available, the finalizer keeps the two smallest.
    let medium = signing::sign(
        &m[1].static_key,
        &sighash,
        SigningPath::Stateful { position: 0 },
    )
    .unwrap();
    let mut all = sigs.clone();
    all.push((m[1].static_key.key(), medium));
    let witness = signing::witness(&address, &all).unwrap();
    let items: Vec<usize> = witness.iter().map(|i| i.len()).collect();
    assert_eq!(items.iter().filter(|l| **l == 790).count(), 2);
    assert!(!items.contains(&5778));

    // One signature is not enough.
    assert_eq!(
        signing::witness(&address, &sigs[..1]),
        Err(Error::NotEnoughSignatures)
    );
}

#[test]
fn stored_cache_restores_the_key() {
    let m = &members()[1];
    let bytes = m.static_key.cache_bytes();
    assert_eq!(bytes.len(), 7 + 16 + 1024 * 16);
    let restored = StaticKey::with_stored_cache(&m.account, &SETUP, &m.device, &bytes).unwrap();
    assert_eq!(restored.key(), m.static_key.key());
    let digest = [5u8; 32];
    let a = signing::sign(
        &m.static_key,
        &digest,
        SigningPath::Stateful { position: 9 },
    )
    .unwrap();
    let b = signing::sign(&restored, &digest, SigningPath::Stateful { position: 9 }).unwrap();
    assert_eq!(a, b);
    // Another device's cache is refused.
    let other = &members()[2];
    assert!(StaticKey::with_stored_cache(
        &m.account,
        &SETUP,
        &m.device,
        &other.static_key.cache_bytes()
    )
    .is_err());
}

/// A restored member rebuilds an old key from its words and the public key alone, without its
/// tree, and signs statelessly with it; a stateful signature is refused.
#[test]
fn a_key_rebuilt_without_its_tree_signs_statelessly_only() {
    let m = &members()[0];
    let key = m.static_key.key();
    let rebuilt = StaticKey::stateless_only(&m.account, &SETUP, &m.device, &key).unwrap();
    assert_eq!(rebuilt.key(), key);
    assert!(rebuilt.cache_bytes().is_empty());
    let digest = [6u8; 32];
    let signed = signing::sign(&rebuilt, &digest, SigningPath::Stateless).unwrap();
    assert!(signing::verify(&key, &digest, &signed));
    assert_eq!(signing::signature_position(&signed), None);
    // The same bytes as the full key's stateless signature.
    assert_eq!(
        signed,
        signing::sign(&m.static_key, &digest, SigningPath::Stateless).unwrap()
    );
    assert_eq!(
        signing::sign(&rebuilt, &digest, SigningPath::Stateful { position: 0 }),
        Err(Error::CacheMismatch)
    );
    // Another device id's key, another member's key, and an identity key are refused.
    let other = &members()[1];
    assert_eq!(
        StaticKey::stateless_only(&m.account, &SETUP, &DeviceId([9; 20]), &key).err(),
        Some(Error::InvalidKey)
    );
    assert!(
        StaticKey::stateless_only(&m.account, &SETUP, &m.device, &other.static_key.key()).is_err()
    );
    assert!(StaticKey::stateless_only(&m.account, &SETUP, &m.device, &m.identity.key()).is_err());
}

fn record(epoch: u32, device: u8, starts: u32) -> DeviceRecord {
    DeviceRecord {
        setup_id: SETUP,
        seat: 0,
        epoch,
        device: DeviceId([device; 20]),
        static_key: members()[0].static_key.key(),
        starts: vec![
            LaneStarts {
                receive: starts,
                change: starts,
            };
            3
        ],
    }
}

#[test]
fn device_records() {
    let m = &members()[0];
    let first = record(0, 1, 0);
    let next = record(1, 2, 5);
    let signed = next.sign(&m.identity).unwrap();
    assert_eq!(signed.len(), next.body().len() + 5_777);
    let opened = DeviceRecord::open(&signed, 3, &m.identity.key()).unwrap();
    assert_eq!(opened, next);
    opened.accept_after(&first, &[first.device]).unwrap();

    // Another member's identity key does not open it, and a flipped byte breaks it.
    assert!(DeviceRecord::open(&signed, 3, &members()[1].identity.key()).is_err());
    let mut tampered = signed.clone();
    tampered[40] ^= 1;
    assert!(DeviceRecord::open(&tampered, 3, &m.identity.key()).is_err());
    // A static key cannot stand in for an identity key.
    assert!(DeviceRecord::open(&signed, 3, &m.static_key.key()).is_err());

    // Acceptance: the next epoch, a new device, start positions that never decrease.
    assert!(record(2, 2, 5).accept_after(&first, &[]).is_err());
    assert!(record(1, 1, 5).accept_after(&first, &[]).is_err());
    assert!(record(1, 3, 5)
        .accept_after(&first, &[DeviceId([3; 20])])
        .is_err());
    assert!(record(2, 4, 4).accept_after(&next, &[]).is_err());
    record(2, 4, 5).accept_after(&next, &[]).unwrap();
    // Far ahead only warns.
    assert!(record(2, 4, 100).far_ahead(
        &[LaneStarts {
            receive: 5,
            change: 5
        }; 3]
    ));
}

#[test]
fn checkpoints() {
    let m = &members()[0];
    let cp = Checkpoint {
        installation_nonce: [3; 16],
        sequence: 7,
        predecessor: [4; 32],
        entries: vec![
            (DeviceId([1; 20]), Counter::Issued(65_535)),
            (DeviceId([2; 20]), Counter::Exhausted),
        ],
    };
    let sealed = cp.seal(&m.account, &SETUP, 0, &m.device, [8; 12]).unwrap();
    assert_eq!(
        Checkpoint::open(&sealed, &m.account, &SETUP, 0, &m.device).unwrap(),
        cp
    );
    // Wrong seat, wrong device, tampering and another member's key all fail.
    assert!(Checkpoint::open(&sealed, &m.account, &SETUP, 1, &m.device).is_err());
    assert!(Checkpoint::open(&sealed, &m.account, &SETUP, 0, &DeviceId([9; 20])).is_err());
    assert!(Checkpoint::open(&sealed, &members()[1].account, &SETUP, 0, &m.device).is_err());
    let mut tampered = sealed.clone();
    tampered[20] ^= 1;
    assert!(Checkpoint::open(&tampered, &m.account, &SETUP, 0, &m.device).is_err());

    // The counter value 65,536 can never occur, and is rejected.
    let mut body = cp.body().unwrap();
    let at = 58 + 20;
    body[at..at + 4].copy_from_slice(&65_536u32.to_be_bytes());
    assert_eq!(Checkpoint::from_body(&body), Err(Error::InvalidCheckpoint));

    // A successor names its predecessor's digest.
    let digest = cp.digest().unwrap();
    assert_ne!(digest, [0; 32]);
    assert_ne!(
        reservation_tag(&SETUP, 0, &[1; 32]),
        reservation_tag(&SETUP, 1, &[1; 32])
    );
}

#[test]
fn recovery_and_watch_only_files() {
    let m = &members()[0];
    let signed = record(1, 2, 5).sign(&m.identity).unwrap();
    let file = RecoveryFile {
        network: roundtable_p2mr::NETWORK_REGTEST,
        rules_version: roundtable_p2mr::RULES_VERSION,
        agreement: vec![1, 2, 3],
        records: vec![signed],
    };
    let bytes = file.encode().unwrap();
    assert!(bytes.starts_with(b"RTBLPQ03"));
    assert_eq!(RecoveryFile::decode(&bytes).unwrap(), file);
    let mut truncated = bytes.clone();
    truncated.pop();
    assert!(RecoveryFile::decode(&truncated).is_err());
    let mut extended = bytes.clone();
    extended.push(0);
    assert!(RecoveryFile::decode(&extended).is_err());

    let export = encode_watch_only(&file, &secret()).unwrap();
    let (file2, secret2) = decode_watch_only(&export).unwrap();
    assert_eq!(file2, file);
    assert_eq!(secret2, secret());

    let words = fingerprint_word_indexes(&[1; 32]);
    assert!(words.iter().all(|w| *w < 2048));
    assert_ne!(words, fingerprint_word_indexes(&[2; 32]));
}
