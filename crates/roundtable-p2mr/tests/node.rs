//! Stage 0: real spends on the Shrincsnet node fork, on regtest with P2MR active from height 1.
//!
//! Runs only when `ROUNDTABLE_P2MR_BITCOIND` names the fork's `bitcoind` (`shrincsnet/bitcoin-dev`
//! at `d8b78453`); otherwise every test returns at once. For each quorum it funds an address,
//! spends it with stateful and stateless signatures, and mines the spend. It also shows the node
//! refusing what this wallet must never produce.

use std::path::PathBuf;
use std::sync::OnceLock;

use bdk_bitcoind_rpc::bitcoincore_rpc::RpcApi;
use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hashes::{sha512, Hash};
use bitcoin::transaction::Version;
use bitcoin::{
    Address, Amount, KnownHrp, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid,
    Witness,
};
use roundtable_chain_fixture::{ChainBinaries, CoreNode, Miner};
use roundtable_p2mr::signing::{self, SigningPath};
use roundtable_p2mr::weight;
use roundtable_p2mr::{
    AccountKey, AddressSecret, Coordinates, DeviceId, Keychain, MultisigLeaf, P2mrAddress, SetupId,
    StaticKey,
};

const NODE_ENV: &str = "ROUNDTABLE_P2MR_BITCOIND";
const SETUP: SetupId = [3u8; 32];
const FUNDING: u64 = 200_000;

fn binaries() -> Option<ChainBinaries> {
    let path = PathBuf::from(std::env::var_os(NODE_ENV)?);
    Some(ChainBinaries::at(path).with_args(&["-testactivationheight=p2mr@1"]))
}

fn keys() -> &'static [StaticKey] {
    static KEYS: OnceLock<Vec<StaticKey>> = OnceLock::new();
    KEYS.get_or_init(|| {
        (0..5u8)
            .map(|i| {
                let seed = sha512::Hash::hash(&[b'n', i]).to_byte_array();
                AccountKey::from_bip39_seed(&seed).static_key(&SETUP, &DeviceId([i + 10; 20]))
            })
            .collect()
    })
}

struct Chain {
    _node: CoreNode,
    miner: Miner,
    client: bdk_bitcoind_rpc::bitcoincore_rpc::Client,
}

fn chain(binaries: &ChainBinaries) -> Chain {
    let node = CoreNode::start(binaries).expect("the fork's node starts");
    let miner = Miner::create_and_mature(&node).expect("coins mature");
    let client = node.rpc().client().expect("rpc client");
    Chain {
        _node: node,
        miner,
        client,
    }
}

/// Funds a fresh address of a k-of-n table and returns it with the funding outpoint.
fn funded(chain: &Chain, k: u8, n: usize, position: u32) -> (P2mrAddress, OutPoint, TxOut) {
    let leaf = MultisigLeaf::new(k, keys()[..n].iter().map(StaticKey::key).collect()).unwrap();
    let secret = AddressSecret::derive(&SETUP, &[1u8; 32]);
    let at = Coordinates {
        keychain: Keychain::Receive,
        lane: 0,
        position,
    };
    let address = P2mrAddress::new(leaf, &secret, at);
    let text = address.address(KnownHrp::Regtest).to_string();
    assert!(text.starts_with("bcrt1z"), "{text}");
    let txid = chain
        .miner
        .fund(&text, FUNDING)
        .expect("the node pays a P2MR address");
    chain.miner.mine(1).unwrap();
    let script = address.script_pubkey();
    // Decoded here, not through the RPC client's verbose form, which does not know the
    // fork's `witness_v2_p2mr` output type.
    let raw = chain
        .client
        .get_raw_transaction_hex(&txid.parse().unwrap(), None)
        .unwrap();
    let funding: Transaction =
        bitcoin::consensus::encode::deserialize(&hex::decode(raw).unwrap()).unwrap();
    let (vout, value) = funding
        .output
        .iter()
        .enumerate()
        .find(|(_, o)| o.script_pubkey == script)
        .map(|(i, o)| (i as u32, o.value.to_sat()))
        .expect("the funding output");
    let outpoint = OutPoint::new(txid.parse::<Txid>().unwrap(), vout);
    let prevout = TxOut {
        value: Amount::from_sat(value),
        script_pubkey: script,
    };
    (address, outpoint, prevout)
}

fn unsigned_spend(chain: &Chain, outpoint: OutPoint, value: u64, fee: u64) -> Transaction {
    let to: Address<_> = chain.miner.address().parse().unwrap();
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::from_height(1).unwrap(),
        input: vec![TxIn {
            previous_output: outpoint,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(value - fee),
            script_pubkey: to.assume_checked().script_pubkey(),
        }],
    }
}

/// The node's verdict on a transaction: `Ok` if its mempool would accept it, else the reason.
fn mempool_verdict(chain: &Chain, tx: &Transaction) -> Result<(), String> {
    let hex = serialize_hex(tx);
    let result = chain.client.test_mempool_accept(&[hex.as_str()]).unwrap();
    if result[0].allowed {
        Ok(())
    } else {
        Err(result[0].reject_reason.clone().unwrap_or_default())
    }
}

/// Signs with the first k members: even members statefully, odd members statelessly.
fn sign_all(
    tx: &Transaction,
    address: &P2mrAddress,
    prevout: &TxOut,
    k: u8,
    position: u64,
) -> Vec<(roundtable_p2mr::P2mrKey, Vec<u8>)> {
    let sighash = signing::sighash(tx, 0, std::slice::from_ref(prevout), address).unwrap();
    (0..usize::from(k))
        .map(|i| {
            let path = if i % 2 == 0 {
                SigningPath::Stateful { position }
            } else {
                SigningPath::Stateless
            };
            let key = &keys()[i];
            (key.key(), signing::sign(key, &sighash, path).unwrap())
        })
        .collect()
}

#[test]
fn quorums_spend_on_the_node() {
    let Some(binaries) = binaries() else {
        eprintln!("{NODE_ENV} is not set; skipping");
        return;
    };
    let chain = chain(&binaries);
    for (i, (k, n)) in [(2u8, 2usize), (2, 3), (3, 5)].into_iter().enumerate() {
        let (address, outpoint, prevout) = funded(&chain, k, n, i as u32);
        let mut tx = unsigned_spend(&chain, outpoint, prevout.value.to_sat(), 20_000);
        let sigs = sign_all(&tx, &address, &prevout, k, i as u64);
        tx.input[0].witness = signing::witness(&address, &sigs).unwrap();
        let sizes: Vec<usize> = sigs.iter().map(|(_, s)| s.len()).collect();
        assert_eq!(
            tx.weight().to_wu(),
            weight::transaction_weight(&[weight::input_weight(n as u8, &sizes)], 0) + 4 * 31,
            "{k}-of-{n} weight"
        );
        mempool_verdict(&chain, &tx).unwrap_or_else(|e| panic!("{k}-of-{n} refused: {e}"));
        let txid = chain.miner.broadcast_hex(&serialize_hex(&tx)).unwrap();
        chain.miner.mine(1).unwrap();
        assert!(
            chain.miner.confirmations(&txid).unwrap() >= 1,
            "{k}-of-{n} mined"
        );
    }
}

#[test]
fn node_refuses_bad_spends() {
    let Some(binaries) = binaries() else {
        eprintln!("{NODE_ENV} is not set; skipping");
        return;
    };
    let chain = chain(&binaries);
    let (address, outpoint, prevout) = funded(&chain, 2, 3, 40);
    let tx = unsigned_spend(&chain, outpoint, prevout.value.to_sat(), 20_000);
    let sigs = sign_all(&tx, &address, &prevout, 2, 50);
    let good = signing::witness(&address, &sigs).unwrap();

    let with = |witness: Witness| {
        let mut t = tx.clone();
        t.input[0].witness = witness;
        mempool_verdict(&chain, &t)
    };
    let items = |w: &Witness| w.iter().map(<[u8]>::to_vec).collect::<Vec<_>>();
    let rebuild = |v: Vec<Vec<u8>>| {
        let mut w = Witness::new();
        for item in v {
            w.push(item);
        }
        w
    };

    // The good spend is accepted.
    with(good.clone()).unwrap();

    // Hash type 0x00 is refused.
    let mut v = items(&good);
    let signed = v
        .iter()
        .position(|i| i.len() == signing::STATEFUL_SIGNATURE_SIZE)
        .unwrap();
    *v[signed].last_mut().unwrap() = 0x00;
    assert!(with(rebuild(v)).is_err(), "hash type 0x00");

    // One signature short of the threshold is refused.
    let mut v = items(&good);
    v[signed].clear();
    assert!(with(rebuild(v)).is_err(), "k - 1 signatures");

    // A salt that is not the address's is refused.
    let mut v = items(&good);
    let last = v.len() - 1;
    v[last][5] ^= 1;
    assert!(with(rebuild(v)).is_err(), "wrong salt");

    // A signature over the BIP 342 message (key version 0) instead of the P2MR one is refused:
    // the key version byte matters.
    let leaf_hash = address.leaf.leaf_hash();
    let bip342 = bitcoin::sighash::SighashCache::new(&tx)
        .taproot_script_spend_signature_hash(
            0,
            &bitcoin::sighash::Prevouts::All(std::slice::from_ref(&prevout)),
            leaf_hash,
            bitcoin::sighash::TapSighashType::All,
        )
        .unwrap()
        .to_byte_array();
    let wrong: Vec<_> = (0..2)
        .map(|i| {
            let key = &keys()[i];
            (
                key.key(),
                signing::sign(key, &bip342, SigningPath::Stateless).unwrap(),
            )
        })
        .collect();
    assert!(
        with(signing::witness(&address, &wrong).unwrap()).is_err(),
        "key version 0 sighash"
    );

    // A spend of a one-leaf address (the main leaf alone) would be anyone-can-spend on this
    // node; this wallet never builds one, so check only that our addresses have two leaves.
    assert_eq!(address.control_block().len(), 33);
}
