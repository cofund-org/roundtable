use super::*;
use bitcoin::{
    hashes::{sha256, Hash},
    hex::FromHex,
};
use serde_json::Value;

fn hash(height: u32) -> BlockHash {
    BlockHash::from_byte_array(sha256::Hash::hash(&height.to_be_bytes()).to_byte_array())
}
struct Script {
    network: Network,
    height: u32,
    reads: usize,
    change_tip: bool,
    overrides: BTreeMap<u32, BlockHash>,
}
impl Script {
    fn new(network: Network, height: u32) -> Self {
        Self {
            network,
            height,
            reads: 0,
            change_tip: false,
            overrides: BTreeMap::new(),
        }
    }
}
impl Reader for Script {
    fn network(&self) -> Network {
        self.network
    }
    fn tip(&mut self) -> Result<Tip, Error> {
        self.reads += 1;
        let h = self.height + u32::from(self.change_tip && self.reads > 1);
        Ok(Tip {
            height: h,
            hash: if h == 0 {
                bitcoin::blockdata::constants::genesis_block(self.network.bitcoin()).block_hash()
            } else {
                hash(h)
            },
        })
    }
    fn block_hash(&mut self, height: u32) -> Result<BlockHash, Error> {
        Ok(self.overrides.get(&height).copied().unwrap_or_else(|| {
            if height == 0 {
                bitcoin::blockdata::constants::genesis_block(self.network.bitcoin()).block_hash()
            } else {
                hash(height)
            }
        }))
    }
}
fn fixture(network: Network) -> (Policy, Header) {
    let p: Value =
        serde_json::from_str(include_str!("../../tests/fixtures/tally/p0-vectors.json")).unwrap();
    let mut policy = Policy::decode(
        &Vec::<u8>::from_hex(p["profiles"][0]["policy_bytes"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    let h: Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/tally/binding-vectors.json"
    ))
    .unwrap();
    let mut header =
        Header::decode(&Vec::<u8>::from_hex(h["vectors"][0]["header"].as_str().unwrap()).unwrap())
            .unwrap();
    policy.network = network_identity(&network.negotiation_chain()).unwrap();
    policy.timing = Timing::for_chain(
        &network.negotiation_chain(),
        Some(Timing::from_interval(600).unwrap()),
    )
    .unwrap();
    header.network = policy.network;
    header.policy = policy.id().unwrap();
    header.created_block = hash(header.created_height).to_byte_array();
    header.expires_height = policy.timing.expiry(header.created_height).unwrap();
    (policy, header)
}
fn view(network: Network, height: u32) -> View {
    View::acquire(
        &mut Script::new(network, height),
        &network.negotiation_chain(),
        &[100],
        crate::elapsed::Deadline::after(MAX_AGE).unwrap(),
    )
    .unwrap()
}

#[test]
fn tally_chain_enforces_expiry_naming_and_refill_boundaries_for_both_cadences() {
    for network in [Network::Bitcoin, Network::Mutinynet] {
        let (p, h) = fixture(network);
        let e = h.expires_height;
        assert!(view(network, e - 1).private_eligible(&h, &p).is_ok());
        assert_eq!(
            view(network, e).private_eligible(&h, &p),
            Err(Error::Expired)
        );
        assert!(view(network, e - p.timing.naming - 1)
            .naming_eligible(&h, &p)
            .is_ok());
        assert_eq!(
            view(network, e - p.timing.naming).naming_eligible(&h, &p),
            Err(Error::NamingMargin)
        );
        assert!(!view(network, e - p.timing.refill - 1)
            .refill_due(&h, &p)
            .unwrap());
        assert!(view(network, e - p.timing.refill)
            .refill_due(&h, &p)
            .unwrap());
        assert!(view(network, e + 100).refill_due(&h, &p).unwrap());
    }
}
#[test]
fn tally_chain_identity_includes_the_signet_challenge() {
    let signet = Network::Signet.negotiation_chain();
    let mutiny = Network::Mutinynet.negotiation_chain();
    assert_eq!(signet.genesis, mutiny.genesis);
    assert_ne!(
        network_identity(&signet).unwrap(),
        network_identity(&mutiny).unwrap()
    );
    assert_eq!(
        View::acquire(
            &mut Script::new(Network::Signet, 100),
            &mutiny,
            &[],
            crate::elapsed::Deadline::after(MAX_AGE).unwrap()
        )
        .unwrap_err(),
        Error::WrongNetwork
    );
    let mut unknown = mutiny;
    unknown.signet_challenge.push(0);
    assert_eq!(network_identity(&unknown), Err(Error::UnsupportedNetwork));
}
#[test]
fn tally_chain_refuses_stale_clones_and_expired_acquisition_without_querying() {
    let (p, h) = fixture(Network::Bitcoin);
    let v = view(Network::Bitcoin, 100);
    v.clock.advance_for_test(MAX_AGE);
    assert_eq!(v.clone().private_eligible(&h, &p), Err(Error::Stale));
    assert_eq!(v.creation(&p), Err(Error::Stale));
    assert_eq!(v.refill_due(&h, &p), Err(Error::Stale));
    let mut reader = Script::new(Network::Bitcoin, 100);
    assert_eq!(
        View::acquire(
            &mut reader,
            &Network::Bitcoin.negotiation_chain(),
            &[],
            crate::elapsed::Deadline::expired()
        )
        .unwrap_err(),
        Error::Stale
    );
    assert_eq!(reader.reads, 0);
}
#[test]
fn tally_chain_preparation_reserve_is_earlier_than_expiry_and_keeps_source_guards() {
    let v = view(Network::Bitcoin, 100);
    let original = v.clone();
    v.clock.freeze_for_test();
    assert!(v.private_preparation_time_available());
    v.clock
        .advance_for_test(std::time::Duration::from_millis(2_950));
    assert!(v.tip().is_ok());
    assert!(!v.private_preparation_time_available());
    assert!(!original.private_preparation_time_available());
    v.clock.invalidate().unwrap();
    assert!(!v.private_preparation_time_available());
    assert!(original.tip().is_err());

    let mut guarded = view(Network::Bitcoin, 100);
    struct Revoked;
    impl Validity for Revoked {
        fn is_current(&self) -> bool {
            false
        }
    }
    guarded.validity = Some(std::sync::Arc::new(Revoked));
    assert!(!guarded.private_preparation_time_available());
    assert!(guarded.tip().is_err());
}

#[test]
fn tally_chain_reorgs_and_incoherent_tips_refuse_old_creation_blocks() {
    let (p, h) = fixture(Network::Bitcoin);
    let mut reader = Script::new(Network::Bitcoin, 200);
    reader.overrides.insert(100, hash(101));
    let v = View::acquire(
        &mut reader,
        &Network::Bitcoin.negotiation_chain(),
        &[100],
        crate::elapsed::Deadline::after(MAX_AGE).unwrap(),
    )
    .unwrap();
    assert_eq!(v.private_eligible(&h, &p), Err(Error::CreationBlock));
    assert!(v.refill_due(&h, &p).unwrap());
    assert_eq!(
        view(Network::Bitcoin, 99).private_eligible(&h, &p),
        Err(Error::CreationBlock)
    );
    reader.change_tip = true;
    reader.reads = 0;
    assert_eq!(
        View::acquire(
            &mut reader,
            &Network::Bitcoin.negotiation_chain(),
            &[100],
            crate::elapsed::Deadline::after(MAX_AGE).unwrap()
        )
        .unwrap_err(),
        Error::Changed
    );
}
#[test]
fn tally_chain_missing_proofs_wrong_genesis_and_excess_work_fail_closed() {
    let (p, h) = fixture(Network::Bitcoin);
    let mut reader = Script::new(Network::Bitcoin, 200);
    let v = View::acquire(
        &mut reader,
        &Network::Bitcoin.negotiation_chain(),
        &[],
        crate::elapsed::Deadline::after(MAX_AGE).unwrap(),
    )
    .unwrap();
    assert_eq!(v.private_eligible(&h, &p), Err(Error::Unavailable));
    assert_eq!(
        View::acquire(
            &mut reader,
            &Network::Bitcoin.negotiation_chain(),
            &[1; MAX_CREATIONS + 1],
            crate::elapsed::Deadline::after(MAX_AGE).unwrap()
        )
        .unwrap_err(),
        Error::Bounds
    );
    reader.overrides.insert(0, hash(1));
    assert_eq!(
        View::acquire(
            &mut reader,
            &Network::Bitcoin.negotiation_chain(),
            &[],
            crate::elapsed::Deadline::after(MAX_AGE).unwrap()
        )
        .unwrap_err(),
        Error::WrongNetwork
    );
}
#[test]
fn tally_chain_uses_old_bound_expiry_without_extending_it_to_a_new_cadence() {
    let (mut p, mut h) = fixture(Network::Mutinynet);
    p.timing = Timing::from_interval(600).unwrap();
    h.policy = p.id().unwrap();
    h.expires_height = p.timing.expiry(100).unwrap();
    let v = view(Network::Mutinynet, 100);
    assert!(
        v.private_eligible(&h, &p).is_ok(),
        "existing resources retain their original policy"
    );
    assert_eq!(
        v.creation(&p),
        Err(Error::Binding),
        "new resources use the selected network cadence"
    );
    assert_eq!(
        view(Network::Mutinynet, 676).private_eligible(&h, &p),
        Err(Error::Expired)
    );
    let changed = fixture(Network::Mutinynet).0;
    assert_eq!(v.private_eligible(&h, &changed), Err(Error::Binding));
}
#[test]
fn tally_chain_creation_refuses_expiry_overflow() {
    let p = fixture(Network::Bitcoin).0;
    assert_eq!(
        view(Network::Bitcoin, u32::MAX).creation(&p),
        Err(Error::Bounds)
    );
}

#[test]
fn tally_chain_network_commitments_match_independent_python_vectors() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/tally/network-identities.json"
    ))
    .unwrap();
    for v in vectors["vectors"].as_array().unwrap() {
        let network = if v["network"] == "signet" {
            Network::Signet
        } else {
            Network::Mutinynet
        };
        let expected: [u8; 32] = Vec::<u8>::from_hex(v["id"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(
            network_identity(&network.negotiation_chain()).unwrap(),
            expected
        );
    }
}

#[test]
fn tally_chain_revocation_follows_every_cloned_view() {
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };
    struct Live(AtomicBool);
    impl Validity for Live {
        fn is_current(&self) -> bool {
            self.0.load(Ordering::Acquire)
        }
    }
    let (p, h) = fixture(Network::Bitcoin);
    let live = Arc::new(Live(AtomicBool::new(true)));
    let mut original = view(Network::Bitcoin, 100);
    original.validity = Some(live.clone());
    let copy = original.clone();
    assert!(copy.private_eligible(&h, &p).is_ok());
    live.0.store(false, Ordering::Release);
    assert_eq!(original.creation(&p), Err(Error::Stale));
    assert_eq!(copy.private_eligible(&h, &p), Err(Error::Stale));
}

#[test]
fn tally_chain_native_driver_splits_maximum_header_work_under_one_observation() {
    struct BoundedReader {
        script: Script,
        batches: Vec<usize>,
    }
    impl Reader for BoundedReader {
        fn network(&self) -> Network {
            self.script.network
        }
        fn tip(&mut self) -> Result<Tip, Error> {
            self.script.tip()
        }
        fn block_hash(&mut self, height: u32) -> Result<BlockHash, Error> {
            self.script.block_hash(height)
        }
        fn block_hashes(&mut self, heights: &[u32]) -> Result<Vec<BlockHash>, Error> {
            assert!(heights.len() <= 64);
            self.batches.push(heights.len());
            heights.iter().map(|h| self.script.block_hash(*h)).collect()
        }
    }
    let heights = (1..=MAX_CREATIONS as u32).collect::<Vec<_>>();
    let mut reader = BoundedReader {
        script: Script::new(Network::Regtest, 200),
        batches: Vec::new(),
    };
    let view = View::acquire(
        &mut reader,
        &Network::Regtest.negotiation_chain(),
        &heights,
        crate::elapsed::Deadline::after(MAX_AGE).unwrap(),
    )
    .unwrap();
    assert_eq!(reader.batches, vec![64, 64, 26]);
    assert_eq!(reader.script.reads, 2);
    assert!(view.covers(&heights));
}
