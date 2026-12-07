//! Native backends and production journal/marker paths, with fixture chain facts.
#[path = "tally_allocation_async_tests.rs"]
mod async_allocation;
#[path = "tally_maintenance_async_tests.rs"]
mod async_maintenance;
#[path = "tally_notice_async_tests.rs"]
mod async_notices;
#[path = "tally_reconciliation_async_tests.rs"]
mod async_reconciliation;
#[path = "tally_supply_async_tests.rs"]
mod async_supply;
use super::*;
use crate::{
    crypto::stream::{Plane, StreamKey},
    envelope::tally,
    motion::{
        tally_checkpoint::Checkpoint,
        tally_codec::tagged,
        tally_nonce::Offer as TallyOffer,
        tally_policy::{Policy, Timing},
    },
    socket::{event, seams::StreamSigner},
    store::{nonce_domain, orderings::Ledger, proposal_journal::Record as Journal},
    table::{
        member::OsEntropy,
        nonce_marker::{MarkerKey, MemoryMarker, NonceMarker},
        seams::StoreLayout,
        tally_supply::{Creation, CreationFacts, Owner, Supplier},
    },
};
use std::{
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
};

pub(super) struct SequenceEntropy(pub(super) u8);
impl Entropy for SequenceEntropy {
    fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
        self.0 = self.0.wrapping_add(1);
        bytes.fill(self.0);
        Some(())
    }
}
pub(super) struct MessageSigner(pub(super) SecretKey);
impl StreamSigner for MessageSigner {
    fn public(&self) -> bitcoin::secp256k1::XOnlyPublicKey {
        self.0.x_only_public_key(&Secp256k1::new()).0
    }
    fn sign(&self, h: &[u8; 32]) -> Option<[u8; 64]> {
        Some(
            Secp256k1::new()
                .sign_schnorr_no_aux_rand(
                    &Message::from_digest(*h),
                    &Keypair::from_secret_key(&Secp256k1::new(), &self.0),
                )
                .serialize(),
        )
    }
}
struct Root(PathBuf);
impl Root {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "tally-supply-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&p).unwrap();
        Self(p)
    }
    fn layout(&self) -> StoreLayout {
        StoreLayout::beside(&self.0, "member")
    }
}
impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
pub(super) fn policy(rig: &Rig) -> Policy {
    let p = &rig.context.profile;
    Policy {
        network: crate::table::tally_chain::network_identity(
            &crate::Network::Regtest.negotiation_chain(),
        )
        .unwrap(),
        wallet: p.wallet,
        configuration: p.configuration,
        history: [22; 32],
        relays: vec!["wss://r1.example/".into(), "wss://r2.example/".into()],
        roster: p
            .owners
            .iter()
            .enumerate()
            .map(|(i, s)| {
                (
                    *s,
                    scalar(2000 + i as u32)
                        .x_only_public_key(&Secp256k1::new())
                        .0
                        .serialize(),
                )
            })
            .collect(),
        page: 128,
        max_page: 1024,
        max_pages: 512,
        max_events: 8192,
        max_bytes: 67108864,
        timeout_ms: 120000,
        timing: Timing::from_interval(600).unwrap(),
    }
}
pub(super) fn chain_view(height: u32, creations: &[u32]) -> crate::table::tally_chain::View {
    use crate::table::tally_chain::{Error, Reader, Tip, View};
    struct Chain(u32);
    impl Reader for Chain {
        fn network(&self) -> crate::Network {
            crate::Network::Regtest
        }
        fn tip(&mut self) -> Result<Tip, Error> {
            Ok(Tip {
                height: self.0,
                hash: self.block_hash(self.0)?,
            })
        }
        fn block_hash(&mut self, height: u32) -> Result<bitcoin::BlockHash, Error> {
            Ok(if height == 0 {
                bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest).block_hash()
            } else {
                bitcoin::BlockHash::from_byte_array([23; 32])
            })
        }
    }
    View::acquire(
        &mut Chain(height),
        &crate::Network::Regtest.negotiation_chain(),
        creations,
        crate::elapsed::Deadline::after(std::time::Duration::from_secs(3)).unwrap(),
    )
    .unwrap()
}
fn facts(count: u8, height: u32) -> CreationFacts {
    CreationFacts {
        proposer: 0,
        count,
        anchor: 1_700_000_000,
        view: chain_view(height, &[]),
    }
}

fn original(p: &Policy, c: &Checkpoint, member: &SecretKey) -> tally::Original {
    let stream = StreamKey::derive(Plane::Table, &[24; 32], &p.wallet).unwrap();
    let publisher = MessageSigner(scalar(2001));
    let event = tally::build_original(
        &stream,
        p,
        1,
        &MessageSigner(*member),
        &publisher,
        c,
        &mut SequenceEntropy(70),
    )
    .unwrap();
    tally::open_original(
        &event.event,
        &stream,
        p,
        1,
        publisher.public(),
        event::Window {
            table_created: 1,
            backdate_margin: 0,
            now: u64::from(c.timestamp),
        },
    )
    .unwrap()
}
fn activate(
    owner: &Owner,
    ledger: &mut Ledger,
    marker: &MemoryMarker,
    p: &Policy,
    seal: &SecretKey,
    creation: Creation,
) -> (TallyOffer, Checkpoint) {
    let cp = owner
        .next_checkpoint(
            ledger,
            p,
            1,
            &[&creation],
            1_700_000_000,
            &mut SequenceEntropy(90),
        )
        .unwrap();
    let event = original(p, &cp, seal);
    ledger.prepare_tally_checkpoint(&event).unwrap();
    // Storage fact only: live network ACK/readback is exercised by the later P3 gate.
    ledger
        .record_tally_confirmation((p.id().unwrap(), p.roster[1].0), event.id())
        .unwrap();
    (
        owner
            .activate(ledger, marker, creation, event.id())
            .unwrap(),
        cp,
    )
}

#[test]
fn tally_real_preprocessing_binds_every_owned_pair_across_supported_group_sizes() {
    let profiles = vec![(Scheme::Musig2, 2, 2), (Scheme::Musig2, 20, 20), (Scheme::Frost, 3, 2), (Scheme::Frost, 5, 3)];
    for (scheme, n, t) in profiles {
        let rig = fixture(scheme, n, t, 0, 1);
        let p = policy(&rig);
        let source = factory(&rig, 1);
        let supplier = Supplier {
            policy: &p,
            owner: 1,
            seal: &rig.owners[1],
            preprocessor: &source,
        };
        let root = Root::new();
        let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
        let marker = MemoryMarker::default();
        let owner = Owner::new(&mut SequenceEntropy(1)).unwrap();
        let creation = owner
            .create(
                &mut ledger,
                &marker,
                &supplier,
                facts(32, 100),
                &mut SequenceEntropy(10),
            )
            .unwrap();
        let offer = creation.offer();
        assert_eq!(offer.header.scheme, scheme);
        assert_eq!(offer.encode().unwrap().len(), 3547);
        let domain = ledger
            .nonce_domain(
                &nonce_domain::Scope::from_policy(&p, 1).unwrap(),
                &rig.owners[1],
            )
            .unwrap()
            .unwrap();
        source.validate_tally_offer(offer, &p, &domain).unwrap();
        assert_eq!(
            source
                .tally_offer(offer.header.clone(), &p, &domain)
                .unwrap(),
            *offer
        );
        let mut changed = p.clone();
        changed.timing = Timing::from_interval(30).unwrap();
        let mut relabelled = offer.clone();
        relabelled.header.policy = changed.id().unwrap();
        relabelled.header.expires_height = 100 + changed.timing.lifetime;
        let digest = tagged(
            b"Roundtable/Tally/v2/offer",
            &relabelled.unsigned().unwrap(),
        );
        relabelled.signature = MessageSigner(rig.owners[1]).sign(&digest).unwrap();
        relabelled.verify().unwrap();
        assert!(
            source
                .validate_tally_offer(&relabelled, &changed, &domain)
                .is_err(),
            "authentic relabeling cannot change actual nonce material"
        );
    }
}

#[test]
fn tally_fresh_supply_is_not_advertised_until_activation_and_survives_normal_restart() {
    let rig = fixture(Scheme::Musig2, 2, 2, 0, 1);
    let p = policy(&rig);
    let source = factory(&rig, 1);
    let supplier = Supplier {
        policy: &p,
        owner: 1,
        seal: &rig.owners[1],
        preprocessor: &source,
    };
    let root = Root::new();
    let layout = root.layout();
    let marker = MemoryMarker::default();
    let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    let owner = Owner::new(&mut SequenceEntropy(1)).unwrap();
    let creation = owner
        .create(
            &mut ledger,
            &marker,
            &supplier,
            facts(4, 100),
            &mut SequenceEntropy(10),
        )
        .unwrap();
    let id = creation.offer().header.id().unwrap();
    assert!(owner
        .advertisable(&ledger, &marker, id, &p, &chain_view(200, &[100, 200]))
        .unwrap()
        .is_none());
    let (offer, _) = activate(&owner, &mut ledger, &marker, &p, &rig.owners[1], creation);
    ledger.checkpoint_journal_for_test().unwrap();
    drop(owner);
    drop(ledger);
    let ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    let reopened = Owner::new(&mut SequenceEntropy(40)).unwrap();
    assert_eq!(
        reopened
            .advertisable(&ledger, &marker, id, &p, &chain_view(200, &[100, 200]))
            .unwrap(),
        Some(offer)
    );
}

#[test]
fn tally_supply_validation_rechecks_authenticated_offer_and_allocation_bindings() {
    for scheme in [Scheme::Musig2, Scheme::Frost] {
        let n = if scheme == Scheme::Musig2 { 2 } else { 3 };
        let rig = fixture(scheme, n, 2, 0, 1);
        let p = policy(&rig);
        let source = factory(&rig, 1);
        let supplier = Supplier {
            policy: &p,
            owner: 1,
            seal: &rig.owners[1],
            preprocessor: &source,
        };
        let root = Root::new();
        let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
        let marker = MemoryMarker::default();
        let owner = Owner::new(&mut SequenceEntropy(1)).unwrap();
        let creation = owner
            .create(
                &mut ledger,
                &marker,
                &supplier,
                facts(2, 100),
                &mut SequenceEntropy(10),
            )
            .unwrap();
        let id = creation.offer().header.id().unwrap();
        activate(&owner, &mut ledger, &marker, &p, &rig.owners[1], creation);
        let original = ledger.tally_supply().unwrap();
        assert!(original.valid());
        let mut verified = crate::store::tally_supply::VerifiedWindows::default();
        assert!(verified.valid(&original));
        type Change = fn(&mut crate::store::tally_supply::Window);
        let changes: [(&str, Change); 8] = [
            ("signature", |w| *w.offer.last_mut().unwrap() ^= 1),
            ("encoding", |w| w.offer[0] ^= 1),
            ("allocation", |w| w.allocation[0] ^= 1),
            ("installation", |w| w.installation[0] ^= 1),
            ("runtime", |w| w.runtime = [0; 32]),
            ("activation id", |w| w.activated = None),
            ("activation proof", |w| w.activation = None),
            ("premature notice", |w| w.notified = true),
        ];
        for (name, change) in changes {
            let mut changed = original.clone();
            change(changed.windows.get_mut(&id).unwrap());
            assert!(!verified.valid(&changed));
            assert!(!changed.valid(), "accepted changed {name}");
            assert!(original.valid(), "validation must not mutate the original");
        }
        let mut changed = original.clone();
        let window = changed.windows.remove(&id).unwrap();
        let mut wrong_id = id;
        wrong_id[0] ^= 1;
        changed.windows.insert(wrong_id, window);
        assert!(!verified.valid(&changed));
        assert!(
            !changed.valid(),
            "offer and checkpoint must match the map key"
        );
    }
}

#[test]
fn tally_old_runtime_cannot_activate_a_restored_pending_offer() {
    let rig = fixture(Scheme::Musig2, 2, 2, 0, 1);
    let p = policy(&rig);
    let source = factory(&rig, 1);
    let supplier = Supplier {
        policy: &p,
        owner: 1,
        seal: &rig.owners[1],
        preprocessor: &source,
    };
    let root = Root::new();
    let layout = root.layout();
    let marker = MemoryMarker::default();
    let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    let owner = Owner::new(&mut SequenceEntropy(1)).unwrap();
    let old = owner
        .create(
            &mut ledger,
            &marker,
            &supplier,
            facts(4, 100),
            &mut SequenceEntropy(10),
        )
        .unwrap();
    let old_offer = old.offer().clone();
    let old_id = old_offer.header.id().unwrap();
    drop(owner);
    drop(ledger);
    let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    let owner = Owner::new(&mut SequenceEntropy(40)).unwrap();
    assert!(owner.activate(&mut ledger, &marker, old, [1; 32]).is_err());
    let fresh = owner
        .create(
            &mut ledger,
            &marker,
            &supplier,
            facts(4, 100),
            &mut SequenceEntropy(60),
        )
        .unwrap();
    assert!(ledger.tally_supply().unwrap().windows[&old_id].retired);
    assert_ne!(fresh.offer().pairs, old_offer.pairs);
    assert_eq!(
        fresh.offer().header.domain,
        old_offer.header.domain,
        "normal restart retains the domain"
    );
    assert!(fresh.offer().header.generation > old_offer.header.generation);
}

#[test]
fn tally_cumulative_burns_preserve_prior_claims_without_ascribing_a_new_signature() {
    let rig = fixture(Scheme::Musig2, 2, 2, 0, 1);
    let p = policy(&rig);
    let source = factory(&rig, 1);
    let supplier = Supplier {
        policy: &p,
        owner: 1,
        seal: &rig.owners[1],
        preprocessor: &source,
    };
    let root = Root::new();
    let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    let marker = MemoryMarker::default();
    let owner = Owner::new(&mut SequenceEntropy(1)).unwrap();
    let c = owner
        .create(
            &mut ledger,
            &marker,
            &supplier,
            facts(4, 100),
            &mut SequenceEntropy(10),
        )
        .unwrap();
    let allocation = c.allocation();
    let (offer, mut cp) = activate(&owner, &mut ledger, &marker, &p, &rig.owners[1], c);
    let scope = crate::store::tally_supply::scope(&offer.header);
    crate::table::nonce_windows::claim(
        &mut ledger,
        &marker,
        allocation,
        &scope,
        crate::store::nonce_windows::Claim {
            mask: 2,
            owner: [41; 32],
            transcript: [42; 32],
        },
    )
    .unwrap();
    cp.previous = cp.digest().unwrap();
    cp.sequence += 1;
    cp.timestamp += 1;
    cp.windows[0].unavailable = 3;
    cp.context = [43; 32];
    cp.plan = [44; 32];
    cp.delta = vec![crate::motion::tally_checkpoint::Delta {
        header: offer.header.id().unwrap(),
        mask: 1,
    }];
    owner
        .reconcile(
            &mut ledger,
            &marker,
            &p,
            1,
            &original(&p, &cp, &rig.owners[1]),
        )
        .unwrap();
    let local = ledger.nonce_windows().unwrap().windows[&allocation].clone();
    assert_eq!(local.used(), 3);
    assert_eq!(local.skipped, 1);
    assert_eq!(local.claims.len(), 1);
    assert_eq!(local.claims[0].transcript, [42; 32]);
    assert!(local.retired.is_none());
}

#[test]
fn tally_advertisement_combines_host_only_burns_with_checkpoint_burns() {
    let rig = fixture(Scheme::Musig2, 2, 2, 0, 1);
    let p = policy(&rig);
    let source = factory(&rig, 1);
    let supplier = Supplier {
        policy: &p,
        owner: 1,
        seal: &rig.owners[1],
        preprocessor: &source,
    };
    let root = Root::new();
    let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    let marker = MemoryMarker::default();
    let owner = Owner::new(&mut SequenceEntropy(1)).unwrap();
    let c = owner
        .create(
            &mut ledger,
            &marker,
            &supplier,
            facts(2, 100),
            &mut SequenceEntropy(10),
        )
        .unwrap();
    let allocation = c.allocation();
    let (offer, mut cp) = activate(&owner, &mut ledger, &marker, &p, &rig.owners[1], c);
    marker
        .consume(
            MarkerKey {
                history: crate::motion::nonce_window::digest(
                    b"consumption-marker",
                    &ledger.history_identity(),
                ),
                stream: allocation,
            },
            0,
            2,
        )
        .unwrap();
    cp.previous = cp.digest().unwrap();
    cp.sequence += 1;
    cp.timestamp += 1;
    cp.windows[0].unavailable = 1;
    ledger
        .observe_tally_checkpoint(&original(&p, &cp, &rig.owners[1]))
        .unwrap();
    assert!(owner
        .advertisable(
            &ledger,
            &marker,
            offer.header.id().unwrap(),
            &p,
            &chain_view(200, &[100, 200])
        )
        .unwrap()
        .is_none());
}

#[test]
fn tally_refill_preserves_burns_and_old_expiry_and_retirement_survives_reopen() {
    let rig = fixture(Scheme::Musig2, 2, 2, 0, 1);
    let p = policy(&rig);
    let source = factory(&rig, 1);
    let supplier = Supplier {
        policy: &p,
        owner: 1,
        seal: &rig.owners[1],
        preprocessor: &source,
    };
    let root = Root::new();
    let layout = root.layout();
    let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    let marker = MemoryMarker::default();
    let owner = Owner::new(&mut SequenceEntropy(1)).unwrap();
    let c = owner
        .create(
            &mut ledger,
            &marker,
            &supplier,
            facts(4, 100),
            &mut SequenceEntropy(10),
        )
        .unwrap();
    let (old, mut cp) = activate(&owner, &mut ledger, &marker, &p, &rig.owners[1], c);
    cp.previous = cp.digest().unwrap();
    cp.sequence += 1;
    cp.timestamp += 1;
    cp.windows[0].unavailable = 1;
    owner
        .reconcile(
            &mut ledger,
            &marker,
            &p,
            1,
            &original(&p, &cp, &rig.owners[1]),
        )
        .unwrap();
    let fresh = owner
        .create(
            &mut ledger,
            &marker,
            &supplier,
            facts(4, 200),
            &mut SequenceEntropy(30),
        )
        .unwrap();
    let next = owner
        .next_checkpoint(
            &ledger,
            &p,
            1,
            &[&fresh],
            cp.timestamp + 1,
            &mut SequenceEntropy(80),
        )
        .unwrap();
    assert_eq!(
        next.windows
            .iter()
            .find(|w| w.header == old.header.id().unwrap())
            .unwrap()
            .unavailable,
        1
    );
    assert!(next.delta.is_empty());
    assert_eq!(old.header.expires_height, 676);
    assert_eq!(fresh.offer().header.expires_height, 776);
    let (new, _) = activate(&owner, &mut ledger, &marker, &p, &rig.owners[1], fresh);
    owner
        .retire(&mut ledger, &marker, old.header.id().unwrap())
        .unwrap();
    let retired = owner
        .next_checkpoint(
            &ledger,
            &p,
            1,
            &[],
            cp.timestamp + 10,
            &mut SequenceEntropy(90),
        )
        .unwrap();
    assert!(!retired
        .windows
        .iter()
        .any(|w| w.header == old.header.id().unwrap()));
    let event = original(&p, &retired, &rig.owners[1]);
    ledger.prepare_tally_checkpoint(&event).unwrap();
    ledger
        .record_tally_confirmation((p.id().unwrap(), p.roster[1].0), event.id())
        .unwrap();
    assert_eq!(
        owner.cleanup_retired(&mut ledger, &marker, &p, 1).unwrap(),
        1
    );
    ledger.checkpoint_journal_for_test().unwrap();
    drop(ledger);
    drop(owner);
    let ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    let owner = Owner::new(&mut SequenceEntropy(100)).unwrap();
    assert!(owner
        .advertisable(
            &ledger,
            &marker,
            old.header.id().unwrap(),
            &p,
            &chain_view(200, &[100, 200])
        )
        .unwrap()
        .is_none());
    assert_eq!(
        owner
            .advertisable(
                &ledger,
                &marker,
                new.header.id().unwrap(),
                &p,
                &chain_view(200, &[100, 200])
            )
            .unwrap(),
        Some(new)
    );
}

#[test]
fn tally_supply_limits_precede_another_host_allocation_and_generated_records_fit() {
    let rig = fixture(Scheme::Musig2, 2, 2, 0, 1);
    let p = policy(&rig);
    let source = factory(&rig, 1);
    let supplier = Supplier {
        policy: &p,
        owner: 1,
        seal: &rig.owners[1],
        preprocessor: &source,
    };
    let root = Root::new();
    let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    let marker = MemoryMarker::default();
    let owner = Owner::new(&mut SequenceEntropy(1)).unwrap();
    let mut created = Vec::new();
    for i in 0..4 {
        created.push(
            owner
                .create(
                    &mut ledger,
                    &marker,
                    &supplier,
                    facts(32, 100),
                    &mut SequenceEntropy(10 + i * 10),
                )
                .unwrap(),
        );
    }
    let generation = ledger.nonce_windows().unwrap().last_generation;
    assert!(owner
        .create(
            &mut ledger,
            &marker,
            &supplier,
            facts(32, 100),
            &mut SequenceEntropy(60)
        )
        .is_err());
    assert_eq!(ledger.nonce_windows().unwrap().last_generation, generation);
    let c = &created[0];
    let record = Journal::TallySupply(crate::store::tally_supply::Record::Generated {
        offer: c.offer().encode().unwrap(),
        allocation: c.allocation(),
        runtime: c.runtime(),
    });
    let bytes = record.encode().unwrap();
    assert!(bytes.len() <= crate::store::log::MAX_PAYLOAD_BYTES);
    assert_eq!(Journal::decode(&bytes), Some(record));
    let refs = created.iter().collect::<Vec<_>>();
    let cp = owner
        .next_checkpoint(
            &ledger,
            &p,
            1,
            &refs,
            1_700_000_000,
            &mut SequenceEntropy(90),
        )
        .unwrap();
    assert_eq!(cp.windows.len(), 4);
    owner.close();
    assert!(owner
        .next_checkpoint(
            &ledger,
            &p,
            1,
            &refs,
            1_700_000_001,
            &mut SequenceEntropy(91)
        )
        .is_err());
}

#[test]
fn tally_exhausted_supply_does_not_permanently_fill_the_proposer_quota() {
    let rig = fixture(Scheme::Musig2, 2, 2, 0, 1);
    let p = policy(&rig);
    let source = factory(&rig, 1);
    let supplier = Supplier {
        policy: &p,
        owner: 1,
        seal: &rig.owners[1],
        preprocessor: &source,
    };
    let root = Root::new();
    let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    let marker = MemoryMarker::default();
    let owner = Owner::new(&mut SequenceEntropy(1)).unwrap();
    let mut offers = Vec::new();
    for i in 0..4 {
        let c = owner
            .create(
                &mut ledger,
                &marker,
                &supplier,
                facts(1, 100),
                &mut SequenceEntropy(10 + i * 10),
            )
            .unwrap();
        let allocation = c.allocation();
        let (offer, _) = activate(&owner, &mut ledger, &marker, &p, &rig.owners[1], c);
        offers.push((allocation, offer));
    }
    for (allocation, offer) in &offers {
        crate::table::nonce_windows::claim(
            &mut ledger,
            &marker,
            *allocation,
            &crate::store::tally_supply::scope(&offer.header),
            crate::store::nonce_windows::Claim {
                mask: 1,
                owner: [41; 32],
                transcript: [42; 32],
            },
        )
        .unwrap();
    }
    let fresh = owner
        .create(
            &mut ledger,
            &marker,
            &supplier,
            facts(4, 200),
            &mut SequenceEntropy(60),
        )
        .unwrap();
    assert!(offers
        .iter()
        .all(|(_, o)| ledger.tally_supply().unwrap().windows[&o.header.id().unwrap()].retired));
    let next = owner
        .next_checkpoint(
            &ledger,
            &p,
            1,
            &[&fresh],
            1_700_000_010,
            &mut SequenceEntropy(90),
        )
        .unwrap();
    assert_eq!(next.windows.len(), 1);
}

#[cfg(any(test, feature = "test-support"))]
#[test]
fn tally_supply_crash_child() {
    let Ok(path) = std::env::var("TALLY_SUPPLY_CHILD_ROOT") else {
        return;
    };
    let root = std::path::Path::new(&path);
    let rig = fixture(Scheme::Musig2, 2, 2, 0, 1);
    let p = policy(&rig);
    let source = factory(&rig, 1);
    let supplier = Supplier {
        policy: &p,
        owner: 1,
        seal: &rig.owners[1],
        preprocessor: &source,
    };
    let mut ledger = Ledger::open(&StoreLayout::beside(root, "member"), &mut OsEntropy).unwrap();
    let marker = crate::table::nonce_marker::TestFileMarker::new(root.join("host"));
    let owner = Owner::new(&mut SequenceEntropy(1)).unwrap();
    owner
        .create(
            &mut ledger,
            &marker,
            &supplier,
            facts(4, 100),
            &mut SequenceEntropy(10),
        )
        .unwrap();
    panic!("requested cut was not reached");
}

#[cfg(any(test, feature = "test-support"))]
#[test]
fn tally_supply_process_death_never_reuses_an_allocation_or_reactivates_a_pending_offer() {
    use crate::table::cut::Cut;
    use std::{
        os::unix::process::ExitStatusExt,
        process::{Command, Stdio},
    };
    for cut in [Cut::FixedWindowGenerationSpent, Cut::TallySupplyGenerated] {
        let root = Root::new();
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "motion::signing_context::tests::tally_supply_tests::tally_supply_crash_child",
                "--nocapture",
            ])
            .env("TALLY_SUPPLY_CHILD_ROOT", &root.0)
            .env(Cut::VARIABLE, cut.name())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert_eq!(
            status.signal(),
            Some(if cut == Cut::TallySupplyGenerated {
                9
            } else {
                6
            })
        );
        let rig = fixture(Scheme::Musig2, 2, 2, 0, 1);
        let p = policy(&rig);
        let source = factory(&rig, 1);
        let supplier = Supplier {
            policy: &p,
            owner: 1,
            seal: &rig.owners[1],
            preprocessor: &source,
        };
        let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
        let old = ledger
            .tally_supply()
            .unwrap()
            .windows
            .values()
            .next()
            .map(|w| w.decoded().unwrap());
        let marker = crate::table::nonce_marker::TestFileMarker::new(root.0.join("host"));
        let owner = Owner::new(&mut SequenceEntropy(50)).unwrap();
        let fresh = owner
            .create(
                &mut ledger,
                &marker,
                &supplier,
                facts(4, 100),
                &mut SequenceEntropy(60),
            )
            .unwrap();
        assert!(fresh.offer().header.generation >= 2);
        if let Some(old) = old {
            assert_ne!(fresh.offer().pairs, old.pairs);
            assert!(ledger.tally_supply().unwrap().windows[&old.header.id().unwrap()].retired);
        }
    }
}

#[test]
fn tally_import_replacement_omits_remote_windows_without_local_material() {
    let rig = fixture(Scheme::Musig2, 2, 2, 0, 1);
    let p = policy(&rig);
    let source = factory(&rig, 1);
    let supplier = Supplier {
        policy: &p,
        owner: 1,
        seal: &rig.owners[1],
        preprocessor: &source,
    };
    let old_root = Root::new();
    let mut old_ledger = Ledger::open(&old_root.layout(), &mut OsEntropy).unwrap();
    let marker = MemoryMarker::default();
    let old_owner = Owner::new(&mut SequenceEntropy(1)).unwrap();
    let creation = old_owner
        .create(
            &mut old_ledger,
            &marker,
            &supplier,
            facts(4, 100),
            &mut SequenceEntropy(10),
        )
        .unwrap();
    let (old_offer, old_cp) = activate(
        &old_owner,
        &mut old_ledger,
        &marker,
        &p,
        &rig.owners[1],
        creation,
    );
    drop(old_owner);
    drop(old_ledger);
    let root = Root::new();
    let mut imported = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    let owner = Owner::new(&mut SequenceEntropy(50)).unwrap();
    owner
        .reconcile(
            &mut imported,
            &marker,
            &p,
            1,
            &original(&p, &old_cp, &rig.owners[1]),
        )
        .unwrap();
    let fresh = owner
        .create(
            &mut imported,
            &marker,
            &supplier,
            facts(4, 200),
            &mut SequenceEntropy(70),
        )
        .unwrap();
    assert_ne!(old_offer.header.domain, fresh.offer().header.domain);
    let next = owner
        .next_checkpoint(
            &imported,
            &p,
            1,
            &[&fresh],
            old_cp.timestamp + 1,
            &mut SequenceEntropy(90),
        )
        .unwrap();
    assert_eq!(next.windows.len(), 1);
    assert_eq!(next.windows[0].header, fresh.offer().header.id().unwrap());
    assert!(!next
        .windows
        .iter()
        .any(|w| w.header == old_offer.header.id().unwrap()));
}

#[test]
fn tally_refill_planner_counts_pending_and_newer_supply_without_evicting_live_old_windows() {
    let rig = fixture(Scheme::Musig2, 2, 2, 0, 1);
    let p = policy(&rig);
    let source = factory(&rig, 1);
    let supplier = Supplier {
        policy: &p,
        owner: 1,
        seal: &rig.owners[1],
        preprocessor: &source,
    };
    let root = Root::new();
    let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    let marker = MemoryMarker::default();
    let owner = Owner::new(&mut SequenceEntropy(1)).unwrap();
    for i in 0..3 {
        let c = owner
            .create(
                &mut ledger,
                &marker,
                &supplier,
                facts(32, 100),
                &mut SequenceEntropy(10 + i * 10),
            )
            .unwrap();
        activate(&owner, &mut ledger, &marker, &p, &rig.owners[1], c);
    }
    assert!(owner
        .maintenance(&ledger, &marker, &supplier, &chain_view(531, &[100]))
        .unwrap()
        .refill
        .is_empty());
    let plan = owner
        .maintenance(&ledger, &marker, &supplier, &chain_view(532, &[100]))
        .unwrap();
    assert!(plan.retire.is_empty());
    assert_eq!(plan.refill[0].proposer, 0);
    assert_eq!(plan.refill[0].pairs, 32);
    assert!(plan.refill[0].blocked_by_window_limit);
    let fresh = owner
        .create(
            &mut ledger,
            &marker,
            &supplier,
            facts(32, 532),
            &mut SequenceEntropy(50),
        )
        .unwrap();
    for _ in 0..3 {
        let plan = owner
            .maintenance(&ledger, &marker, &supplier, &chain_view(532, &[100, 532]))
            .unwrap();
        assert!(plan.retire.is_empty());
        assert_eq!(plan.refill[0].pairs, 0);
        assert!(plan.refill[0].blocked_by_window_limit);
    }
    activate(&owner, &mut ledger, &marker, &p, &rig.owners[1], fresh);
    let expired = owner
        .maintenance(&ledger, &marker, &supplier, &chain_view(676, &[100, 532]))
        .unwrap();
    assert_eq!(expired.retire.len(), 3);
    assert_eq!(expired.refill[0].pairs, 64);
    assert!(!expired.refill[0].blocked_by_window_limit);
}

#[test]
fn tally_dropping_an_unfinished_creation_does_not_strand_refill_capacity() {
    let rig = fixture(Scheme::Musig2, 2, 2, 0, 1);
    let p = policy(&rig);
    let source = factory(&rig, 1);
    let supplier = Supplier {
        policy: &p,
        owner: 1,
        seal: &rig.owners[1],
        preprocessor: &source,
    };
    let root = Root::new();
    let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    let marker = MemoryMarker::default();
    let owner = Owner::new(&mut SequenceEntropy(1)).unwrap();
    let created = owner
        .create(
            &mut ledger,
            &marker,
            &supplier,
            facts(32, 100),
            &mut SequenceEntropy(10),
        )
        .unwrap();
    let old = created.offer().header.id().unwrap();
    drop(created);
    let plan = owner
        .maintenance(&ledger, &marker, &supplier, &chain_view(100, &[100]))
        .unwrap();
    assert_eq!(plan.retire, vec![old]);
    assert_eq!(plan.refill[0].pairs, 96);
    let next = owner
        .create(
            &mut ledger,
            &marker,
            &supplier,
            facts(32, 100),
            &mut SequenceEntropy(30),
        )
        .unwrap();
    assert_ne!(next.offer().header.id().unwrap(), old);
    assert!(ledger.tally_supply().unwrap().windows[&old].retired);
}

struct NoticeFixture {
    root: Root,
    rig: Rig,
    policy: Policy,
    ledger: Ledger,
    marker: MemoryMarker,
    owner: Owner,
    offer: TallyOffer,
}
impl NoticeFixture {
    fn new() -> Self {
        let rig = fixture(Scheme::Musig2, 2, 2, 0, 1);
        let policy = policy(&rig);
        let source = factory(&rig, 1);
        let supplier = Supplier {
            policy: &policy,
            owner: 1,
            seal: &rig.owners[1],
            preprocessor: &source,
        };
        let root = Root::new();
        let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
        let marker = MemoryMarker::default();
        let owner = Owner::new(&mut SequenceEntropy(1)).unwrap();
        let c = owner
            .create(
                &mut ledger,
                &marker,
                &supplier,
                facts(4, 100),
                &mut SequenceEntropy(10),
            )
            .unwrap();
        let (offer, _) = activate(&owner, &mut ledger, &marker, &policy, &rig.owners[1], c);
        Self {
            root,
            rig,
            policy,
            ledger,
            marker,
            owner,
            offer,
        }
    }
    fn retire(&mut self) {
        let id = self.offer.header.id().unwrap();
        self.owner
            .retire(&mut self.ledger, &self.marker, id)
            .unwrap();
        assert!(self.ledger.tally_supply().unwrap().notices.is_empty());
        let cp = self
            .owner
            .next_checkpoint(
                &self.ledger,
                &self.policy,
                1,
                &[],
                1_700_000_010,
                &mut SequenceEntropy(60),
            )
            .unwrap();
        let event = original(&self.policy, &cp, &self.rig.owners[1]);
        self.ledger.prepare_tally_checkpoint(&event).unwrap();
        assert!(self.ledger.tally_supply().unwrap().notices.is_empty());
        self.ledger
            .record_tally_confirmation(
                (self.policy.id().unwrap(), self.policy.roster[1].0),
                event.id(),
            )
            .unwrap();
        assert!(self
            .ledger
            .tally_supply()
            .unwrap()
            .notices
            .contains_key(&id));
    }
    fn queue(&mut self) -> Vec<[u8; 32]> {
        let id = self.offer.header.id().unwrap();
        let n = self.ledger.tally_supply().unwrap().notices[&id].clone();
        let stream = StreamKey::derive(Plane::Table, &[24; 32], &self.policy.wallet).unwrap();
        let publisher = MessageSigner(scalar(2001));
        let wraps = [&n.activation, &n.retirement]
            .iter()
            .map(|head| {
                let original = tally::open_original(
                    &self.ledger.tally_checkpoint_event(head).unwrap(),
                    &stream,
                    &self.policy,
                    1,
                    publisher.public(),
                    event::Window {
                        table_created: 1,
                        backdate_margin: 0,
                        now: 1_700_000_020,
                    },
                )
                .unwrap();
                crate::envelope::build::wrap_retained_seal(
                    &stream,
                    &publisher,
                    &self.policy.wallet,
                    original.seal(),
                    1_700_000_020,
                    &mut OsEntropy,
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
        self.ledger
            .enqueue_tally_notice(
                id,
                &wraps
                    .iter()
                    .map(|m| crate::store::orderings::OutboxRow {
                        event_id: &m.id,
                        event_json: &m.event,
                        relay_list_hash: &[77; 32],
                        created_at: 1_700_000_020,
                        size_class: m.event.len() as u32,
                    })
                    .collect::<Vec<_>>(),
            )
            .unwrap()
            .into_iter()
            .map(|(id, _)| id)
            .collect()
    }
    fn ack(&mut self, masks: &[([u8; 32], u8)], published: &[[u8; 32]]) {
        self.ledger
            .commit_inbound(crate::store::orderings::CommitBatch {
                acknowledged: masks,
                published,
                ..Default::default()
            })
            .unwrap();
    }
    fn reopen(&mut self) {
        let spare =
            Ledger::open(&StoreLayout::beside(&self.root.0, "spare"), &mut OsEntropy).unwrap();
        drop(std::mem::replace(&mut self.ledger, spare));
        self.ledger = Ledger::open(&self.root.layout(), &mut OsEntropy).unwrap();
    }
}
#[test]
fn tally_notice_retains_proofs_after_cleanup_and_sql_loss_and_requires_all_receipts() {
    let mut f = NoticeFixture::new();
    let id = f.offer.header.id().unwrap();
    f.retire();
    assert_eq!(
        f.owner
            .cleanup_retired(&mut f.ledger, &f.marker, &f.policy, 1)
            .unwrap(),
        1
    );
    assert!(f.ledger.tally_supply().unwrap().windows.is_empty());
    let before = f.ledger.tally_supply().unwrap().notices[&id].clone();
    f.ledger.checkpoint_journal_for_test().unwrap();
    f.reopen();
    assert_eq!(f.ledger.tally_supply().unwrap().notices[&id], before);
    assert!(f.ledger.tally_checkpoint_event(&before.activation).is_ok());
    assert!(f.ledger.tally_checkpoint_event(&before.retirement).is_ok());
    let first = f.queue();
    assert_eq!(first.len(), 2);
    for row in f.ledger.owed().unwrap() {
        let event: serde_json::Value = serde_json::from_slice(&row.event_json).unwrap();
        assert!(
            event["tags"]
                .as_array()
                .unwrap()
                .iter()
                .all(|tag| tag[0] != "c"),
            "ordinary notice must not replay a tagged authoritative checkpoint"
        );
    }
    assert!(
        f.ledger.negotiation_pending().unwrap().is_empty(),
        "retirement is table work, not formation work"
    );
    assert!(
        f.queue().is_empty(),
        "repeated turns reuse exact outbox events"
    );
    f.ledger.connection().execute_batch("DELETE FROM outbox WHERE event_id IN(SELECT event FROM tally_notice_events); DELETE FROM tally_notice_items; DELETE FROM tally_notice_events;").unwrap();
    f.reopen();
    assert!(!f.ledger.tally_notice_accepted(id, [77; 32]).unwrap());
    let events = f.queue();
    assert_eq!(events.len(), 2);
    f.ack(&[([99; 32], 3)], &[[99; 32]]);
    assert!(!f.ledger.tally_notice_accepted(id, [77; 32]).unwrap());
    f.ack(&[(events[0], 1), (events[1], 1)], &[]);
    assert!(!f.ledger.tally_notice_accepted(id, [77; 32]).unwrap());
    f.ack(&[], &[events[0]]);
    assert!(!f.ledger.tally_notice_accepted(id, [77; 32]).unwrap());
    f.ack(&[], &[events[1]]);
    assert!(f.ledger.tally_notice_accepted(id, [77; 32]).unwrap());
    f.ledger.finish_tally_notice(id, [77; 32]).unwrap();
    f.reopen();
    assert!(f.ledger.tally_supply().unwrap().notices.is_empty());
    assert!(f.ledger.owed().unwrap().is_empty());
    assert_eq!(
        f.ledger
            .connection()
            .query_row::<usize, _, _>("SELECT COUNT(*) FROM tally_notice_events", [], |r| r.get(0))
            .unwrap(),
        0
    );
}
#[test]
fn tally_notice_reservation_survives_snapshot_and_blocks_unrelated_journal_growth() {
    let mut f = NoticeFixture::new();
    let before = f.ledger.fixed_test_journal().tally_notice_reserved();
    assert_eq!(before, crate::store::tally_supply::NOTICE_JOURNAL);
    f.retire();
    f.ledger.checkpoint_journal_for_test().unwrap();
    f.reopen();
    assert_eq!(
        f.ledger.fixed_test_journal().tally_notice_reserved(),
        before
    );
    assert!(f
        .ledger
        .tally_supply()
        .unwrap()
        .notices
        .values()
        .all(|n| n.valid(f.offer.header.id().unwrap())));
    let notice = f
        .ledger
        .tally_supply()
        .unwrap()
        .notices
        .values()
        .next()
        .unwrap()
        .clone();
    let mut bad = notice.clone();
    std::mem::swap(&mut bad.activation, &mut bad.retirement);
    assert!(!bad.valid(f.offer.header.id().unwrap()));
    assert!(!notice.valid([42; 32]));
    f.ledger.fixed_test_fill_journal_capacity();
    let source = factory(&f.rig, 1);
    let supplier = Supplier {
        policy: &f.policy,
        owner: 1,
        seal: &f.rig.owners[1],
        preprocessor: &source,
    };
    assert!(f
        .owner
        .create(
            &mut f.ledger,
            &f.marker,
            &supplier,
            facts(4, 200),
            &mut SequenceEntropy(100)
        )
        .is_err());
    assert!(f
        .ledger
        .tally_supply()
        .unwrap()
        .notices
        .contains_key(&f.offer.header.id().unwrap()));
}

#[cfg(any(test, feature = "test-support"))]
#[test]
fn tally_notice_async_crash_child() {
    let Ok(info) = std::env::var("TALLY_NOTICE_INFO") else {
        return;
    };
    let mut f = NoticeFixture::new();
    std::fs::write(&info, f.root.0.to_str().unwrap()).unwrap();
    std::fs::File::open(&info).unwrap().sync_all().unwrap();
    std::env::set_var(
        crate::table::cut::Cut::VARIABLE,
        std::env::var("TALLY_NOTICE_CUT").unwrap(),
    );
    f.retire();
    f.owner
        .cleanup_retired(&mut f.ledger, &f.marker, &f.policy, 1)
        .unwrap();
    let events = f.queue();
    f.ack(&[], &events);
    async_notices::finish(&mut f.ledger, f.offer.header.id().unwrap());
    panic!("notice crash cut not reached");
}
#[cfg(any(test, feature = "test-support"))]
#[test]
fn tally_notice_async_process_death_keeps_confirmation_queue_and_receipt_boundaries() {
    use crate::table::cut::Cut;
    use std::{
        os::unix::process::ExitStatusExt,
        process::{Command, Stdio},
    };
    for cut in [
        Cut::TallyCheckpointConfirmed,
        Cut::TallyNoticeQueued,
        Cut::TallyNoticeAccepted,
        Cut::TallyNoticeSqlRemoved,
        Cut::TallyNoticeProofsRemoved,
    ] {
        let info = std::env::temp_dir().join(format!(
            "tally-notice-info-{}-{}",
            std::process::id(),
            cut.name()
        ));
        let result = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "motion::signing_context::tests::tally_supply_tests::tally_notice_async_crash_child",
                "--nocapture",
            ])
            .env("TALLY_NOTICE_INFO", &info)
            .env("TALLY_NOTICE_CUT", cut.name())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert_eq!(result.signal(), Some(9), "{cut:?}");
        let root = Root(PathBuf::from(std::fs::read_to_string(&info).unwrap()));
        let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
        let supply = ledger.tally_supply().unwrap();
        assert!(supply.windows.values().all(|w| w.retired));
        if matches!(
            cut,
            Cut::TallyNoticeAccepted | Cut::TallyNoticeSqlRemoved | Cut::TallyNoticeProofsRemoved
        ) {
            assert!(supply.notices.is_empty());
            ledger.cleanup_tally_notices().unwrap();
            assert!(ledger.owed().unwrap().is_empty());
        } else {
            assert_eq!(supply.notices.len(), 1);
            let (id, n) = supply.notices.first_key_value().unwrap();
            assert!(n.valid(*id));
            assert!(ledger.tally_checkpoint_event(&n.activation).is_ok());
            assert!(ledger.tally_checkpoint_event(&n.retirement).is_ok());
            assert!(!ledger.tally_notice_accepted(*id, [77; 32]).unwrap());
            assert_eq!(
                ledger.owed().unwrap().len(),
                if cut == Cut::TallyNoticeQueued { 2 } else { 0 }
            );
        }
        std::fs::remove_file(info).unwrap();
    }
}

#[test]
fn tally_notice_async_shared_checkpoint_pair_is_retained_until_the_last_obligation_finishes() {
    let rig = fixture(Scheme::Musig2, 2, 2, 0, 1);
    let policy = policy(&rig);
    let root = Root::new();
    let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    let marker = MemoryMarker::default();
    let owner = Owner::new(&mut SequenceEntropy(1)).unwrap();
    let source = factory(&rig, 1);
    let supplier = Supplier {
        policy: &policy,
        owner: 1,
        seal: &rig.owners[1],
        preprocessor: &source,
    };
    let a = owner
        .create(
            &mut ledger,
            &marker,
            &supplier,
            facts(4, 100),
            &mut SequenceEntropy(10),
        )
        .unwrap();
    let b = owner
        .create(
            &mut ledger,
            &marker,
            &supplier,
            facts(4, 100),
            &mut SequenceEntropy(20),
        )
        .unwrap();
    let cp = owner
        .next_checkpoint(
            &ledger,
            &policy,
            1,
            &[&a, &b],
            1_700_000_000,
            &mut SequenceEntropy(30),
        )
        .unwrap();
    let event = original(&policy, &cp, &rig.owners[1]);
    ledger.prepare_tally_checkpoint(&event).unwrap();
    ledger
        .record_tally_confirmation((policy.id().unwrap(), policy.roster[1].0), event.id())
        .unwrap();
    let a = owner.activate(&mut ledger, &marker, a, event.id()).unwrap();
    let b = owner.activate(&mut ledger, &marker, b, event.id()).unwrap();
    let a_id = a.header.id().unwrap();
    let b_id = b.header.id().unwrap();
    owner.retire(&mut ledger, &marker, a_id).unwrap();
    owner.retire(&mut ledger, &marker, b_id).unwrap();
    let cp = owner
        .next_checkpoint(
            &ledger,
            &policy,
            1,
            &[],
            1_700_000_010,
            &mut SequenceEntropy(40),
        )
        .unwrap();
    let event = original(&policy, &cp, &rig.owners[1]);
    ledger.prepare_tally_checkpoint(&event).unwrap();
    ledger
        .record_tally_confirmation((policy.id().unwrap(), policy.roster[1].0), event.id())
        .unwrap();
    while owner
        .cleanup_retired(&mut ledger, &marker, &policy, 1)
        .unwrap()
        > 0
    {}
    assert_eq!(ledger.tally_supply().unwrap().notices.len(), 2);
    let shared = ledger.tally_supply().unwrap().notices[&a_id]
        .activation
        .clone();
    let mut f = NoticeFixture {
        root,
        rig,
        policy,
        ledger,
        marker,
        owner,
        offer: a,
    };
    let events = f.queue();
    assert_eq!(events.len(), 2);
    f.offer = b;
    assert!(f.queue().is_empty());
    assert_eq!(
        f.ledger.owed().unwrap().len(),
        2,
        "two windows share the same original proof pair"
    );
    f.ack(&[], &events);
    async_notices::finish(&mut f.ledger, a_id);
    assert!(f.ledger.tally_checkpoint_event(&shared).is_ok());
    assert!(f.ledger.tally_notice_accepted(b_id, [77; 32]).unwrap());
    async_notices::finish(&mut f.ledger, b_id);
    assert!(f.ledger.tally_checkpoint_event(&shared).is_err());
    assert!(f.ledger.tally_supply().unwrap().notices.is_empty());
}

#[path = "tally_notice_queue_tests.rs"]
mod notice_queue;
