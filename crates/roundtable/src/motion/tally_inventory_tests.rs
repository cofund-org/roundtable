use super::tally_supply_tests::{chain_view, policy, MessageSigner, SequenceEntropy};
use super::*;
use crate::socket::seams::StreamSigner;
use crate::{
    crypto::stream::{Plane, StreamKey},
    envelope::tally,
    motion::{
        tally_checkpoint::{Checkpoint, Delta, Window},
        tally_nonce::{Header, Offer as TallyOffer},
        tally_policy::Policy,
    },
    store::{
        nonce_domain,
        orderings::{tally_inventory_store::Intake, Ledger},
    },
    table::{member::OsEntropy, seams::StoreLayout},
};

struct InventoryFixture {
    rig: Rig,
    policy: Policy,
    stream: StreamKey,
    ledger: Ledger,
    layout: StoreLayout,
}
impl InventoryFixture {
    fn new() -> Self {
        Self::profile(Scheme::Musig2)
    }
    fn profile(scheme: Scheme) -> Self {
        let (rig, _, layout, ledger, _) = durable_rig_shape(
            scheme,
            "tally-inventory",
            false,
            3,
            if scheme == Scheme::Musig2 { 3 } else { 2 },
            1,
        );
        let policy = policy(&rig);
        let stream = StreamKey::derive(Plane::Table, &[24; 32], &policy.wallet).unwrap();
        Self {
            rig,
            policy,
            stream,
            ledger,
            layout,
        }
    }
    fn offer(&self, owner: u8, generation: u64, count: u8) -> TallyOffer {
        let domain = nonce_domain::Secret::fresh(&mut FixedEntropy(owner + 70)).unwrap();
        factory(&self.rig, owner)
            .tally_offer(
                Header {
                    scheme: self.rig.context.profile.scheme,
                    owner,
                    proposer: 0,
                    count,
                    network: self.policy.network,
                    wallet: self.policy.wallet,
                    configuration: self.policy.configuration,
                    owner_seal: self.policy.roster[owner as usize].0,
                    publisher: self.policy.roster[owner as usize].1,
                    history: self.policy.history,
                    domain: domain.id(),
                    policy: self.policy.id().unwrap(),
                    salt: [generation as u8 + 1; 32],
                    generation,
                    anchor: 1_700_000_000,
                    created_height: 100,
                    created_block: [23; 32],
                    expires_height: 676,
                },
                &self.policy,
                &domain,
            )
            .unwrap()
    }
    fn checkpoint(
        &self,
        owner: u8,
        offers: &[(TallyOffer, u32)],
        prior: Option<&Checkpoint>,
        delta: Vec<Delta>,
    ) -> Checkpoint {
        let sequence = prior.map_or(1, |p| p.sequence + 1);
        let mut windows = offers
            .iter()
            .map(|(o, unavailable)| Window {
                header: o.header.id().unwrap(),
                count: o.header.count,
                unavailable: *unavailable,
            })
            .collect::<Vec<_>>();
        windows.sort_by_key(|w| w.header);
        Checkpoint {
            network: self.policy.network,
            wallet: self.policy.wallet,
            configuration: self.policy.configuration,
            policy: self.policy.id().unwrap(),
            owner: self.policy.roster[owner as usize].0,
            sequence,
            timestamp: 1_700_000_000 + sequence as u32,
            previous: prior.map_or([0; 32], |p| p.digest().unwrap()),
            runtime: [7; 32],
            attempt: [sequence as u8; 32],
            context: if delta.is_empty() { [0; 32] } else { [8; 32] },
            plan: if delta.is_empty() { [0; 32] } else { [9; 32] },
            windows,
            delta,
        }
    }
    fn original(&self, owner: u8, c: &Checkpoint) -> tally::Original {
        let publisher = MessageSigner(scalar(2000 + owner as u32));
        let e = tally::build_original(
            &self.stream,
            &self.policy,
            owner,
            &MessageSigner(self.rig.owners[owner as usize]),
            &publisher,
            c,
            &mut SequenceEntropy(210),
        )
        .unwrap();
        tally::open_original(
            &e.event,
            &self.stream,
            &self.policy,
            owner,
            publisher.public(),
            crate::socket::event::Window {
                table_created: 1,
                backdate_margin: 0,
                now: u64::from(c.timestamp),
            },
        )
        .unwrap()
    }
    fn save_offer(&mut self, o: &TallyOffer) -> Intake {
        self.ledger
            .tally_peer_offer(&self.policy, &self.stream, 0, &o.encode().unwrap())
            .unwrap()
    }
    fn save_head(&mut self, owner: u8, c: &Checkpoint) -> Intake {
        let o = self.original(owner, c);
        self.ledger
            .tally_peer_original(&self.policy, &self.stream, 0, &o)
            .unwrap()
    }
}
#[test]
fn tally_inventory_maximum_roster_reuses_current_authenticated_rows() {
    let (rig, _, layout, ledger, _) =
        durable_rig_shape(Scheme::Musig2, "tally-inventory-roster", false, 20, 20, 1);
    let policy = policy(&rig);
    let stream = StreamKey::derive(Plane::Table, &[24; 32], &policy.wallet).unwrap();
    let mut f = InventoryFixture {
        rig,
        policy,
        stream,
        ledger,
        layout,
    };
    let capture = private_entry_observer::Capture::start();
    for owner in 1..20 {
        let offer = f.offer(owner, 1, 4);
        assert_eq!(f.save_offer(&offer), Intake::Added);
        let head = f.checkpoint(owner, &[(offer, 0)], None, vec![]);
        assert_eq!(f.save_head(owner, &head), Intake::Added);
    }
    // Exercise the actual ledger path: every call rereads SQL before looking up
    // decoding. One whole maximum roster must fit without cyclical eviction.
    assert_eq!(
        f.ledger
            .tally_peer_creation_heights(&f.policy, &f.stream, 0)
            .unwrap(),
        [100]
    );
    let before = crate::motion::tally_inventory::test_decodes();
    for _ in 0..3 {
        assert_eq!(
            f.ledger
                .tally_peer_creation_heights(&f.policy, &f.stream, 0)
                .unwrap(),
            [100]
        );
        let peers = f
            .ledger
            .tally_peer_candidates(&f.policy, &f.stream, 0, &chain_view(100, &[100]))
            .unwrap();
        assert_eq!(peers.len(), 19);
        assert_eq!(
            peers
                .iter()
                .map(|(owner, _, mask)| (*owner, *mask))
                .collect::<Vec<_>>(),
            (1..20).map(|owner| (owner, 15)).collect::<Vec<_>>()
        );
    }
    let after = crate::motion::tally_inventory::test_decodes();
    assert!(capture.entries().is_empty());
    assert!(f.ledger.fixed_test_journal().fixed_acts.acts.is_empty());
    drop(f.ledger);
    std::fs::remove_dir_all(f.layout.database.parent().unwrap()).unwrap();
    assert_eq!(
        after, before,
        "unchanged current rows for all 19 peers must reuse authentication"
    );
}

#[test]
fn tally_inventory_creation_scan_requires_current_rows_and_scope() {
    for scheme in [Scheme::Musig2, Scheme::Frost] {
        let mut f = InventoryFixture::profile(scheme);
        let offer = f.offer(1, 1, 4);
        assert_eq!(f.save_offer(&offer), Intake::Added);
        let head = f.checkpoint(1, &[(offer, 0)], None, vec![]);
        assert_eq!(f.save_head(1, &head), Intake::Added);
        let capture = private_entry_observer::Capture::start();
        let heights = || {
            f.ledger
                .tally_peer_creation_heights(&f.policy, &f.stream, 0)
        };
        assert_eq!(heights().unwrap(), [100]);
        let (id, body): (Vec<u8>, Vec<u8>) = f
            .ledger
            .connection()
            .query_row(
                "SELECT id,body FROM tally_peer_inventory WHERE owner=1 AND proposer=0",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        let wrong_stream = StreamKey::derive(Plane::Table, &[25; 32], &f.policy.wallet).unwrap();
        assert!(f
            .ledger
            .tally_peer_creation_heights(&f.policy, &wrong_stream, 0)
            .is_err());
        let mut different = f.policy.clone();
        different.timeout_ms += 1;
        assert!(f
            .ledger
            .tally_peer_creation_heights(&different, &f.stream, 0)
            .unwrap()
            .is_empty());
        different.configuration[0] ^= 1;
        assert!(f
            .ledger
            .tally_peer_creation_heights(&different, &f.stream, 0)
            .is_err());
        assert!(f
            .ledger
            .tally_peer_creation_heights(&f.policy, &f.stream, 20)
            .is_err());
        f.ledger
            .connection()
            .execute(
                "UPDATE tally_peer_inventory SET body=x'00' WHERE id=?1",
                [id.as_slice()],
            )
            .unwrap();
        assert!(
            heights().is_err(),
            "an earlier scan cannot hide changed bytes"
        );
        f.ledger
            .connection()
            .execute(
                "DELETE FROM tally_peer_inventory WHERE id=?1",
                [id.as_slice()],
            )
            .unwrap();
        assert!(
            heights().unwrap().is_empty(),
            "an earlier scan cannot replace a missing row"
        );
        f.ledger.connection().execute(
            "INSERT INTO tally_peer_inventory(id,policy,owner,proposer,body) VALUES(?1,?2,1,0,?3)",
            rusqlite::params![id, f.policy.id().unwrap().as_slice(), body],
        ).unwrap();
        assert_eq!(heights().unwrap(), [100]);
        assert!(capture.entries().is_empty());
    }
}

#[test]
fn tally_inventory_masks_are_advisory_and_only_current_delta_has_attribution() {
    let mut f = InventoryFixture::new();
    let a = f.offer(1, 1, 4);
    let b = f.offer(2, 1, 4);
    f.save_offer(&a);
    f.save_offer(&b);
    assert!(f
        .ledger
        .tally_peer_candidates(&f.policy, &f.stream, 0, &chain_view(100, &[100]))
        .unwrap()
        .is_empty());
    let head = f.checkpoint(
        1,
        &[(a.clone(), 3)],
        None,
        vec![Delta {
            header: a.header.id().unwrap(),
            mask: 1,
        }],
    );
    assert_eq!(f.save_head(1, &head), Intake::Added);
    let other = f.checkpoint(2, &[(b.clone(), 0)], None, vec![]);
    f.save_head(2, &other);
    let held = f
        .ledger
        .tally_peer_candidates(&f.policy, &f.stream, 0, &chain_view(100, &[100]))
        .unwrap();
    assert_eq!(
        held.iter().map(|(s, _, m)| (*s, *m)).collect::<Vec<_>>(),
        vec![(1, 12), (2, 15)]
    );
    let reservations = f
        .ledger
        .tally_peer_reservations(&f.policy, &f.stream, 0, 1)
        .unwrap();
    assert_eq!(
        reservations,
        vec![(head.context, head.plan, a.header.id().unwrap(), 1)]
    );
    assert!(f.ledger.fixed_test_journal().fixed_acts.acts.is_empty());
    assert!(
        f.ledger
            .fixed_test_journal()
            .tally_checkpoints
            .slots
            .is_empty(),
        "peer cache is not private authority"
    );
    let later = f.checkpoint(
        1,
        &[(a.clone(), 7)],
        Some(&head),
        vec![Delta {
            header: a.header.id().unwrap(),
            mask: 4,
        }],
    );
    f.save_head(1, &later);
    assert_eq!(
        f.ledger
            .tally_peer_reservations(&f.policy, &f.stream, 0, 1)
            .unwrap()[0]
            .3,
        4
    );
    assert_eq!(f.save_head(1, &head), Intake::Duplicate);
    assert_eq!(
        f.ledger
            .tally_peer_candidates(&f.policy, &f.stream, 0, &chain_view(100, &[100]))
            .unwrap()[0]
            .2,
        8
    );
}

#[test]
fn tally_inventory_restriction_only_removes_existing_supply_in_both_orders() {
    use crate::motion::tally_inventory::{Head, Inventory};
    let f = InventoryFixture::new();
    let offer = f.offer(1, 1, 4);
    let extra = f.offer(1, 2, 4);
    let active = f.checkpoint(1, &[(offer.clone(), 1)], None, vec![]);
    let open =
        |c: &Checkpoint| Head::open(f.original(1, c).seal(), &f.stream, &f.policy, 1).unwrap();
    let mut inventory = Inventory::default();
    inventory
        .observe_offer(offer.clone(), &f.policy, 1, 0)
        .unwrap();
    inventory.observe_head(open(&active)).unwrap();
    for burned in [1, 3, 5, 7, 9, 11, 13, 15] {
        let later = f.checkpoint(
            1,
            &[(offer.clone(), burned), (extra.clone(), 0)],
            Some(&active),
            vec![],
        );
        for heads in [
            vec![open(&active), open(&later)],
            vec![open(&later), open(&active)],
        ] {
            let restricted = inventory.restricted_by(&heads).unwrap();
            assert!(!restricted.conflicted());
            let candidates = restricted.available().unwrap();
            assert_eq!(candidates.len(), usize::from(burned != 15));
            if let Some((held, free)) = candidates.first() {
                assert_eq!(held.header.id(), offer.header.id());
                assert_eq!(*free, 15 & !burned);
                assert_eq!(*free & !14, 0);
            }
        }
    }
    let retired = f.checkpoint(1, &[], Some(&active), vec![]);
    let reintroduced = f.checkpoint(1, &[(offer.clone(), 1)], Some(&retired), vec![]);
    for heads in [
        vec![open(&retired), open(&reintroduced)],
        vec![open(&reintroduced), open(&retired)],
    ] {
        assert!(inventory
            .restricted_by(&heads)
            .unwrap()
            .available()
            .unwrap()
            .is_empty());
    }
    // Neither changed supply nor the reintroduced checkpoint is written back.
    assert_eq!(inventory.available().unwrap()[0].1, 14);
    assert_eq!(
        inventory.head_digest().unwrap(),
        Some(active.digest().unwrap())
    );
}
#[test]
fn tally_inventory_cannot_ascribe_another_owners_nonce_or_count_mismatch() {
    let mut f = InventoryFixture::new();
    let a = f.offer(1, 1, 4);
    let b = f.offer(2, 1, 4);
    f.save_offer(&a);
    f.save_offer(&b);
    let bh = f.checkpoint(2, &[(b.clone(), 0)], None, vec![]);
    f.save_head(2, &bh);
    let mut bad = f.checkpoint(1, &[(a.clone(), 0)], None, vec![]);
    bad.windows[0].count = 3;
    bad.windows.push(Window {
        header: b.header.id().unwrap(),
        count: 4,
        unavailable: 15,
    });
    bad.windows.sort_by_key(|w| w.header);
    f.save_head(1, &bad);
    let held = f
        .ledger
        .tally_peer_candidates(&f.policy, &f.stream, 0, &chain_view(100, &[100]))
        .unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!((held[0].0, held[0].2), (2, 15));
    let original = f.original(2, &bh);
    assert!(f
        .ledger
        .tally_peer_checkpoint(&f.policy, &f.stream, 0, 1, original.seal())
        .is_err());
    let mut wrong = f.policy.clone();
    wrong.history[0] ^= 1;
    assert!(f
        .ledger
        .tally_peer_offer(&wrong, &f.stream, 0, &a.encode().unwrap())
        .is_err());
}
#[test]
fn tally_inventory_retirement_forks_and_replayed_old_offers_do_not_restore_supply() {
    let mut f = InventoryFixture::new();
    let a = f.offer(1, 100, 4);
    f.save_offer(&a);
    let first = f.checkpoint(1, &[(a.clone(), 0)], None, vec![]);
    f.save_head(1, &first);
    for generation in 1..20 {
        let old = f.offer(1, generation, 4);
        f.save_offer(&old);
    }
    assert_eq!(
        f.ledger
            .tally_peer_candidates(&f.policy, &f.stream, 0, &chain_view(100, &[100]))
            .unwrap()
            .len(),
        1
    );
    let retired = f.checkpoint(1, &[], Some(&first), vec![]);
    f.save_head(1, &retired);
    let reintroduced = f.checkpoint(1, &[(a.clone(), 0)], Some(&retired), vec![]);
    f.save_head(1, &reintroduced);
    assert!(f
        .ledger
        .tally_peer_candidates(&f.policy, &f.stream, 0, &chain_view(100, &[100]))
        .unwrap()
        .is_empty());
    let mut fork = reintroduced.clone();
    fork.windows[0].unavailable = 1;
    assert_eq!(f.save_head(1, &fork), Intake::Conflict);
    let layout = f.layout.clone();
    drop(f.ledger);
    f.ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    assert!(f
        .ledger
        .tally_peer_candidates(&f.policy, &f.stream, 0, &chain_view(100, &[100]))
        .unwrap()
        .is_empty());
    assert!(f
        .ledger
        .tally_peer_reservations(&f.policy, &f.stream, 0, 1)
        .unwrap()
        .is_empty());
}
#[test]
fn tally_inventory_protected_assignment_and_pinned_plan_survive_cache_changes() {
    let mut f = InventoryFixture::new();
    let a = f.offer(1, 1, 4);
    let b = f.offer(2, 1, 4);
    for (owner, o) in [(1, &a), (2, &b)] {
        f.save_offer(o);
        let c = f.checkpoint(owner, &[(o.clone(), 0)], None, vec![]);
        f.save_head(owner, &c);
    }
    let plan = f
        .ledger
        .tally_proposer_plan(
            &f.rig.context,
            f.rig.proposal.clone(),
            &f.policy,
            &f.stream,
            &chain_view(100, &[100]),
        )
        .unwrap()
        .unwrap();
    authorize_proposer(&mut f.ledger, &plan);
    crate::table::fixed_proposing::prepare(&mut f.ledger, &plan).unwrap();
    let held = f
        .ledger
        .tally_peer_candidates(&f.policy, &f.stream, 0, &chain_view(100, &[100]))
        .unwrap();
    assert!(held.iter().all(|(_, _, free)| *free == 14));
    f.ledger
        .tally_forget_peer_policy(f.policy.id().unwrap())
        .unwrap();
    let same = f
        .ledger
        .tally_proposer_plan(
            &f.rig.context,
            f.rig.proposal.clone(),
            &f.policy,
            &f.stream,
            &chain_view(676, &[100]),
        )
        .unwrap()
        .unwrap();
    assert_eq!(same.encode().unwrap(), plan.encode().unwrap());
    for (owner, o) in [(1, &a), (2, &b)] {
        f.save_offer(o);
        let c = f.checkpoint(owner, &[(o.clone(), 0)], None, vec![]);
        f.save_head(owner, &c);
    }
    assert!(f
        .ledger
        .tally_peer_candidates(&f.policy, &f.stream, 0, &chain_view(100, &[100]))
        .unwrap()
        .iter()
        .all(|(_, _, m)| *m == 14));
    assert!(f
        .ledger
        .tally_peer_candidates(&f.policy, &f.stream, 0, &chain_view(532, &[100]))
        .unwrap()
        .is_empty());
}

#[test]
fn tally_inventory_owner_equivocation_is_retained_and_storage_charge_is_bounded() {
    let mut f = InventoryFixture::new();
    let a = f.offer(1, 1, 4);
    f.save_offer(&a);
    let c = f.checkpoint(1, &[(a.clone(), 0)], None, vec![]);
    f.save_head(1, &c);
    let charged: usize = f
        .ledger
        .connection()
        .query_row("SELECT COUNT(*) FROM peer_sql_charges", [], |r| r.get(0))
        .unwrap();
    let mut bad = a.clone();
    bad.pairs[0] = f.offer(1, 2, 4).pairs[0];
    bad.tags[0] = [97; 32];
    let digest =
        crate::motion::tally_codec::tagged(b"Roundtable/Tally/v2/offer", &bad.unsigned().unwrap());
    bad.signature = Secp256k1::new()
        .sign_schnorr_no_aux_rand(
            &Message::from_digest(digest),
            &Keypair::from_secret_key(&Secp256k1::new(), &f.rig.owners[1]),
        )
        .serialize();
    assert_eq!(f.save_offer(&bad), Intake::Conflict);
    assert!(f
        .ledger
        .tally_peer_candidates(&f.policy, &f.stream, 0, &chain_view(100, &[100]))
        .unwrap()
        .is_empty());
    assert_eq!(
        f.ledger
            .connection()
            .query_row::<usize, _, _>("SELECT COUNT(*) FROM peer_sql_charges", [], |r| r.get(0))
            .unwrap(),
        charged
    );
    let before = f.ledger.fixed_test_journal().fixed_acts.proposers.assigned;
    f.ledger
        .tally_forget_peer_policy(f.policy.id().unwrap())
        .unwrap();
    assert_eq!(
        f.ledger
            .connection()
            .query_row::<usize, _, _>("SELECT COUNT(*) FROM peer_sql_charges", [], |r| r.get(0))
            .unwrap(),
        charged - 1
    );
    assert_eq!(
        f.ledger.fixed_test_journal().fixed_acts.proposers.assigned,
        before
    );
}

#[test]
fn tally_inventory_selection_refuses_oversized_fragmented_twenty_member_plan() {
    let (rig, _, layout, ledger, _) =
        durable_rig_shape(Scheme::Musig2, "tally-large-inventory", false, 20, 20, 32);
    let policy = policy(&rig);
    let stream = StreamKey::derive(Plane::Table, &[24; 32], &policy.wallet).unwrap();
    let f = InventoryFixture {
        rig,
        policy,
        stream,
        ledger,
        layout,
    };
    let mut held = Vec::new();
    for owner in 1..20 {
        for generation in 1..=4 {
            held.push((owner, f.offer(owner, generation, 32), 255));
        }
    }
    assert!(matches!(
        crate::motion::nonce_selection::select_tally(
            f.rig.context.profile(),
            &f.policy,
            &chain_view(100, &[100]),
            &held
        ),
        Err(crate::motion::signing_layout::Error::Capacity)
    ));
    assert!(f
        .ledger
        .fixed_test_journal()
        .fixed_acts
        .proposers
        .entries
        .is_empty());
    let smaller = (1..20)
        .map(|owner| (owner, f.offer(owner, 5, 32), u32::MAX))
        .collect::<Vec<_>>();
    let selected = crate::motion::nonce_selection::select_tally(
        f.rig.context.profile(),
        &f.policy,
        &chain_view(100, &[100]),
        &smaller,
    )
    .unwrap()
    .unwrap();
    assert_eq!(selected.offers.len(), 19);
    assert_eq!(selected.groups[0].inputs.len(), 32);
}

#[test]
fn tally_inventory_overfull_owner_does_not_hide_another_owners_supply() {
    let mut f = InventoryFixture::new();
    let mut bad = Vec::new();
    for generation in 1..=5 {
        let o = f.offer(1, generation, 4);
        f.save_offer(&o);
        bad.push((o, 0));
    }
    let c = f.checkpoint(1, &bad, None, vec![]);
    f.save_head(1, &c);
    let good = f.offer(2, 1, 4);
    f.save_offer(&good);
    let c = f.checkpoint(2, &[(good, 0)], None, vec![]);
    f.save_head(2, &c);
    let held = f
        .ledger
        .tally_peer_candidates(&f.policy, &f.stream, 0, &chain_view(100, &[100]))
        .unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!((held[0].0, held[0].2), (2, 15));
}

#[test]
fn tally_witness_retirement_converges_in_both_orders_and_survives_reintroduction() {
    use crate::motion::{
        tally_inventory::Head,
        tally_readiness::{Reason, Resource},
        tally_witness,
    };
    let f = InventoryFixture::new();
    let old = f.offer(1, 1, 4);
    let fresh = f.offer(1, 2, 4);
    let active = f.checkpoint(1, &[(old.clone(), 0)], None, vec![]);
    let refill = f.checkpoint(
        1,
        &[(old.clone(), 0), (fresh.clone(), 0)],
        Some(&active),
        vec![],
    );
    let retired = f.checkpoint(1, &[(fresh.clone(), 0)], Some(&refill), vec![]);
    let reintroduced = f.checkpoint(1, &[(old.clone(), 0), (fresh, 0)], Some(&retired), vec![]);
    let open =
        |c: &Checkpoint| Head::open(f.original(1, c).seal(), &f.stream, &f.policy, 1).unwrap();
    let assess = |heads: &[Head]| {
        tally_witness::resource(&f.policy, &old.header, 3, [8; 32], [9; 32], heads).unwrap()
    };
    assert_eq!(assess(&[]), Resource::Unknown(Reason::EvidenceMissing));
    assert_eq!(
        assess(&[open(&retired)]),
        Resource::Unknown(Reason::EvidenceMissing)
    );
    assert_eq!(assess(&[open(&refill), open(&active)]), Resource::Eligible);
    assert_eq!(
        assess(&[open(&active), open(&retired)]),
        Resource::Unavailable(Reason::Retired)
    );
    assert_eq!(
        assess(&[open(&retired), open(&active)]),
        Resource::Unavailable(Reason::Retired)
    );
    assert_eq!(
        assess(&[open(&reintroduced), open(&retired), open(&active)]),
        Resource::Unavailable(Reason::Retired)
    );
}

#[test]
fn tally_witness_retains_explicit_attribution_but_never_infers_it_from_a_burn() {
    use crate::motion::{
        tally_inventory::Head,
        tally_readiness::{Reason, Resource},
        tally_witness,
    };
    let f = InventoryFixture::new();
    let offer = f.offer(1, 1, 4);
    let id = offer.header.id().unwrap();
    let a = f.checkpoint(
        1,
        &[(offer.clone(), 1)],
        None,
        vec![Delta {
            header: id,
            mask: 1,
        }],
    );
    let b = f.checkpoint(
        1,
        &[(offer.clone(), 3)],
        Some(&a),
        vec![Delta {
            header: id,
            mask: 2,
        }],
    );
    let inherited = f.checkpoint(1, &[(offer.clone(), 3)], Some(&b), vec![]);
    let open =
        |c: &Checkpoint| Head::open(f.original(1, c).seal(), &f.stream, &f.policy, 1).unwrap();
    let assess = |mask, heads: &[Head]| {
        tally_witness::resource(&f.policy, &offer.header, mask, [8; 32], [9; 32], heads).unwrap()
    };
    assert_eq!(
        assess(3, &[open(&inherited)]),
        Resource::Unknown(Reason::UnattributedUse)
    );
    assert_eq!(
        assess(3, &[open(&b), open(&a), open(&inherited)]),
        Resource::ReservedHere
    );
    assert_eq!(
        assess(3, &[open(&b), open(&inherited)]),
        Resource::Unknown(Reason::UnattributedUse)
    );
    assert_eq!(assess(4, &[open(&inherited)]), Resource::Eligible);
    let mut other = a.clone();
    other.context = [10; 32];
    assert_eq!(
        assess(1, &[open(&other)]),
        Resource::Unavailable(Reason::OtherAssignment)
    );
    assert_eq!(
        assess(1, &[open(&a), open(&other)]),
        Resource::Unavailable(Reason::HistoryConflict)
    );
    assert_eq!(
        assess(3, &[open(&a)]),
        Resource::Unknown(Reason::UnattributedUse)
    );
}

#[test]
fn tally_witness_bounds_and_binding_refuse_unrelated_or_malformed_evidence() {
    use crate::motion::{
        tally_inventory::Head,
        tally_readiness::{Reason, Resource},
        tally_witness,
    };
    let f = InventoryFixture::new();
    let offer = f.offer(1, 1, 4);
    let c = f.checkpoint(1, &[(offer.clone(), 0)], None, vec![]);
    let open = |owner, c: &Checkpoint| {
        Head::open(f.original(owner, c).seal(), &f.stream, &f.policy, owner).unwrap()
    };
    let assess = |mask, heads: &[Head]| {
        tally_witness::resource(&f.policy, &offer.header, mask, [8; 32], [9; 32], heads)
    };
    assert!(assess(0, &[]).is_err());
    assert!(assess(16, &[]).is_err());
    assert!(assess(1, &vec![open(1, &c); tally_witness::MAX_HEADS + 1]).is_err());
    assert!(assess(1, &[open(2, &f.checkpoint(2, &[], None, vec![]))]).is_err());
    let mut wrong_count = c.clone();
    wrong_count.windows[0].count = 3;
    assert_eq!(
        assess(1, &[open(1, &wrong_count)]).unwrap(),
        Resource::Unavailable(Reason::HistoryConflict)
    );
    let mut sequence_restart = c.clone();
    sequence_restart.runtime = [55; 32];
    sequence_restart.windows.clear();
    assert_eq!(
        assess(1, &[open(1, &sequence_restart), open(1, &c)]).unwrap(),
        Resource::Unavailable(Reason::HistoryConflict)
    );
    let original = f.original(1, &c);
    assert!(Head::open(original.seal(), &f.stream, &f.policy, 2).is_err());
    let mut corrupt = original.seal().to_vec();
    let i = corrupt.len() / 2;
    corrupt[i] ^= 1;
    assert!(Head::open(&corrupt, &f.stream, &f.policy, 1).is_err());
}

impl InventoryFixture {
    fn session_evidence() -> Self {
        Self::session_evidence_profile(Scheme::Musig2)
    }
    fn session_evidence_profile(scheme: Scheme) -> Self {
        let mut f = Self::profile(scheme);
        let layout = StoreLayout::beside(f.layout.database.parent().unwrap(), "session-evidence");
        let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
        ledger.test_wallet_context(f.policy.wallet, f.rig.context.profile.threshold, 3);
        ledger
            .select_proposal_policy(f.policy.configuration)
            .unwrap();
        ledger.pin_tally_policy(&f.policy).unwrap();
        let txid = f.rig.proposal.txid().unwrap();
        let id = crate::table::proposal_lifecycle::payment_identity(f.policy.configuration, txid);
        ledger
            .prepare_motion_with_origin(
                &crate::motion::header::Header {
                    txid,
                    proposer_slot: 0,
                    memo: String::new(),
                    replaces: None,
                },
                &f.rig.proposal.psbt,
                &crate::store::proposals::OriginTerms {
                    proof: vec![2; 166],
                    terms_id: id,
                    header_digest: id,
                },
            )
            .unwrap();
        f.ledger = ledger;
        f.layout = layout;
        f
    }
    fn evidence(&mut self, owner: u8, c: &Checkpoint) -> Intake {
        let original = self.original(owner, c);
        self.ledger
            .tally_session_checkpoint(&self.policy, &self.stream, owner, original.seal())
            .unwrap()
    }
    fn bind_evidence_plan(&mut self) -> TallyOffer {
        let a = self.offer(1, 1, 4);
        let b = self.offer(2, 1, 4);
        for (owner, o) in [(1, &a), (2, &b)] {
            self.save_offer(o);
            let c = self.checkpoint(owner, &[(o.clone(), 0)], None, vec![]);
            self.save_head(owner, &c);
        }
        let plan = self
            .ledger
            .tally_proposer_plan(
                &self.rig.context,
                self.rig.proposal.clone(),
                &self.policy,
                &self.stream,
                &chain_view(100, &[100]),
            )
            .unwrap()
            .unwrap();
        authorize_proposer(&mut self.ledger, &plan);
        crate::table::fixed_proposing::prepare(&mut self.ledger, &plan).unwrap();
        a
    }
}

#[test]
fn tally_peer_intake_reports_recovered_evidence_with_duplicate_inventory() {
    let mut f = InventoryFixture::session_evidence();
    let offer = f.bind_evidence_plan();
    let checkpoint = f.checkpoint(1, &[(offer, 0)], None, vec![]);
    assert_eq!(f.save_head(1, &checkpoint), Intake::Duplicate);
    // Only the rebuildable session projection is lost. The independent peer
    // inventory still has this exact checkpoint and must report a duplicate.
    f.ledger.connection().execute_batch(
        "DELETE FROM peer_sql_charges WHERE id IN (SELECT id FROM tally_session_evidence_heads) OR id IN (SELECT id FROM tally_session_evidence_scopes);
         DELETE FROM tally_session_evidence_heads; DELETE FROM tally_session_evidence_scopes;"
    ).unwrap();
    assert_eq!(f.save_head(1, &checkpoint), Intake::Added);
    assert_eq!(f.save_head(1, &checkpoint), Intake::Duplicate);
    drop(f.ledger);
    f.ledger = Ledger::open(&f.layout, &mut OsEntropy).unwrap();
    let (incomplete, heads) = f
        .ledger
        .tally_session_heads(&f.policy, &f.stream, 1)
        .unwrap();
    assert!(!incomplete);
    assert_eq!(heads.len(), 1);
    assert_eq!(heads[0].checkpoint(), &checkpoint);
    assert_eq!(f.save_head(1, &checkpoint), Intake::Duplicate);
}

#[test]
fn tally_peer_intake_preserves_session_conflict_with_consistent_inventory() {
    let mut f = InventoryFixture::session_evidence();
    let checkpoint = f.checkpoint(1, &[], None, vec![]);
    assert_eq!(f.save_head(1, &checkpoint), Intake::Added);
    let mut fork = checkpoint.clone();
    fork.runtime = [54; 32];
    // Session repair may see a head that the advisory inventory has not seen.
    assert_eq!(f.evidence(1, &fork), Intake::Conflict);
    let next = f.checkpoint(1, &[], Some(&checkpoint), vec![]);
    assert_eq!(f.save_head(1, &next), Intake::Conflict);
    let (_, heads) = f
        .ledger
        .tally_session_heads(&f.policy, &f.stream, 1)
        .unwrap();
    assert!(heads.iter().enumerate().any(|(i, h)| heads[i + 1..]
        .iter()
        .any(|other| h.compatible(other) != Ok(true))));
}

#[test]
fn tally_peer_intake_unbound_retirement_survives_repair_reintroduction_and_reopen() {
    for late_offer in [false, true] {
        let mut f = InventoryFixture::session_evidence();
        let offer = f.offer(1, 1, 4);
        if !late_offer {
            f.save_offer(&offer);
        }
        let active = f.checkpoint(1, &[(offer.clone(), 0)], None, vec![]);
        f.save_head(1, &active);
        let candidates = |f: &InventoryFixture| {
            f.ledger
                .tally_peer_candidates(&f.policy, &f.stream, 0, &chain_view(100, &[100]))
                .unwrap()
        };
        assert_eq!(candidates(&f).len(), usize::from(!late_offer));
        assert!(f
            .ledger
            .fixed_proposer_for_payment(&f.rig.proposal.txid().unwrap(), 0)
            .unwrap()
            .is_none());
        // Session-only repair is an actual independent projection. The positive
        // inventory still names the original activation throughout this schedule.
        let retired = f.checkpoint(1, &[], Some(&active), vec![]);
        f.evidence(1, &retired);
        if late_offer {
            f.save_offer(&offer);
        }
        assert!(candidates(&f).is_empty());
        let reintroduced = f.checkpoint(1, &[(offer, 0)], Some(&retired), vec![]);
        f.evidence(1, &reintroduced);
        assert!(
            candidates(&f).is_empty(),
            "later repair must retain known retirement of unbound supply"
        );
        drop(f.ledger);
        f.ledger = Ledger::open(&f.layout, &mut OsEntropy).unwrap();
        assert!(candidates(&f).is_empty());
        f.save_head(1, &active);
        assert!(
            candidates(&f).is_empty(),
            "replay cannot restore retired candidates"
        );
    }
}

/// A refused session record leaves a note saying which check refused it and whether the
/// member's history was marked incomplete, for the host's log. The note is read once.
#[test]
fn tally_peer_intake_names_the_check_that_refused_a_session_record() {
    use crate::motion::tally_witness::MAX_HEADS;
    use crate::store::{CapacityCheck, RecordRefusal};
    // The store's budget for one member's data.
    let mut f = InventoryFixture::session_evidence();
    // This test is about what follows once a record is given up, so give up at once.
    f.ledger.set_record_hold(std::time::Duration::ZERO);
    let first = f.checkpoint(1, &[], None, vec![]);
    assert_eq!(f.evidence(1, &first), Intake::Added);
    assert_eq!(f.ledger.take_record_refusal(), None);
    f.ledger
        .connection()
        .execute(
            "INSERT INTO peer_sql_charges(id,owner,bytes) VALUES(?1,1,?2)",
            rusqlite::params![[7u8; 32].as_slice(), 2 * 1024 * 1024],
        )
        .unwrap();
    let second = f.checkpoint(1, &[], Some(&first), vec![]);
    assert_eq!(f.evidence(1, &second), Intake::Full);
    assert_eq!(
        f.ledger.take_record_refusal(),
        Some(RecordRefusal {
            check: CapacityCheck::Budget,
            owner: 1,
            history_incomplete: true,
        })
    );
    assert_eq!(f.ledger.take_record_refusal(), None);
    assert!(
        f.ledger
            .tally_session_heads(&f.policy, &f.stream, 1)
            .unwrap()
            .0
    );

    // More records than one member may have kept.
    let mut f = InventoryFixture::session_evidence();
    // This test is about what follows once a record is given up, so give up at once.
    f.ledger.set_record_hold(std::time::Duration::ZERO);
    let offer = f.bind_evidence_plan();
    let mut previous = f.checkpoint(1, &[(offer.clone(), 0)], None, vec![]);
    for i in 0..MAX_HEADS {
        let next = f.checkpoint(
            1,
            &[(offer.clone(), 1)],
            Some(&previous),
            vec![Delta {
                header: offer.header.id().unwrap(),
                mask: 1,
            }],
        );
        let full = f.save_head(1, &next) == Intake::Full;
        assert_eq!(
            f.ledger.take_record_refusal(),
            full.then_some(RecordRefusal {
                check: CapacityCheck::SessionRecords,
                owner: 1,
                history_incomplete: true,
            }),
            "record {i}"
        );
        previous = next;
    }
    assert!(
        f.ledger
            .tally_session_heads(&f.policy, &f.stream, 1)
            .unwrap()
            .0
    );
}

/// A record there is no room for is not given up at once. It is offered again, and while it
/// waits nothing is saved, the pump is told not to record it as read, and the member's
/// history answers as incomplete. When room returns it is taken in and the history is whole.
#[test]
fn tally_peer_intake_holds_a_record_that_does_not_fit_and_takes_it_in_when_room_returns() {
    use crate::store::{CapacityCheck, RecordRefusal};
    let mut f = InventoryFixture::session_evidence();
    let first = f.checkpoint(1, &[], None, vec![]);
    assert_eq!(f.evidence(1, &first), Intake::Added);
    assert!(!f.ledger.take_record_held());
    let fill = |f: &InventoryFixture| {
        f.ledger
            .connection()
            .execute(
                "INSERT INTO peer_sql_charges(id,owner,bytes) VALUES(?1,1,?2)",
                rusqlite::params![[7u8; 32].as_slice(), 2 * 1024 * 1024],
            )
            .unwrap();
    };
    fill(&f);
    let second = f.checkpoint(1, &[], Some(&first), vec![]);
    for _ in 0..3 {
        assert_eq!(f.evidence(1, &second), Intake::Full);
        assert!(f.ledger.take_record_held());
        assert!(!f.ledger.take_record_held(), "asked once");
        assert_eq!(
            f.ledger.take_record_refusal(),
            Some(RecordRefusal {
                check: CapacityCheck::Budget,
                owner: 1,
                history_incomplete: false,
            })
        );
        // Held: the history answers incomplete, and nothing says so on disk.
        assert!(
            f.ledger
                .tally_session_heads(&f.policy, &f.stream, 1)
                .unwrap()
                .0
        );
        let saved: bool = f
            .ledger
            .connection()
            .query_row(
                "SELECT incomplete FROM tally_session_evidence_scopes WHERE owner=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(!saved);
    }
    f.ledger
        .connection()
        .execute("DELETE FROM peer_sql_charges WHERE id=?1", [[7u8; 32].as_slice()])
        .unwrap();
    assert_eq!(f.evidence(1, &second), Intake::Added);
    assert!(!f.ledger.take_record_held());
    let (incomplete, heads) = f
        .ledger
        .tally_session_heads(&f.policy, &f.stream, 1)
        .unwrap();
    assert!(!incomplete);
    assert_eq!(
        heads.iter().map(|h| h.checkpoint().sequence).max(),
        Some(second.sequence)
    );
}

/// The hold is bounded in time. A record that still does not fit when it ends is given up,
/// and only then is the member's history marked, for good.
#[test]
fn tally_peer_intake_gives_up_a_held_record_when_its_time_is_over() {
    let mut f = InventoryFixture::session_evidence();
    f.ledger.set_record_hold(std::time::Duration::from_millis(1500));
    let first = f.checkpoint(1, &[], None, vec![]);
    assert_eq!(f.evidence(1, &first), Intake::Added);
    f.ledger
        .connection()
        .execute(
            "INSERT INTO peer_sql_charges(id,owner,bytes) VALUES(?1,1,?2)",
            rusqlite::params![[7u8; 32].as_slice(), 2 * 1024 * 1024],
        )
        .unwrap();
    let second = f.checkpoint(1, &[], Some(&first), vec![]);
    // Offered many times inside the hold: still held, however often.
    for _ in 0..5 {
        assert_eq!(f.evidence(1, &second), Intake::Full);
        assert!(f.ledger.take_record_held());
        assert!(!f.ledger.take_record_refusal().unwrap().history_incomplete);
    }
    std::thread::sleep(std::time::Duration::from_millis(1600));
    assert_eq!(f.evidence(1, &second), Intake::Full);
    assert!(!f.ledger.take_record_held());
    assert!(f.ledger.take_record_refusal().unwrap().history_incomplete);
    drop(f.ledger);
    f.ledger = Ledger::open(&f.layout, &mut OsEntropy).unwrap();
    assert!(
        f.ledger
            .tally_session_heads(&f.policy, &f.stream, 1)
            .unwrap()
            .0
    );
}

/// The first record ever received from a member may be the one there is no room for. The
/// member's history is marked then too: without the mark, the next record that fits would
/// start a history that looks whole and lacks its newest record.
#[test]
fn tally_peer_intake_marks_a_history_whose_first_record_was_refused() {
    use crate::store::{CapacityCheck, RecordRefusal};
    let mut f = InventoryFixture::session_evidence();
    // This test is about what follows once a record is given up, so give up at once.
    f.ledger.set_record_hold(std::time::Duration::ZERO);
    let first = f.checkpoint(1, &[], None, vec![]);
    let newest = f.checkpoint(1, &[], Some(&first), vec![]);
    f.ledger
        .connection()
        .execute(
            "INSERT INTO peer_sql_charges(id,owner,bytes) VALUES(?1,1,?2)",
            rusqlite::params![[7u8; 32].as_slice(), 2 * 1024 * 1024],
        )
        .unwrap();
    assert_eq!(f.evidence(1, &newest), Intake::Full);
    assert_eq!(
        f.ledger.take_record_refusal(),
        Some(RecordRefusal {
            check: CapacityCheck::Budget,
            owner: 1,
            history_incomplete: true,
        })
    );
    let (incomplete, heads) = f
        .ledger
        .tally_session_heads(&f.policy, &f.stream, 1)
        .unwrap();
    assert!(incomplete);
    assert!(heads.is_empty());
    // Room returns and an older record fits. The history stays marked, across a reopen too.
    f.ledger
        .connection()
        .execute("DELETE FROM peer_sql_charges WHERE id=?1", [[7u8; 32].as_slice()])
        .unwrap();
    assert_eq!(f.evidence(1, &first), Intake::Full);
    drop(f.ledger);
    f.ledger = Ledger::open(&f.layout, &mut OsEntropy).unwrap();
    let (incomplete, heads) = f
        .ledger
        .tally_session_heads(&f.policy, &f.stream, 1)
        .unwrap();
    assert!(incomplete);
    assert_eq!(heads.len(), 1);
    // Another member's history is its own.
    let other = f.checkpoint(2, &[], None, vec![]);
    assert_eq!(f.evidence(2, &other), Intake::Added);
    assert!(
        !f.ledger
            .tally_session_heads(&f.policy, &f.stream, 2)
            .unwrap()
            .0
    );
}

/// Fills, or empties, the room this device allows seat 1's records.
fn seat_one_room(f: &InventoryFixture, full: bool) {
    let sql = if full {
        "INSERT INTO peer_sql_charges(id,owner,bytes) VALUES(?1,1,2097152)"
    } else {
        "DELETE FROM peer_sql_charges WHERE id=?1"
    };
    f.ledger
        .connection()
        .execute(sql, [[7u8; 32].as_slice()])
        .unwrap();
}

#[test]
fn tally_peer_intake_answers_again_from_a_record_newer_than_the_one_lost() {
    let mut f = InventoryFixture::session_evidence();
    f.ledger.set_record_hold(std::time::Duration::ZERO);
    let first = f.checkpoint(1, &[], None, vec![]);
    let second = f.checkpoint(1, &[], Some(&first), vec![]);
    let third = f.checkpoint(1, &[], Some(&second), vec![]);
    let fourth = f.checkpoint(1, &[], Some(&third), vec![]);
    assert_eq!(f.evidence(1, &first), Intake::Added);
    // The second record is lost: no room.
    seat_one_room(&f, true);
    assert_eq!(f.evidence(1, &second), Intake::Full);
    seat_one_room(&f, false);
    let answer = |f: &InventoryFixture| {
        f.ledger
            .tally_session_heads(&f.policy, &f.stream, 1)
            .unwrap()
            .0
    };
    assert!(answer(&f), "only an older record is kept");
    // The member's next record is newer than the one lost: the history answers again, and
    // the record counts as taken in.
    assert_eq!(f.evidence(1, &third), Intake::Added);
    assert!(!answer(&f));
    // Across a reopen too.
    drop(f.ledger);
    f.ledger = Ledger::open(&f.layout, &mut OsEntropy).unwrap();
    f.ledger.set_record_hold(std::time::Duration::ZERO);
    assert!(!answer(&f));
    // A later loss stops it again, until a record newer than that one is kept.
    seat_one_room(&f, true);
    assert_eq!(f.evidence(1, &fourth), Intake::Full);
    seat_one_room(&f, false);
    assert!(answer(&f));
    assert_eq!(f.evidence(1, &fourth), Intake::Added);
    assert!(!answer(&f));
    // An old record arriving with no room is not kept and not needed: nothing is lost.
    seat_one_room(&f, true);
    assert_eq!(f.evidence(1, &second), Intake::Added);
    assert!(!answer(&f));
}

#[test]
fn tally_peer_intake_answers_again_when_the_lost_record_itself_is_taken_in() {
    let mut f = InventoryFixture::session_evidence();
    f.ledger.set_record_hold(std::time::Duration::ZERO);
    let first = f.checkpoint(1, &[], None, vec![]);
    let second = f.checkpoint(1, &[], Some(&first), vec![]);
    assert_eq!(f.evidence(1, &first), Intake::Added);
    seat_one_room(&f, true);
    assert_eq!(f.evidence(1, &second), Intake::Full);
    seat_one_room(&f, false);
    assert!(
        f.ledger
            .tally_session_heads(&f.policy, &f.stream, 1)
            .unwrap()
            .0
    );
    assert_eq!(f.evidence(1, &second), Intake::Added);
    assert!(
        !f.ledger
            .tally_session_heads(&f.policy, &f.stream, 1)
            .unwrap()
            .0
    );
}

#[test]
fn tally_peer_intake_preserves_session_capacity_with_advanced_inventory() {
    use crate::motion::tally_witness::MAX_HEADS;
    let mut f = InventoryFixture::session_evidence();
    // This test is about what follows once a record is given up, so give up at once.
    f.ledger.set_record_hold(std::time::Duration::ZERO);
    let offer = f.bind_evidence_plan();
    let mut previous = f.checkpoint(1, &[(offer.clone(), 0)], None, vec![]);
    for i in 0..MAX_HEADS + 1 {
        let next = f.checkpoint(
            1,
            &[(offer.clone(), 1)],
            Some(&previous),
            vec![Delta {
                header: offer.header.id().unwrap(),
                mask: 1,
            }],
        );
        // Inventory can always advance its single latest head, even after
        // retaining all required session attributions exceeds MAX_HEADS.
        assert_eq!(
            f.save_head(1, &next),
            if i >= MAX_HEADS - 1 {
                Intake::Full
            } else {
                Intake::Added
            }
        );
        previous = next;
    }
    drop(f.ledger);
    f.ledger = Ledger::open(&f.layout, &mut OsEntropy).unwrap();
    let (incomplete, heads) = f
        .ledger
        .tally_session_heads(&f.policy, &f.stream, 1)
        .unwrap();
    assert!(incomplete);
    assert_eq!(heads.len(), MAX_HEADS);
    let supply = f
        .ledger
        .tally_peer_supply(&f.policy, &f.stream, 0, &chain_view(100, &[100]))
        .unwrap();
    assert!(supply.incomplete);
    assert!(supply.candidates.iter().all(|c| c.0 != 1));
    assert!(supply.candidates.iter().any(|c| c.0 == 2));
    // The inventory is now duplicate, but the session retention is still full.
    assert_eq!(f.save_head(1, &previous), Intake::Full);
}

/// Once an unbound activation is absent from inventory, ordinary retention may
/// prune it. A late offer and an old activation replay still cannot outrank the
/// surviving newer omission. This is public supply assessment, not a new grant.
#[test]
fn tally_peer_late_offer_after_head_replacement_keeps_newer_omission_both_schemes() {
    for scheme in [Scheme::Musig2, Scheme::Frost] {
        for replay_first in [false, true] {
            let mut f = InventoryFixture::session_evidence_profile(scheme);
            let capture = private_entry_observer::Capture::start();
            let offer = f.offer(1, 1, 4);
            let active = f.checkpoint(1, &[(offer.clone(), 0)], None, vec![]);
            f.save_head(1, &active);
            let retired = f.checkpoint(1, &[], Some(&active), vec![]);
            f.save_head(1, &retired);
            let latest = f.checkpoint(1, &[], Some(&retired), vec![]);
            f.save_head(1, &latest);
            assert!(f
                .ledger
                .tally_inventory_headers(&f.policy, &f.stream, 1)
                .unwrap()
                .is_empty());
            let (incomplete, heads) = f
                .ledger
                .tally_session_heads(&f.policy, &f.stream, 1)
                .unwrap();
            assert!(!incomplete);
            assert_eq!(
                heads.len(),
                1,
                "exercise actual pruning, not retained activation"
            );
            assert_eq!(heads[0].checkpoint(), &latest);

            let healthy = f.offer(2, 1, 4);
            f.save_offer(&healthy);
            f.save_head(2, &f.checkpoint(2, &[(healthy.clone(), 0)], None, vec![]));
            let assert_supply = |f: &InventoryFixture| {
                let supply = f
                    .ledger
                    .tally_peer_supply(&f.policy, &f.stream, 0, &chain_view(100, &[100]))
                    .unwrap();
                assert_eq!(
                    supply
                        .candidates
                        .iter()
                        .map(|(owner, _, mask)| (*owner, *mask))
                        .collect::<Vec<_>>(),
                    vec![(2, 15)]
                );
                assert!(f
                    .ledger
                    .exact_authorization(&f.rig.proposal.txid().unwrap())
                    .unwrap()
                    .is_none());
                assert!(f
                    .ledger
                    .fixed_proposer_for_payment(&f.rig.proposal.txid().unwrap(), 0)
                    .unwrap()
                    .is_none());
            };
            if replay_first {
                f.save_head(1, &active);
            }
            f.save_offer(&offer);
            assert_supply(&f);
            f.save_head(1, &active);
            f.save_offer(&offer);
            assert_supply(&f);
            drop(f.ledger);
            f.ledger = Ledger::open(&f.layout, &mut OsEntropy).unwrap();
            assert_supply(&f);
            assert!(capture.entries().is_empty());
        }
    }
}

/// Cache pressure evicts a retired offer and allows its optional activation
/// proof to be pruned. Old wraps and the evicted offer remain ineligible; a
/// different owner's live supply remains available across journal reopening.
#[test]
fn tally_peer_late_offer_after_offer_eviction_keeps_newer_omission_both_schemes() {
    use roundtable_core::motion::tally_inventory::MAX_OFFERS;
    for scheme in [Scheme::Musig2, Scheme::Frost] {
        let mut f = InventoryFixture::session_evidence_profile(scheme);
        let capture = private_entry_observer::Capture::start();
        let offer = f.offer(1, 1, 4);
        let id = offer.header.id().unwrap();
        f.save_offer(&offer);
        let active = f.checkpoint(1, &[(offer.clone(), 0)], None, vec![]);
        f.save_head(1, &active);
        let retired = f.checkpoint(1, &[], Some(&active), vec![]);
        f.save_head(1, &retired);
        for generation in 2..MAX_OFFERS as u64 + 2 {
            f.save_offer(&f.offer(1, generation, 4));
        }
        let headers = f
            .ledger
            .tally_inventory_headers(&f.policy, &f.stream, 1)
            .unwrap();
        assert_eq!(headers.len(), MAX_OFFERS);
        assert!(
            !headers.contains(&id),
            "real cache admission must have evicted the retired offer"
        );
        let latest = f.checkpoint(1, &[], Some(&retired), vec![]);
        f.save_head(1, &latest);
        let (incomplete, heads) = f
            .ledger
            .tally_session_heads(&f.policy, &f.stream, 1)
            .unwrap();
        assert!(!incomplete);
        assert_eq!(heads.len(), 1);
        assert_eq!(heads[0].checkpoint(), &latest);
        let healthy = f.offer(2, 1, 4);
        f.save_offer(&healthy);
        f.save_head(2, &f.checkpoint(2, &[(healthy, 0)], None, vec![]));
        for reopen in [false, true] {
            if reopen {
                drop(f.ledger);
                f.ledger = Ledger::open(&f.layout, &mut OsEntropy).unwrap();
            }
            f.save_offer(&offer);
            f.save_head(1, &active);
            f.save_offer(&offer);
            let supply = f
                .ledger
                .tally_peer_supply(&f.policy, &f.stream, 0, &chain_view(100, &[100]))
                .unwrap();
            assert_eq!(
                supply
                    .candidates
                    .iter()
                    .map(|(owner, _, mask)| (*owner, *mask))
                    .collect::<Vec<_>>(),
                vec![(2, 15)]
            );
            assert!(!f
                .ledger
                .tally_inventory_headers(&f.policy, &f.stream, 1)
                .unwrap()
                .contains(&id));
            assert!(f
                .ledger
                .exact_authorization(&f.rig.proposal.txid().unwrap())
                .unwrap()
                .is_none());
            assert!(capture.entries().is_empty());
        }
    }
}

#[test]
fn tally_peer_intake_second_transaction_failure_keeps_first_receipt() {
    let mut f = InventoryFixture::session_evidence();
    let checkpoint = f.checkpoint(1, &[], None, vec![]);
    assert_eq!(f.save_head(1, &checkpoint), Intake::Added);
    let next = f.checkpoint(1, &[], Some(&checkpoint), vec![]);
    let original = f.original(1, &next);
    f.ledger
        .connection()
        .execute_batch(
            "CREATE TRIGGER refuse_inventory BEFORE INSERT ON tally_peer_inventory
         BEGIN SELECT RAISE(ABORT, 'test inventory failure'); END;",
        )
        .unwrap();
    assert!(f
        .ledger
        .tally_peer_original(&f.policy, &f.stream, 0, &original)
        .is_err());
    let (_, heads) = f
        .ledger
        .tally_session_heads(&f.policy, &f.stream, 1)
        .unwrap();
    assert_eq!(heads.len(), 1);
    assert_eq!(heads[0].checkpoint(), &next);
    drop(f.ledger);
    f.ledger = Ledger::open(&f.layout, &mut OsEntropy).unwrap();
    let (_, heads) = f
        .ledger
        .tally_session_heads(&f.policy, &f.stream, 1)
        .unwrap();
    assert_eq!(heads[0].checkpoint(), &next);
    f.ledger
        .connection()
        .execute_batch("DROP TRIGGER refuse_inventory")
        .unwrap();
    assert_eq!(f.save_head(1, &next), Intake::Added);
    assert_eq!(f.save_head(1, &next), Intake::Duplicate);
}

#[test]
fn tally_session_evidence_reorders_retirement_proofs_and_survives_restart() {
    use crate::motion::{
        tally_readiness::{Reason, Resource},
        tally_witness,
    };
    for reverse in [false, true] {
        let mut f = InventoryFixture::session_evidence();
        let a = f.bind_evidence_plan();
        let active = f.checkpoint(1, &[(a.clone(), 0)], None, vec![]);
        let retired = f.checkpoint(1, &[], Some(&active), vec![]);
        // Losing the optional projection must not make a missing proof mean
        // retirement. Protected plans and one-use records are left intact.
        f.ledger.connection().execute_batch("DELETE FROM peer_sql_charges WHERE id IN (SELECT id FROM tally_session_evidence_heads) OR id IN (SELECT id FROM tally_session_evidence_scopes); DELETE FROM tally_session_evidence_heads; DELETE FROM tally_session_evidence_scopes;").unwrap();
        let (unknown, heads) = f
            .ledger
            .tally_session_heads(&f.policy, &f.stream, 1)
            .unwrap();
        assert!(unknown && heads.is_empty());
        for c in if reverse {
            [&retired, &active]
        } else {
            [&active, &retired]
        } {
            f.evidence(1, c);
        }
        let (unknown, heads) = f
            .ledger
            .tally_session_heads(&f.policy, &f.stream, 1)
            .unwrap();
        assert!(!unknown);
        assert_eq!(heads.len(), 2);
        assert_eq!(
            tally_witness::resource(&f.policy, &a.header, 1, [8; 32], [9; 32], &heads).unwrap(),
            Resource::Unavailable(Reason::Retired)
        );
        assert_eq!(f.evidence(1, &retired), Intake::Duplicate);
        let reintroduced = f.checkpoint(1, &[(a.clone(), 0)], Some(&retired), vec![]);
        f.evidence(1, &reintroduced);
        drop(f.ledger);
        f.ledger = Ledger::open(&f.layout, &mut OsEntropy).unwrap();
        let (unknown, heads) = f
            .ledger
            .tally_session_heads(&f.policy, &f.stream, 1)
            .unwrap();
        assert!(!unknown);
        assert_eq!(
            tally_witness::resource(&f.policy, &a.header, 1, [8; 32], [9; 32], &heads).unwrap(),
            Resource::Unavailable(Reason::Retired)
        );
        assert!(f
            .ledger
            .exact_authorization(&f.rig.proposal.txid().unwrap())
            .unwrap()
            .is_some());
    }
}

#[test]
fn tally_session_evidence_prunes_unreferenced_history_and_authenticates_reopened_bytes() {
    let mut f = InventoryFixture::session_evidence();
    let mut previous = None;
    for _ in 0..40 {
        let c = f.checkpoint(1, &[], previous.as_ref(), vec![]);
        assert_eq!(f.evidence(1, &c), Intake::Added);
        previous = Some(c);
    }
    let (unknown, heads) = f
        .ledger
        .tally_session_heads(&f.policy, &f.stream, 1)
        .unwrap();
    assert!(!unknown);
    assert_eq!(heads.len(), 1);
    assert_eq!(heads[0].checkpoint().sequence, 40);
    assert_eq!(
        f.ledger
            .connection()
            .query_row::<usize, _, _>("SELECT COUNT(*) FROM peer_sql_charges", [], |r| r.get(0))
            .unwrap(),
        2
    );
    f.ledger
        .connection()
        .execute(
            "UPDATE tally_session_evidence_heads SET seal=zeroblob(length(seal))",
            [],
        )
        .unwrap();
    assert!(f
        .ledger
        .tally_session_heads(&f.policy, &f.stream, 1)
        .is_err());
}

#[test]
fn tally_session_evidence_capacity_is_scoped_unknown_and_never_erases_retained_proofs() {
    use crate::motion::tally_witness::MAX_HEADS;
    let mut f = InventoryFixture::session_evidence();
    let a = f.bind_evidence_plan();
    let mut previous = f.checkpoint(1, &[(a.clone(), 0)], None, vec![]);
    for i in 0..MAX_HEADS + 2 {
        let c = f.checkpoint(
            1,
            &[(a.clone(), 1)],
            Some(&previous),
            vec![Delta {
                header: a.header.id().unwrap(),
                mask: 1,
            }],
        );
        let result = f.evidence(1, &c);
        if i >= MAX_HEADS - 1 {
            assert_eq!(result, Intake::Full);
        }
        previous = c;
    }
    let (incomplete, heads) = f
        .ledger
        .tally_session_heads(&f.policy, &f.stream, 1)
        .unwrap();
    assert!(incomplete);
    assert_eq!(heads.len(), MAX_HEADS);
    assert!(heads.iter().any(|h| h.checkpoint().sequence == 1));
    assert!(
        !f.ledger
            .tally_session_heads(&f.policy, &f.stream, 2)
            .unwrap()
            .0
    );
}

#[test]
fn tally_session_evidence_keeps_owner_forks_despite_later_consistent_heads() {
    let mut f = InventoryFixture::session_evidence();
    let a = f.offer(1, 1, 4);
    let original = f.checkpoint(1, &[(a, 0)], None, vec![]);
    f.evidence(1, &original);
    let mut fork = original.clone();
    fork.runtime = [54; 32];
    fork.windows.clear();
    assert_eq!(f.evidence(1, &fork), Intake::Conflict);
    let mut previous = original.clone();
    for _ in 0..8 {
        let next = f.checkpoint(1, &[], Some(&previous), vec![]);
        assert_eq!(f.evidence(1, &next), Intake::Conflict);
        previous = next;
    }
    let (_, heads) = f
        .ledger
        .tally_session_heads(&f.policy, &f.stream, 1)
        .unwrap();
    assert!(heads.len() <= 3);
    assert!(heads.iter().enumerate().any(|(i, h)| heads[i + 1..]
        .iter()
        .any(|other| h.compatible(other) != Ok(true))));
}

#[test]
fn tally_session_evidence_previous_preview_schema_is_refused_without_resetting_history() {
    let mut f = InventoryFixture::session_evidence();
    f.bind_evidence_plan();
    let log = std::fs::read(&f.layout.log).unwrap();
    f.ledger
        .connection()
        .pragma_update(None, "user_version", 55)
        .unwrap();
    drop(f.ledger);
    assert!(Ledger::open(&f.layout, &mut OsEntropy).is_err());
    assert_eq!(std::fs::read(&f.layout.log).unwrap(), log);
    let database = rusqlite::Connection::open_with_flags(
        &f.layout.database,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    assert_eq!(
        database
            .query_row::<i32, _, _>("PRAGMA user_version", [], |r| r.get(0))
            .unwrap(),
        55
    );
}

#[path = "tally_projection_tests.rs"]
mod projections;

#[path = "tally_session_decode_tests.rs"]
mod session_decode;

#[path = "tally_inventory_retention_tests.rs"]
mod retention_decode;

#[test]
fn overlapping_frost_inventory_selects_a_bounded_manifest() {
    let f = InventoryFixture::profile(Scheme::Frost);
    let mut profile = f.rig.context.profile().clone();
    profile.inputs = 8;
    let mut held = Vec::new();
    for owner in [1, 2] {
        for generation in 1..=8 {
            let mask = if generation <= 4 { 1 } else { 255 };
            held.push((owner, f.offer(owner, generation, 8), mask));
        }
    }
    let view = chain_view(100, &[100]);
    let selected = crate::motion::nonce_selection::select_tally(&profile, &f.policy, &view, &held)
        .expect("overlapping FROST inventory is valid")
        .expect("both cosigners have eight usable pairs");
    assert_eq!(selected.groups.len(), 2);
    assert!(selected.groups.iter().all(|g| g.inputs.len() == 8));
    for owner in [1, 2] {
        let count = selected.offers.iter().filter(|offer| {
            matches!(offer, crate::motion::sign_protocol::ManifestOffer::Tally(o) if o.header.owner == owner)
        }).count();
        assert!((1..=4).contains(&count));
    }
    // Eight single usable pairs spread over eight windows cannot be named
    // together. Reducing available inventory never expands the wire bound.
    for (_, _, mask) in &mut held {
        *mask = 1;
    }
    assert!(crate::motion::nonce_selection::select_tally(
        &profile,
        &f.policy,
        &chain_view(100, &[100]),
        &held,
    )
    .unwrap()
    .is_none());
}
