use super::*;
use crate::{
    crypto::stream::{Plane, PublisherKey, StreamKey},
    socket::seams::{Entropy, StreamSigner},
    table::{member::OsEntropy, seams::StoreLayout},
};
use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
struct Fixed;
impl Entropy for Fixed {
    fn fill(&mut self, b: &mut [u8]) -> Option<()> {
        b.fill(31);
        Some(())
    }
}
struct Fixture {
    ledger: Ledger,
    layout: StoreLayout,
    keys: Vec<PublisherKey>,
    owners: Vec<XOnlyPublicKey>,
    stream: StreamKey,
}
fn fixture() -> Fixture {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let root = std::env::temp_dir().join(format!(
        "rt-fixed-inbox-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&root).unwrap();
    let layout = StoreLayout::beside(&root, "table");
    let ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    let keys = (1..=5)
        .map(|i| PublisherKey::from_secret(SecretKey::from_slice(&[i; 32]).unwrap()))
        .collect::<Vec<_>>();
    let owners = keys.iter().map(StreamSigner::public).collect();
    let stream = StreamKey::derive(Plane::Table, &[9; 32], &[1; 32]).unwrap();
    Fixture {
        ledger,
        layout,
        keys,
        owners,
        stream,
    }
}
fn candidate(f: &Fixture, author: usize, body: Vec<u8>, txid: Txid, now: u64) -> Candidate {
    let payload = Payload::FixedSigning {
        wallet_id: [1; 32],
        unsigned_txid: txid,
        body,
    };
    let seal = crate::envelope::build::build_seal(
        &f.stream,
        &f.keys[author],
        &payload,
        &[1; 32],
        now,
        &mut Fixed,
    )
    .unwrap();
    let opened = crate::envelope::open::open_seal(&f.stream, &[1; 32], &seal).unwrap();
    Candidate::prepare(
        &opened,
        &Table {
            wallet: [1; 32],
            configuration: [2; 32],
            scheme: Scheme::Frost,
            owners: &f.owners,
            local: Some(4),
        },
    )
    .unwrap()
    .unwrap()
}
fn approval(author: u8, id: u8) -> Vec<u8> {
    Approval {
        manifest: [id; 32],
        author,
        contributions: vec![crate::motion::sign_protocol::Contribution {
            group: if author == 0 { 3 } else { 1 | (1 << author) },
            partials: vec![[1; 32]],
        }],
    }
    .encode()
    .unwrap()
}

#[cfg(any(test, feature = "test-support"))]
#[test]
fn qualification_outbox_includes_nonce_obligations_excluded_from_proposal_work() {
    let mut f = fixture();
    let event = [41; 32];
    assert_eq!(f.ledger.qualification_outbox_count().unwrap(), 0);
    f.ledger
        .enqueue_nonce_window(
            OutboxRow {
                event_id: &event,
                event_json: b"qualification-count-only",
                created_at: 1000,
                size_class: 0,
                relay_list_hash: &[42; 32],
            },
            [43; 16],
        )
        .unwrap();
    assert_eq!(
        f.ledger.proposal_outbox_status(1000, &[], 3).unwrap().owed,
        0
    );
    assert_eq!(f.ledger.qualification_outbox_count().unwrap(), 1);
    drop(f.ledger);
    f.ledger = Ledger::open(&f.layout, &mut OsEntropy).unwrap();
    assert_eq!(f.ledger.qualification_outbox_count().unwrap(), 1);
    f.ledger.retire_nonce_window(&event).unwrap();
    assert_eq!(f.ledger.qualification_outbox_count().unwrap(), 0);
    f.ledger.require_reopen();
    assert!(f.ledger.qualification_outbox_count().is_err());
}

#[test]
fn session_queries_keep_high_seat_approvals_visible_after_other_sessions_fill_a_page() {
    let mut f = fixture();
    let txid = Txid::from_byte_array([3; 32]);
    for author in 0..4usize {
        for manifest in 1..=41u8 {
            let c = candidate(&f, author, approval(author as u8, manifest), txid, 1000);
            let slot = c.slot;
            assert_eq!(f.ledger.fixed_intake(c, 5, 1000).unwrap(), Intake::Added);
            f.ledger.fixed_inbox_outcome(slot, true).unwrap();
        }
    }
    let c = candidate(&f, 4, approval(4, 250), txid, 1000);
    let wanted = c.slot;
    assert_eq!(f.ledger.fixed_intake(c, 5, 1000).unwrap(), Intake::Added);
    assert!(
        !f.ledger
            .fixed_payment_objects(&txid, 1)
            .unwrap()
            .contains(&wanted),
        "fixture must exceed the old whole-payment page"
    );
    assert_eq!(
        f.ledger.fixed_session_approvals(&txid, [250; 32]).unwrap(),
        vec![wanted]
    );
    assert_eq!(
        f.ledger
            .fixed_approval_original(&txid, [250; 32], 4)
            .unwrap()
            .unwrap()
            .slot,
        wanted
    );
}

#[test]
fn one_authenticated_authors_flood_does_not_take_another_authors_slots() {
    let mut f = fixture();
    let txid = Txid::from_byte_array([3; 32]);
    for i in 0..OBJECTS_PER_AUTHOR {
        let c = candidate(&f, 0, approval(0, i as u8 + 1), txid, 1000 + i as u64);
        assert_eq!(f.ledger.fixed_intake(c, 5, 1000).unwrap(), Intake::Added);
    }
    let c = candidate(&f, 0, approval(0, 100), txid, 1100);
    assert_eq!(f.ledger.fixed_intake(c, 5, 1100).unwrap(), Intake::Full);
    let c = candidate(&f, 1, approval(1, 200), txid, 1100);
    assert_eq!(f.ledger.fixed_intake(c, 5, 1100).unwrap(), Intake::Added);
    let ready = f.ledger.fixed_ready_objects(0, 20).unwrap();
    assert_eq!(ready.len(), 2);
    assert_eq!(f.ledger.fixed_read_object(ready[0]).unwrap().author, 1);
    assert_eq!(f.ledger.fixed_read_object(ready[1]).unwrap().author, 0);
    let payload = Payload::FixedSigning {
        wallet_id: [1; 32],
        unsigned_txid: txid,
        body: approval(1, 201),
    };
    let seal = crate::envelope::build::build_seal(
        &f.stream, &f.keys[0], &payload, &[1; 32], 1200, &mut Fixed,
    )
    .unwrap();
    let opened = crate::envelope::open::open_seal(&f.stream, &[1; 32], &seal).unwrap();
    assert!(Candidate::prepare(
        &opened,
        &Table {
            wallet: [1; 32],
            configuration: [2; 32],
            scheme: Scheme::Frost,
            owners: &f.owners,
            local: Some(4)
        }
    )
    .is_err());
}
#[test]
fn a_large_objects_reserved_tail_finishes_after_its_author_fills_optional_slots() {
    let mut f = fixture();
    let txid = Txid::from_byte_array([3; 32]);
    let body = vec![7; sign_protocol::MAX_OBJECT_BYTES];
    let fragments = Fragment::split(0, &body).unwrap();
    let first = candidate(&f, 0, fragments[0].encode().unwrap(), txid, 1000);
    let slot = first.slot;
    assert_eq!(
        f.ledger.fixed_intake(first, 5, 1000).unwrap(),
        Intake::Added
    );
    for i in 1..OBJECTS_PER_AUTHOR {
        let c = candidate(&f, 0, approval(0, i as u8 + 1), txid, 1001);
        assert_eq!(f.ledger.fixed_intake(c, 5, 1001).unwrap(), Intake::Added);
    }
    let c = candidate(&f, 0, approval(0, 110), txid, 1002);
    assert_eq!(f.ledger.fixed_intake(c, 5, 1002).unwrap(), Intake::Full);
    for part in fragments.iter().skip(1).rev() {
        let c = candidate(&f, 0, part.encode().unwrap(), txid, 1003);
        assert_eq!(f.ledger.fixed_intake(c, 5, 1003).unwrap(), Intake::Added);
    }
    let object = f.ledger.fixed_read_object(slot).unwrap();
    object
        .verify_origins(
            &f.stream,
            &Table {
                wallet: [1; 32],
                configuration: [2; 32],
                scheme: Scheme::Frost,
                owners: &f.owners,
                local: Some(4),
            },
        )
        .unwrap();
    assert_eq!(object.body, body);
    assert_eq!(object.originals.len(), fragments.len());
    let mut changed = f.ledger.fixed_read_object(slot).unwrap();
    changed.body[0] ^= 1;
    assert!(changed
        .verify_origins(
            &f.stream,
            &Table {
                wallet: [1; 32],
                configuration: [2; 32],
                scheme: Scheme::Frost,
                owners: &f.owners,
                local: Some(4)
            }
        )
        .is_err());
    let before = f.ledger.measured_resource_usage(5).unwrap().accounted;
    let duplicate = candidate(&f, 0, fragments[0].encode().unwrap(), txid, 1500);
    assert_eq!(
        f.ledger.fixed_intake(duplicate, 5, 1500).unwrap(),
        Intake::Duplicate
    );
    assert_eq!(
        f.ledger.measured_resource_usage(5).unwrap().accounted,
        before
    );
    f.ledger.fixed_inbox_outcome(slot, true).unwrap();
    let kept = f.ledger.measured_resource_usage(5).unwrap().accounted;
    assert!(kept.sql.total < before.sql.total);
    drop(f.ledger);
    f.ledger = Ledger::open(&f.layout, &mut OsEntropy).unwrap();
    assert_eq!(f.ledger.fixed_read_object(slot).unwrap().body, body);
}
#[test]
fn nonce_offers_are_owner_authenticated_table_bound_and_have_no_payment() {
    use crate::motion::nonce_window::{Descriptor, Offer, Scope};
    let mut f = fixture();
    let secp = Secp256k1::new();
    let mut pair = [0; 66];
    pair[..33].copy_from_slice(
        &PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[6; 32]).unwrap()).serialize(),
    );
    pair[33..].copy_from_slice(
        &PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[7; 32]).unwrap()).serialize(),
    );
    let mut offer = Offer {
        descriptor: Descriptor {
            scope: Scope {
                wallet: [1; 32],
                configuration: [2; 32],
                owner: f.owners[1].serialize(),
                proposer: 4,
                scheme: Scheme::Frost,
            },
            installation: [8; 32],
            generation: 1,
            salt: [9; 32],
            count: 1,
        },
        nonces: vec![pair],
        signature: [0; 64],
    };
    let bad = candidate(
        &f,
        1,
        sign_protocol::encode_offer(&offer).unwrap(),
        Txid::all_zeros(),
        1000,
    );
    assert_eq!(
        f.ledger.fixed_intake(bad, 5, 1000),
        Err(LedgerError::ContextMismatch)
    );
    assert!(f.ledger.fixed_ready_objects(0, 20).unwrap().is_empty());
    offer.signature = f.keys[1].sign(&offer.commitment().unwrap()).unwrap();
    let body = sign_protocol::encode_offer(&offer).unwrap();
    assert_eq!(sign_protocol::decode_offer(&body).unwrap(), offer);
    let payload = Payload::FixedSigning {
        wallet_id: [1; 32],
        unsigned_txid: Txid::all_zeros(),
        body: body.clone(),
    };
    assert_eq!(payload.proposal_txid(), None);
    assert_eq!(
        payload.encode().unwrap().len(),
        crate::envelope::payload::CLASSES[0]
    );
    let good = candidate(&f, 1, body, Txid::all_zeros(), 1001);
    assert_eq!(f.ledger.fixed_intake(good, 5, 1001).unwrap(), Intake::Added);
    assert!(f.ledger.motion(&Txid::all_zeros()).unwrap().is_none());
}

#[test]
fn a_missing_dependency_rotates_behind_the_same_authors_other_work() {
    let mut f = fixture();
    let txid = Txid::from_byte_array([3; 32]);
    let first = candidate(&f, 0, approval(0, 1), txid, 1000);
    let a = first.slot;
    let second = candidate(&f, 0, approval(0, 2), txid, 1001);
    let b = second.slot;
    f.ledger.fixed_intake(first, 5, 1000).unwrap();
    f.ledger.fixed_intake(second, 5, 1001).unwrap();
    assert_eq!(f.ledger.fixed_ready_objects(19, 20).unwrap(), vec![a]);
    f.ledger.fixed_defer_object(a).unwrap();
    assert_eq!(f.ledger.fixed_ready_objects(19, 20).unwrap(), vec![b]);
    f.ledger.fixed_defer_object(b).unwrap();
    assert_eq!(f.ledger.fixed_ready_objects(19, 20).unwrap(), vec![a]);
}

/// FR15. One genuine one-pair offer from `author` for proposer 4 (this
/// fixture's seat), sealed once by its author at `sealed_at`. A forwarded copy
/// carries these exact seal bytes; only the outer wrap, which the store never
/// sees, would differ.
fn offer_seal(
    f: &Fixture,
    author: usize,
    installation: u8,
    generation: u64,
    sealed_at: u64,
) -> Vec<u8> {
    use crate::motion::nonce_window::{Descriptor, Offer, Scope};
    let secp = Secp256k1::new();
    let k = u8::try_from(generation % 100).unwrap();
    let point = |s: u8| {
        PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[s; 32]).unwrap()).serialize()
    };
    let mut pair = [0; 66];
    pair[..33].copy_from_slice(&point(20 + 2 * k));
    pair[33..].copy_from_slice(&point(21 + 2 * k));
    let mut offer = Offer {
        descriptor: Descriptor {
            scope: Scope {
                wallet: [1; 32],
                configuration: [2; 32],
                owner: f.owners[author].serialize(),
                proposer: 4,
                scheme: Scheme::Frost,
            },
            installation: [installation; 32],
            generation,
            salt: [0x80 | generation as u8; 32],
            count: 1,
        },
        nonces: vec![pair],
        signature: [0; 64],
    };
    offer.signature = f.keys[author].sign(&offer.commitment().unwrap()).unwrap();
    let payload = Payload::FixedSigning {
        wallet_id: [1; 32],
        unsigned_txid: Txid::all_zeros(),
        body: sign_protocol::encode_offer(&offer).unwrap(),
    };
    crate::envelope::build::build_seal(
        &f.stream,
        &f.keys[author],
        &payload,
        &[1; 32],
        sealed_at,
        &mut Fixed,
    )
    .unwrap()
}

/// The seal reaching seat 4 at local time `at`, then the promotion a member
/// runs once per turn.
fn offer_arrives(f: &mut Fixture, seal: &[u8], at: u64, promote: bool) -> Intake {
    let opened = crate::envelope::open::open_seal(&f.stream, &[1; 32], seal).unwrap();
    let table = Table {
        wallet: [1; 32],
        configuration: [2; 32],
        scheme: Scheme::Frost,
        owners: &f.owners,
        local: Some(4),
    };
    let c = Candidate::prepare(&opened, &table).unwrap().unwrap();
    let slot = c.slot;
    let intake = f.ledger.fixed_intake(c, 5, at).unwrap();
    if promote && intake == Intake::Added {
        f.ledger.fixed_promote_offer(slot).unwrap();
    }
    intake
}

fn offer_window(f: &Fixture, seal: &[u8]) -> [u8; 16] {
    let opened = crate::envelope::open::open_seal(&f.stream, &[1; 32], seal).unwrap();
    let Payload::FixedSigning { body, .. } = opened.payload else {
        panic!("an offer")
    };
    sign_protocol::decode_offer(&body).unwrap().descriptor.id()
}

fn held_windows(f: &Fixture, author: u8) -> std::collections::BTreeSet<[u8; 16]> {
    f.ledger
        .fixed_held_offers()
        .unwrap()
        .into_iter()
        .filter(|(seat, _, _)| *seat == author)
        .map(|(_, offer, _)| offer.descriptor.id())
        .collect()
}

fn pending_offers(f: &Fixture, author: u8) -> usize {
    f.ledger
        .connection()
        .query_row(
            "SELECT COUNT(*) FROM fixed_inbox_slots WHERE author=?1 AND kind=3 AND state=0",
            [author],
            |r| r.get(0),
        )
        .unwrap()
}

/// Seat 1 supplied proposer 4 from an earlier installation (7), then restored
/// and supplied four windows from its current one (8), whose generations
/// start again at 1. Any member can send seat 1's genuine earlier seals again.
/// Keeping offers by arrival let each copy evict a current window; ranked by
/// what seat 1 signed, they never can.
#[test]
fn fr15_forwarded_old_offers_do_not_evict_an_authors_current_offers() {
    let mut f = fixture();
    let old: Vec<_> = (1..=8)
        .map(|g| offer_seal(&f, 1, 7, g, 1_000 + g))
        .collect();
    for (i, seal) in old.iter().enumerate() {
        assert_eq!(
            offer_arrives(&mut f, seal, 1_000 + i as u64, true),
            Intake::Added
        );
    }
    let current: Vec<_> = (1..=4)
        .map(|g| offer_seal(&f, 1, 8, g, 2_000 + g))
        .collect();
    for (i, seal) in current.iter().enumerate() {
        assert_eq!(
            offer_arrives(&mut f, seal, 2_000 + i as u64, true),
            Intake::Added
        );
    }
    let want = current
        .iter()
        .map(|s| offer_window(&f, s))
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        held_windows(&f, 1),
        want,
        "fixture: the current installation's offers are held"
    );
    let charged = |f: &Fixture| -> u64 {
        f.ledger
            .connection()
            .query_row(
                "SELECT COALESCE(SUM(bytes),0) FROM peer_sql_charges WHERE owner=1",
                [],
                |r| r.get(0),
            )
            .unwrap()
    };
    let before = charged(&f);
    for (i, seal) in old.iter().enumerate() {
        assert_eq!(
            offer_arrives(&mut f, seal, 3_000 + i as u64, true),
            Intake::Stale,
            "an older offer than every kept one is refused on arrival"
        );
    }
    assert_eq!(
        held_windows(&f, 1),
        want,
        "FR15: forwarded old offers evicted the author's current offers"
    );
    assert_eq!(
        pending_offers(&f, 1),
        0,
        "nothing forwarded waits in the author's queue"
    );
    assert_eq!(
        charged(&f),
        before,
        "a refused copy costs its author nothing"
    );
}

/// Promotion keeps the author's newest four by what it signed, whatever
/// order they arrived in.
#[test]
fn fr15_promotion_keeps_the_newest_windows_whatever_order_they_arrived_in() {
    let mut f = fixture();
    let newer: Vec<_> = (12..=14)
        .map(|g| offer_seal(&f, 1, 8, g, 2_000 + g))
        .collect();
    for (i, seal) in newer.iter().enumerate() {
        assert_eq!(
            offer_arrives(&mut f, seal, 2_000 + i as u64, true),
            Intake::Added
        );
    }
    let older = offer_seal(&f, 1, 8, 5, 1_500);
    assert_eq!(
        offer_arrives(&mut f, &older, 3_000, true),
        Intake::Added,
        "a fourth place is free"
    );
    let newest = offer_seal(&f, 1, 8, 15, 2_015);
    assert_eq!(offer_arrives(&mut f, &newest, 3_001, true), Intake::Added);
    let want = newer
        .iter()
        .chain([&newest])
        .map(|s| offer_window(&f, s))
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        held_windows(&f, 1),
        want,
        "the older window goes, not the one received first"
    );
}

/// After an owner restores, its earlier installation's windows are dead on
/// the owner. The proposer allocates from the newest installation first,
/// even though it received the old windows first.
#[test]
fn fr15_a_restored_owners_new_installation_is_allocated_first() {
    let mut f = fixture();
    let old: Vec<_> = (1..=2)
        .map(|g| offer_seal(&f, 1, 7, g, 1_000 + g))
        .collect();
    let new: Vec<_> = (1..=2)
        .map(|g| offer_seal(&f, 1, 8, g, 2_000 + g))
        .collect();
    for (i, seal) in old.iter().chain(new.iter()).enumerate() {
        assert_eq!(
            offer_arrives(&mut f, seal, 1_000 + i as u64, true),
            Intake::Added
        );
    }
    let order = f
        .ledger
        .fixed_held_offers()
        .unwrap()
        .into_iter()
        .map(|(_, offer, _)| offer.descriptor.installation[0])
        .collect::<Vec<_>>();
    assert_eq!(
        order,
        vec![8, 8, 7, 7],
        "the restored owner's live windows come first"
    );
}

/// The same copies sent faster than this device promotes. They must not take
/// seat 1's pending offer places, so its genuine next window still gets in.
#[test]
fn fr15_forwarded_old_offers_cannot_fill_the_authors_pending_offer_slots() {
    let mut f = fixture();
    let old: Vec<_> = (1..=8)
        .map(|g| offer_seal(&f, 1, 7, g, 1_000 + g))
        .collect();
    for (i, seal) in old.iter().enumerate() {
        offer_arrives(&mut f, seal, 1_000 + i as u64, true);
    }
    let current: Vec<_> = (1..=4)
        .map(|g| offer_seal(&f, 1, 8, g, 2_000 + g))
        .collect();
    for (i, seal) in current.iter().enumerate() {
        offer_arrives(&mut f, seal, 2_000 + i as u64, true);
    }
    for (i, seal) in old.iter().enumerate() {
        offer_arrives(&mut f, seal, 3_000 + i as u64, false);
    }
    let next = offer_seal(&f, 1, 8, 5, 3_050);
    assert_eq!(
        offer_arrives(&mut f, &next, 3_100, false),
        Intake::Added,
        "FR15: forwarded old offers took the author's pending offer places"
    );
}

/// A genuine window of the current installation that this device never
/// received carries a lower generation than every held one. Arriving late
/// does not make it newer.
#[test]
fn fr15_a_never_seen_older_window_does_not_displace_newer_ones_of_the_same_installation() {
    let mut f = fixture();
    let current: Vec<_> = (11..=14)
        .map(|g| offer_seal(&f, 1, 8, g, 2_000 + g))
        .collect();
    for (i, seal) in current.iter().enumerate() {
        offer_arrives(&mut f, seal, 2_000 + i as u64, true);
    }
    let older = offer_seal(&f, 1, 8, 5, 1_500);
    offer_arrives(&mut f, &older, 3_000, true);
    let want = current
        .iter()
        .map(|s| offer_window(&f, s))
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        held_windows(&f, 1),
        want,
        "an older window of the same installation displaced a newer one"
    );
}

/// Eight pending offers of the author's current installation fill its queue.
/// A newer one still gets in, in place of the oldest waiting one; an older one
/// does not.
#[test]
fn fr15_a_full_pending_queue_makes_room_for_the_authors_newest_offer() {
    let mut f = fixture();
    let waiting: Vec<_> = (21..=28)
        .map(|g| offer_seal(&f, 1, 8, g, 2_000 + g))
        .collect();
    for (i, seal) in waiting.iter().enumerate() {
        assert_eq!(
            offer_arrives(&mut f, seal, 2_000 + i as u64, false),
            Intake::Added
        );
    }
    assert_eq!(pending_offers(&f, 1), 8);
    let newest = offer_seal(&f, 1, 8, 30, 2_100);
    assert_eq!(
        offer_arrives(&mut f, &newest, 2_100, false),
        Intake::Added,
        "FR15: a full queue of older offers refused the author's newest one"
    );
    assert_eq!(pending_offers(&f, 1), 8);
    let older = offer_seal(&f, 1, 8, 20, 1_990);
    assert_ne!(offer_arrives(&mut f, &older, 2_200, false), Intake::Added);
    assert_eq!(pending_offers(&f, 1), 8);
}
