use super::*;
use crate::envelope::tally::Original;
use crate::motion::{tally_checkpoint::Checkpoint, tally_codec::Id};
use crate::store::blob_format::{BlobRef, Kind};
use crate::{
    crypto::stream::{Plane, PublisherKey, StreamKey},
    envelope::tally,
    motion::{
        tally_checkpoint::{Delta, Window},
        tally_policy::Policy,
    },
    socket::{
        event,
        seams::{Entropy, StreamSigner},
    },
    store::{
        orderings::{Ledger, LedgerError},
        proposal_journal::{JournalIndex, Record as Journal},
    },
    table::{member::OsEntropy, seams::StoreLayout},
};
use bitcoin::{
    hex::FromHex,
    secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey},
};
use serde_json::Value;
use std::{
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
};

struct Signer(SecretKey);
impl StreamSigner for Signer {
    fn public(&self) -> XOnlyPublicKey {
        self.0.x_only_public_key(&Secp256k1::new()).0
    }
    fn sign(&self, digest: &Id) -> Option<[u8; 64]> {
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
fn secret(n: u32) -> SecretKey {
    let mut b = [0; 32];
    b[28..].copy_from_slice(&n.to_be_bytes());
    SecretKey::from_slice(&b).unwrap()
}
struct Random(u8);
impl Entropy for Random {
    fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
        self.0 = self.0.wrapping_add(1);
        bytes.fill(self.0);
        Some(())
    }
}
struct Fixture {
    policy: Policy,
    state: Checkpoint,
    stream: StreamKey,
    member: Signer,
    publisher: PublisherKey,
}
impl Fixture {
    fn new() -> Self {
        let f: Value =
            serde_json::from_str(include_str!("../../tests/fixtures/tally/p0-vectors.json"))
                .unwrap();
        let raw = |name| Vec::<u8>::from_hex(f["profiles"][0][name].as_str().unwrap()).unwrap();
        let policy = Policy::decode(&raw("policy_bytes")).unwrap();
        let mut state = Checkpoint::decode(&raw("checkpoint_bytes")).unwrap();
        state.windows[0].unavailable = 0;
        state.delta.clear();
        state.context = [0; 32];
        state.plan = [0; 32];
        let stream = StreamKey::derive(Plane::Table, &[52; 32], &policy.wallet).unwrap();
        let publisher = PublisherKey::derive(&secret(2001), &[73; 32], &policy.wallet).unwrap();
        Self {
            policy,
            state,
            stream,
            member: Signer(secret(1001)),
            publisher,
        }
    }
    fn original(&self, state: &Checkpoint, entropy: u8) -> Original {
        let minted = tally::build_original(
            &self.stream,
            &self.policy,
            1,
            &self.member,
            &self.publisher,
            state,
            &mut Random(entropy),
        )
        .unwrap();
        tally::open_original(
            &minted.event,
            &self.stream,
            &self.policy,
            1,
            self.publisher.public(),
            event::Window {
                table_created: 1,
                backdate_margin: 0,
                now: u64::from(state.timestamp),
            },
        )
        .unwrap()
    }
    fn scope(&self) -> Scope {
        (self.policy.id().unwrap(), self.state.owner)
    }
}
fn successor(previous: &Checkpoint, mask: u32) -> Checkpoint {
    let mut c = previous.clone();
    c.sequence += 1;
    c.timestamp += 1;
    c.previous = previous.digest().unwrap();
    c.attempt[0] = c.attempt[0].wrapping_add(1);
    c.windows[0].unavailable = mask;
    c.delta = if mask == 0 {
        vec![]
    } else {
        vec![Delta {
            header: c.windows[0].header,
            mask,
        }]
    };
    c.context = if mask == 0 { [0; 32] } else { [11; 32] };
    c.plan = c.context;
    c
}
struct Root(PathBuf);
impl Root {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "tally-checkpoint-store-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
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
fn head(f: &Fixture, c: &Checkpoint) -> Head {
    let o = f.original(c, 1);
    head_from_original(
        &o,
        BlobRef {
            history: [1; 32],
            execution: Head::execution(o.id()),
            kind: Kind::TallyCheckpoint,
            length: (super::super::signing_blobs::HEADER + o.event().len()) as u32,
            digest: [2; 32],
        },
    )
    .unwrap()
}

#[test]
fn tally_checkpoint_prepared_and_confirmed_survive_restart_as_separate_facts() {
    let f = Fixture::new();
    let root = Root::new();
    let layout = root.layout();
    let mut l = Ledger::open(&layout, &mut OsEntropy).unwrap();
    let o = f.original(&f.state, 1);
    let h = l.prepare_tally_checkpoint(&o).unwrap();
    assert!(l
        .tally_checkpoint_slot(f.scope())
        .unwrap()
        .confirmed
        .is_none());
    drop(l);
    let mut l = Ledger::open(&layout, &mut OsEntropy).unwrap();
    assert_eq!(l.tally_checkpoint_event(&h).unwrap(), o.event());
    assert!(l
        .tally_checkpoint_slot(f.scope())
        .unwrap()
        .confirmed
        .is_none());
    l.record_tally_confirmation(f.scope(), o.id()).unwrap();
    let at = l.with_journal_index(|i| Ok(i.next_sequence)).unwrap();
    l.prepare_tally_checkpoint(&o).unwrap();
    l.record_tally_confirmation(f.scope(), o.id()).unwrap();
    assert_eq!(l.with_journal_index(|i| Ok(i.next_sequence)).unwrap(), at);
    assert!(l.checkpoint_journal_for_test().unwrap());
    drop(l);
    let l = Ledger::open(&layout, &mut OsEntropy).unwrap();
    let slot = l.tally_checkpoint_slot(f.scope()).unwrap();
    assert_eq!(slot.prepared, slot.confirmed);
    assert_eq!(slot.confirmed.unwrap().event(), o.id());
}

fn checkpoint_written(
    flight: &mut crate::store::orderings::CheckpointFlight,
    ledger: &mut Ledger,
) -> Result<Head, LedgerError> {
    let until = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        match flight.poll() {
            std::task::Poll::Ready(result) => return result?.complete(ledger),
            std::task::Poll::Pending => {
                assert!(std::time::Instant::now() < until);
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        }
    }
}

#[test]
fn tally_checkpoint_owned_write_fences_reads_until_original_receipt_is_adopted() {
    let f = Fixture::new();
    let root = Root::new();
    let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    let original = f.original(&f.state, 1);
    let (lane, observed, release) = crate::store::orderings::journal_worker::Reservation::gated();
    let mut flight = ledger
        .prepare_checkpoint_write(&original, true)
        .unwrap()
        .dispatch(lane);
    observed
        .recv_timeout(std::time::Duration::from_secs(2))
        .unwrap();
    for _ in 0..20 {
        assert!(flight.poll().is_pending());
        assert_eq!(ledger.ensure_usable(), Err(LedgerError::Pending));
        assert!(ledger.tally_checkpoint_slot(f.scope()).is_err());
    }
    release.send(()).unwrap();
    let head = checkpoint_written(&mut flight, &mut ledger).unwrap();
    assert!(matches!(
        flight.poll(),
        std::task::Poll::Ready(Err(LedgerError::ReopenRequired))
    ));
    assert_eq!(
        ledger.tally_checkpoint_event(&head).unwrap(),
        original.event()
    );
    let slot = ledger.tally_checkpoint_slot(f.scope()).unwrap();
    assert_eq!(slot.prepared.as_ref().unwrap().event(), original.id());
    assert!(slot.confirmed.is_none());
    drop(ledger);
    let reopened = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    assert_eq!(
        reopened.tally_checkpoint_event(&head).unwrap(),
        original.event()
    );
}

#[test]
fn tally_checkpoint_write_failure_never_creates_a_receipt_or_confirmation() {
    let f = Fixture::new();
    let root = Root::new();
    let layout = root.layout();
    let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    let original = f.original(&f.state, 1);
    let (lane, observed, release) = crate::store::orderings::journal_worker::Reservation::gated();
    let mut flight = ledger
        .prepare_checkpoint_write(&original, true)
        .unwrap()
        .dispatch(lane);
    observed
        .recv_timeout(std::time::Duration::from_secs(2))
        .unwrap();
    let held = layout.log.with_extension("held");
    std::fs::rename(&layout.log, &held).unwrap();
    release.send(()).unwrap();
    assert_eq!(
        checkpoint_written(&mut flight, &mut ledger),
        Err(LedgerError::ReopenRequired)
    );
    assert_eq!(ledger.ensure_usable(), Err(LedgerError::ReopenRequired));
    std::fs::rename(&held, &layout.log).unwrap();
    drop(ledger);
    let reopened = Ledger::open(&layout, &mut OsEntropy).unwrap();
    let slot = reopened.tally_checkpoint_slot(f.scope()).unwrap();
    assert!(slot.prepared.is_none() && slot.confirmed.is_none());
}

#[test]
fn tally_checkpoint_receipt_cannot_be_adopted_by_another_store_owner() {
    let f = Fixture::new();
    let root = Root::new();
    let other = Root::new();
    let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    let mut foreign = Ledger::open(&other.layout(), &mut OsEntropy).unwrap();
    let original = f.original(&f.state, 1);
    let written = ledger
        .prepare_checkpoint_write(&original, true)
        .unwrap()
        .write();
    assert_eq!(
        written.complete(&mut foreign),
        Err(LedgerError::ContextMismatch)
    );
    assert!(foreign.ensure_usable().is_ok());
    assert_eq!(ledger.ensure_usable(), Err(LedgerError::ReopenRequired));
    drop(ledger);
    let ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    assert_eq!(
        ledger
            .tally_checkpoint_slot(f.scope())
            .unwrap()
            .prepared
            .unwrap()
            .event(),
        original.id()
    );
}

#[test]
fn tally_checkpoint_wrong_or_unprepared_confirmation_never_promotes_evidence() {
    let f = Fixture::new();
    let root = Root::new();
    let mut l = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    let o = f.original(&f.state, 1);
    l.observe_tally_checkpoint(&o).unwrap();
    assert!(l.record_tally_confirmation(f.scope(), o.id()).is_err());
    let next = successor(&f.state, 1);
    let o = f.original(&next, 2);
    l.prepare_tally_checkpoint(&o).unwrap();
    assert!(l.record_tally_confirmation(f.scope(), [7; 32]).is_err());
    assert!(l
        .tally_checkpoint_slot(f.scope())
        .unwrap()
        .confirmed
        .is_none());
    let later = successor(&next, 3);
    l.observe_tally_checkpoint(&f.original(&later, 3)).unwrap();
    assert!(l.record_tally_confirmation(f.scope(), o.id()).is_err());
    assert!(
        l.prepare_tally_checkpoint(&o).is_err(),
        "stale prepared bytes cannot become a valid retry"
    );
}

#[test]
fn tally_confirmation_owned_write_requires_its_durable_receipt() {
    let f = Fixture::new();
    let root = Root::new();
    let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    let original = f.original(&f.state, 1);
    ledger.prepare_tally_checkpoint(&original).unwrap();
    let (lane, observed, release) = crate::store::orderings::journal_worker::Reservation::gated();
    let mut flight = ledger
        .prepare_checkpoint_confirmation(f.scope(), original.id())
        .unwrap()
        .dispatch(lane);
    observed
        .recv_timeout(std::time::Duration::from_secs(2))
        .unwrap();
    for _ in 0..20 {
        assert!(flight.poll().is_pending());
        assert_eq!(ledger.ensure_usable(), Err(LedgerError::Pending));
        assert!(ledger.tally_checkpoint_slot(f.scope()).is_err());
    }
    release.send(()).unwrap();
    let head = checkpoint_written(&mut flight, &mut ledger).unwrap();
    let slot = ledger.tally_checkpoint_slot(f.scope()).unwrap();
    assert_eq!(slot.prepared, slot.confirmed);
    assert_eq!(slot.confirmed.unwrap().event(), original.id());
    drop(ledger);
    let reopened = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    assert_eq!(
        reopened
            .tally_checkpoint_slot(f.scope())
            .unwrap()
            .confirmed
            .unwrap()
            .event(),
        original.id()
    );
    assert_eq!(
        reopened.tally_checkpoint_event(&head).unwrap(),
        original.event()
    );
}

#[test]
fn tally_confirmation_write_failure_preserves_prepared_without_confirmation() {
    let f = Fixture::new();
    let root = Root::new();
    let layout = root.layout();
    let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    let original = f.original(&f.state, 1);
    ledger.prepare_tally_checkpoint(&original).unwrap();
    let (lane, observed, release) = crate::store::orderings::journal_worker::Reservation::gated();
    let mut flight = ledger
        .prepare_checkpoint_confirmation(f.scope(), original.id())
        .unwrap()
        .dispatch(lane);
    observed
        .recv_timeout(std::time::Duration::from_secs(2))
        .unwrap();
    let held = layout.log.with_extension("held");
    std::fs::rename(&layout.log, &held).unwrap();
    release.send(()).unwrap();
    assert_eq!(
        checkpoint_written(&mut flight, &mut ledger),
        Err(LedgerError::ReopenRequired)
    );
    assert_eq!(ledger.ensure_usable(), Err(LedgerError::ReopenRequired));
    std::fs::rename(&held, &layout.log).unwrap();
    drop(ledger);
    let reopened = Ledger::open(&layout, &mut OsEntropy).unwrap();
    let slot = reopened.tally_checkpoint_slot(f.scope()).unwrap();
    assert_eq!(slot.prepared.unwrap().event(), original.id());
    assert!(slot.confirmed.is_none());
}

#[test]
fn tally_checkpoint_authenticated_forks_are_durably_held_even_when_operation_refuses() {
    let f = Fixture::new();
    for case in 0..5 {
        let root = Root::new();
        let layout = root.layout();
        let mut l = Ledger::open(&layout, &mut OsEntropy).unwrap();
        let burned = successor(&f.state, 5);
        l.observe_tally_checkpoint(&f.original(&burned, 1)).unwrap();
        let mut bad = successor(&burned, 7);
        match case {
            0 => bad = burned.clone(), // Same sequence/state, different encrypted original EVENT.
            1 => {
                bad.windows[0].unavailable = 1;
                bad.delta[0].mask = 1;
            }
            2 => bad.timestamp = burned.timestamp,
            3 => bad.previous = [99; 32],
            4 => bad.windows[0].count = 31,
            _ => unreachable!(),
        }
        assert_eq!(
            l.observe_tally_checkpoint(&f.original(&bad, 33)),
            Err(LedgerError::ContextMismatch)
        );
        assert!(l
            .tally_checkpoint_slot(f.scope())
            .unwrap()
            .conflict
            .is_some());
        l.checkpoint_journal_for_test().unwrap();
        drop(l);
        let mut l = Ledger::open(&layout, &mut OsEntropy).unwrap();
        let slot = l.tally_checkpoint_slot(f.scope()).unwrap();
        assert_eq!(
            slot.observed.unwrap().checkpoint().unwrap().windows[0].unavailable,
            5
        );
        assert!(slot.conflict.is_some());
        assert!(l
            .prepare_tally_checkpoint(&f.original(&successor(&burned, 7), 44))
            .is_err());
    }
}

#[test]
fn tally_checkpoint_lower_consistent_reads_cannot_erase_observed_burns_or_retirement() {
    let f = Fixture::new();
    let root = Root::new();
    let mut l = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    let burn = successor(&f.state, 1);
    let higher = f.original(&burn, 1);
    l.observe_tally_checkpoint(&higher).unwrap();
    let old = f.original(&f.state, 2);
    assert_eq!(
        l.observe_tally_checkpoint(&old).unwrap().event(),
        higher.id()
    );
    let mut retired = successor(&burn, 1);
    retired.windows.clear();
    retired.delta.clear();
    retired.plan = [0; 32];
    retired.context = [0; 32];
    let retired = f.original(&retired, 3);
    l.observe_tally_checkpoint(&retired).unwrap();
    l.observe_tally_checkpoint(&old).unwrap();
    assert!(l
        .tally_checkpoint_slot(f.scope())
        .unwrap()
        .observed
        .unwrap()
        .checkpoint()
        .unwrap()
        .windows
        .is_empty());
}

#[test]
fn tally_checkpoint_pending_local_burns_must_be_preserved_in_a_successor() {
    let f = Fixture::new();
    let root = Root::new();
    let mut l = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    let first = f.original(&f.state, 1);
    l.prepare_tally_checkpoint(&first).unwrap();
    l.record_tally_confirmation(f.scope(), first.id()).unwrap();
    let pending = successor(&f.state, 1);
    l.prepare_tally_checkpoint(&f.original(&pending, 2))
        .unwrap();
    let next = successor(&pending, 3);
    l.prepare_tally_checkpoint(&f.original(&next, 3)).unwrap();
    let slot = l.tally_checkpoint_slot(f.scope()).unwrap();
    assert_eq!(slot.confirmed.unwrap().event(), first.id());
    assert_eq!(
        slot.prepared.unwrap().checkpoint().unwrap().windows[0].unavailable,
        3
    );
    let bad = successor(&next, 2);
    assert!(l.prepare_tally_checkpoint(&f.original(&bad, 4)).is_err());
    assert!(l
        .tally_checkpoint_slot(f.scope())
        .unwrap()
        .conflict
        .is_some());
}

#[test]
fn tally_checkpoint_maximum_record_fits_existing_journal_and_refuses_truncation() {
    let f = Fixture::new();
    let mut c = f.state.clone();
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
    c.context = [7; 32];
    c.plan = [8; 32];
    let h = head(&f, &c);
    for record in [
        Record::Prepared(h.clone()),
        Record::Observed(h.clone()),
        Record::Conflict(h),
        Record::Confirmed {
            scope: f.scope(),
            event: [3; 32],
        },
    ] {
        let encoded = record.encode().unwrap();
        assert!(encoded.len() <= crate::store::log::MAX_PAYLOAD_BYTES);
        assert_eq!(Record::decode(&encoded).unwrap(), record);
        assert_eq!(
            Journal::decode(&encoded),
            Some(Journal::TallyCheckpoint(record))
        );
        for n in 0..encoded.len() {
            assert!(Record::decode(&encoded[..n]).is_err());
        }
        let mut trailing = encoded;
        trailing.push(0);
        assert!(Record::decode(&trailing).is_err());
    }
}

#[test]
fn tally_checkpoint_rotations_bound_objects_and_missing_cache_preserves_negative_state() {
    let f = Fixture::new();
    let root = Root::new();
    let layout = root.layout();
    let mut l = Ledger::open(&layout, &mut OsEntropy).unwrap();
    let mut state = f.state.clone();
    for n in 1..=40 {
        l.observe_tally_checkpoint(&f.original(&state, n)).unwrap();
        assert!(
            std::fs::read_dir(layout.signing.join("objects"))
                .unwrap()
                .count()
                <= 1
        );
        state = successor(&state, 1);
    }
    let before = l.tally_checkpoint_slot(f.scope()).unwrap();
    l.checkpoint_journal_for_test().unwrap();
    drop(l);
    std::fs::remove_dir_all(&layout.signing).unwrap();
    let mut l = Ledger::open(&layout, &mut OsEntropy).unwrap();
    assert_eq!(l.tally_checkpoint_slot(f.scope()).unwrap(), before);
    assert!(l
        .tally_checkpoint_event(before.observed.as_ref().unwrap())
        .is_err());
    assert!(
        l.checkpoint_journal_for_test().unwrap(),
        "negative evidence survives missing cached originals"
    );
}

#[test]
fn tally_checkpoint_fold_rejects_conflict_erasure_and_cross_scope_snapshot_aliases() {
    let f = Fixture::new();
    let mut index = Index::default();
    let first = head(&f, &f.state);
    index.absorb(&Record::Prepared(first.clone())).unwrap();
    let before = index.clone();
    assert!(index
        .absorb(&Record::Confirmed {
            scope: ([0; 32], f.state.owner),
            event: first.event()
        })
        .is_none());
    assert_eq!(index, before);
    let raw = serde_json::to_vec(&index).unwrap();
    let decoded: Index = serde_json::from_slice(&raw).unwrap();
    assert!(decoded.valid());
    let mut invalid = decoded;
    let slot = invalid.slots.remove(&f.scope()).unwrap();
    invalid.slots.insert(([7; 32], f.state.owner), slot);
    assert!(!invalid.valid());
    let mut journal = JournalIndex::empty();
    journal
        .absorb(Journal::TallyCheckpoint(Record::Prepared(first)))
        .unwrap();
    let snapshot = crate::store::journal_state::encode(&journal).unwrap();
    assert_eq!(
        crate::store::journal_state::decode(&snapshot)
            .unwrap()
            .tally_checkpoints,
        journal.tally_checkpoints
    );
}

#[cfg(any(test, feature = "test-support"))]
#[test]
fn tally_checkpoint_crash_child() {
    let Ok(path) = std::env::var("TALLY_CHECKPOINT_CHILD_ROOT") else {
        return;
    };
    let f = Fixture::new();
    let layout = StoreLayout::beside(std::path::Path::new(&path), "member");
    let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    let o = f.original(&f.state, 1);
    if std::env::var_os("TALLY_CHECKPOINT_ASYNC").is_some() {
        let lane = crate::store::orderings::journal_worker::Reservation::new().unwrap();
        let mut flight = ledger
            .prepare_checkpoint_write(&o, true)
            .unwrap()
            .dispatch(lane);
        checkpoint_written(&mut flight, &mut ledger).unwrap();
    } else {
        ledger.prepare_tally_checkpoint(&o).unwrap();
    }
    if std::env::var_os("TALLY_CONFIRMATION_ASYNC").is_some() {
        let lane = crate::store::orderings::journal_worker::Reservation::new().unwrap();
        let mut flight = ledger
            .prepare_checkpoint_confirmation(f.scope(), o.id())
            .unwrap()
            .dispatch(lane);
        checkpoint_written(&mut flight, &mut ledger).unwrap();
    } else {
        ledger.record_tally_confirmation(f.scope(), o.id()).unwrap();
    }
    panic!("requested cut was not reached");
}

#[cfg(any(test, feature = "test-support"))]
#[test]
fn tally_confirmation_async_process_death_preserves_exact_confirmed_fact() {
    use crate::table::cut::Cut;
    use std::{
        os::unix::process::ExitStatusExt,
        process::{Command, Stdio},
    };
    let f = Fixture::new();
    let root = Root::new();
    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "store::tally_checkpoints::tests::tally_checkpoint_crash_child",
            "--nocapture",
        ])
        .env("TALLY_CHECKPOINT_CHILD_ROOT", &root.0)
        .env("TALLY_CHECKPOINT_ASYNC", "1")
        .env("TALLY_CONFIRMATION_ASYNC", "1")
        .env(Cut::VARIABLE, Cut::TallyCheckpointConfirmed.name())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert_eq!(status.signal(), Some(9));
    let reopened = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    let slot = reopened.tally_checkpoint_slot(f.scope()).unwrap();
    assert_eq!(slot.prepared, slot.confirmed);
    let confirmed = slot.confirmed.unwrap();
    let original = f.original(&f.state, 1);
    assert_eq!(confirmed.event(), original.id());
    assert_eq!(
        reopened.tally_checkpoint_event(&confirmed).unwrap(),
        original.event()
    );
}

#[cfg(any(test, feature = "test-support"))]
#[test]
fn tally_checkpoint_process_death_preserves_prepared_confirmed_distinction() {
    use crate::table::cut::Cut;
    use std::{
        os::unix::process::ExitStatusExt,
        process::{Command, Stdio},
    };
    let f = Fixture::new();
    for cut in [
        Cut::TallyCheckpointStored,
        Cut::TallyCheckpointRecorded,
        Cut::TallyCheckpointConfirmed,
    ] {
        let root = Root::new();
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "store::tally_checkpoints::tests::tally_checkpoint_crash_child",
                "--nocapture",
            ])
            .env("TALLY_CHECKPOINT_CHILD_ROOT", &root.0)
            .env(Cut::VARIABLE, cut.name())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert_eq!(status.signal(), Some(9), "{cut:?}");
        let l = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
        let slot = l.tally_checkpoint_slot(f.scope()).unwrap();
        assert_eq!(slot.prepared.is_some(), cut != Cut::TallyCheckpointStored);
        assert_eq!(
            slot.confirmed.is_some(),
            cut == Cut::TallyCheckpointConfirmed
        );
        if let Some(h) = slot.prepared {
            l.tally_checkpoint_event(&h).unwrap();
        }
    }
}

#[test]
fn tally_checkpoint_policy_change_cannot_clear_an_owner_conflict_hold() {
    let mut f = Fixture::new();
    let root = Root::new();
    let mut l = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    l.observe_tally_checkpoint(&f.original(&f.state, 1))
        .unwrap();
    assert!(l
        .observe_tally_checkpoint(&f.original(&f.state, 2))
        .is_err());
    assert!(l.tally_checkpoint_hold(f.state.owner).unwrap());
    f.policy.timing = crate::motion::tally_policy::Timing::from_interval(30).unwrap();
    f.state.policy = f.policy.id().unwrap();
    f.state.windows[0].header = [91; 32];
    let new = f.original(&f.state, 3);
    l.observe_tally_checkpoint(&new).unwrap();
    assert!(l.prepare_tally_checkpoint(&new).is_err());
    assert!(l.record_tally_confirmation(f.scope(), new.id()).is_err());
}

#[test]
fn tally_checkpoint_scope_quota_refuses_before_creating_another_object() {
    let mut f = Fixture::new();
    let root = Root::new();
    let layout = root.layout();
    let mut l = Ledger::open(&layout, &mut OsEntropy).unwrap();
    for n in 0..MAX_SCOPES {
        f.policy.timeout_ms += 1;
        f.state.policy = f.policy.id().unwrap();
        l.observe_tally_checkpoint(&f.original(&f.state, n as u8))
            .unwrap();
    }
    let count = std::fs::read_dir(layout.signing.join("objects"))
        .unwrap()
        .count();
    f.policy.timeout_ms += 1;
    f.state.policy = f.policy.id().unwrap();
    assert_eq!(
        l.observe_tally_checkpoint(&f.original(&f.state, 99)),
        Err(LedgerError::Capacity)
    );
    assert_eq!(
        std::fs::read_dir(layout.signing.join("objects"))
            .unwrap()
            .count(),
        count
    );
}

#[cfg(any(test, feature = "test-support"))]
#[test]
fn tally_checkpoint_async_process_death_preserves_original_before_reference_ordering() {
    use crate::table::cut::Cut;
    use std::{
        os::unix::process::ExitStatusExt,
        process::{Command, Stdio},
    };
    let f = Fixture::new();
    for cut in [
        Cut::TallyCheckpointStored,
        Cut::TallyCheckpointRecorded,
        Cut::TallyCheckpointConfirmed,
    ] {
        let root = Root::new();
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "store::tally_checkpoints::tests::tally_checkpoint_crash_child",
                "--nocapture",
            ])
            .env("TALLY_CHECKPOINT_CHILD_ROOT", &root.0)
            .env("TALLY_CHECKPOINT_ASYNC", "1")
            .env(Cut::VARIABLE, cut.name())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert_eq!(status.signal(), Some(9), "{cut:?}");
        let ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
        let slot = ledger.tally_checkpoint_slot(f.scope()).unwrap();
        assert_eq!(slot.prepared.is_some(), cut != Cut::TallyCheckpointStored);
        assert_eq!(
            slot.confirmed.is_some(),
            cut == Cut::TallyCheckpointConfirmed
        );
        if let Some(head) = slot.prepared {
            ledger.tally_checkpoint_event(&head).unwrap();
        }
    }
}
