//! Maximum public preparation sequences on real protected storage. Only setup
//! signs, once per original nonce. Each measurement creates an ephemeral public
//! job; it cannot publish a wrapper, change consent or enter a private signer.
use super::*;
use crate::{
    motion::signing_context::{approval_verification_observer, private_entry_observer, Checked},
    table::tally_delivery::Preparation,
};

fn fixture_maximum(musig: bool) -> ApprovalFixture<CrashWallet> {
    let (members, layouts, _, psbt) = if musig {
        setup_profile(20, 20, true)
    } else {
        setup_threshold(3)
    };
    let (psbt, wallet) = largest_payment(&members, &psbt);
    let mut members = members;
    let history = Arc::new(Mutex::new(History::default()));
    attach(&mut members, &history);
    let mut now = NOW;
    let minimum = if musig { 32_u32 } else { 96 };
    // These are separate member visits before any payment exists. Interleaving
    // twenty wallets on one thread can expire an original supply observation
    // while unrelated wallets run. Keep every production freshness/custody
    // barrier and receive each genuine advertisement through the proposer.
    for author in 1..members.len() {
        let mut received = false;
        for _ in 0..60 * minimum.div_ceil(32) {
            now += 1;
            tick(&mut members[author], &wallet, &history, None, now);
            tick(&mut members[0], &wallet, &history, None, now);
            let positions = fixture_peer_candidates(&mut members[0])
                .unwrap()
                .iter()
                .filter(|(seat, _, _)| usize::from(*seat) == author)
                .map(|(_, _, mask)| mask.count_ones())
                .sum::<u32>();
            if positions >= minimum {
                received = true;
                eprintln!("Dependency preprocessing: author={author} received={positions}");
                break;
            }
        }
        assert!(
            received,
            "owner {author} did not preprocess its full supply on its visit"
        );
    }
    let candidates = fixture_peer_candidates(&mut members[0]).unwrap();
    for author in 1..members.len() {
        assert!(
            candidates
                .iter()
                .filter(|(seat, _, _)| usize::from(*seat) == author)
                .map(|(_, _, mask)| mask.count_ones())
                .sum::<u32>()
                >= minimum
        );
    }
    approval_fixture_from_preprocessed((members, layouts, wallet, psbt), history, now, None)
}

// A cooperative turn is not a second. These setup visits use one elapsed
// clock across receive, signing and handoff, preserving every original
// production deadline while allowing more than one bounded turn per second.
struct VisitClock {
    epoch: u64,
    started: Instant,
}
impl VisitClock {
    fn new(epoch: u64) -> Self {
        Self {
            epoch,
            started: Instant::now(),
        }
    }
    fn now(&self) -> u64 {
        self.epoch
            .checked_add(self.started.elapsed().as_secs())
            .unwrap()
    }
}

fn receive(
    f: &mut ApprovalFixture<impl WalletView>,
    clock: &VisitClock,
    author: usize,
    prior: usize,
) -> Checked {
    for _ in 0..8192 {
        f.now = clock.now();
        tick(
            &mut f.members[author],
            &f.wallet,
            &f.history,
            Some(f.txid),
            f.now,
        );
        if let Some(checked) = f.members[author]
            .fixed_held_session(&f.wallet, &f.txid)
            .unwrap()
        {
            let approvals = f.members[author]
                .ledger
                .fixed_session_approvals(&f.txid, checked.id())
                .unwrap();
            if approvals.len() == prior {
                return checked;
            }
        }
    }
    panic!("author {author} did not receive {prior} genuine earlier approvals");
}

fn groups(checked: &Checked, author: usize) -> Vec<u32> {
    checked
        .manifest()
        .groups
        .iter()
        .filter(|g| g.mask & (1 << author) != 0)
        .map(|g| g.mask)
        .collect()
}

fn prepare(
    f: &mut ApprovalFixture<impl WalletView>,
    author: usize,
    checked: &Checked,
    owner: &Arc<()>,
) -> PreparedApproval {
    let m = &mut f.members[author];
    let review = m.review_motion(&f.wallet, &f.txid).unwrap();
    let mut job = m
        .ledger
        .prepare_approval(
            checked,
            author as u8,
            &groups(checked, author),
            crate::store::proposals::ExactAuthorization {
                txid: f.txid,
                outpoints: review.inputs,
                baseline_commitment: review.baseline_commitment,
                review_commitment: checked.review_commitment(),
                terms_id: review.terms_id,
                incarnation: review.incarnation,
                recovered: false,
                state: crate::store::latch::LatchState::Signing,
            },
            journal_worker::Reservation::new().unwrap(),
            crate::table::nonce_marker::installed(),
            Arc::downgrade(owner),
        )
        .unwrap();
    let consent = drain(&mut job, &mut m.ledger).unwrap().unwrap();
    let mut job = consent
        .advance(&m.ledger, checked, None, Arc::downgrade(owner))
        .unwrap();
    let ready = drain(&mut job, &mut m.ledger).unwrap().unwrap();
    assert_eq!(ready.phase, ApprovalPhase::Prepared);
    ready
}

// Whole fixture ticks grouped by the local act's state at entry. Nested
// production spans are deliberately not summed. Counts observe real public
// partial verifications, and neither counter grants signing permission.
#[derive(Default)]
struct SetupCost {
    turns: usize,
    micros: u128,
    longest: u128,
    partials: usize,
}
struct SetupCosts {
    author: usize,
    phases: [SetupCost; 4],
}
impl Drop for SetupCosts {
    fn drop(&mut self) {
        for (name, cost) in ["preparation", "private", "complete-vector", "saved-result"]
            .into_iter()
            .zip(&self.phases)
        {
            eprintln!("Dependency setup cost: author={} phase={name} turns={} total_us={} max_us={} public_partials={}",
                self.author, cost.turns, cost.micros, cost.longest, cost.partials);
        }
    }
}

fn publish_prior(
    f: &mut ApprovalFixture<impl WalletView>,
    author: usize,
    checked: &Checked,
    clock: &VisitClock,
    trace_ticks: bool,
) {
    f.now = clock.now();
    let id = checked
        .plan(author as u8, &groups(checked, author))
        .unwrap()
        .id()
        .unwrap();
    let _history_trace = history_trace::Capture::start(&f.history, author, trace_ticks);
    let capture = private_entry_observer::Capture::start();
    let public = approval_verification_observer::Capture::start();
    let mut costs = SetupCosts {
        author,
        phases: std::array::from_fn(|_| SetupCost::default()),
    };
    let review = f.members[author].review_motion(&f.wallet, &f.txid).unwrap();
    f.members[author]
        .commit_approval(&f.wallet, &Chain, &review, f.now)
        .unwrap();
    let mut delivered = false;
    // Handoff waits on elapsed-time scheduling. Faster polling must not end a
    // still-live visit: the original episode/read bounds below remain the
    // failure limits. The measured public sequences retain their turn bound.
    for turn in 0_u64.. {
        f.now = clock.now();
        let before = f.members[author].ledger.fixed_act_lookup(id).unwrap();
        let phase = match before.as_ref() {
            Some(act) if act.result.is_some() => 3,
            Some(act) if act.tally.as_ref().is_some_and(|v| v.complete()) => 2,
            Some(act) if act.tally.as_ref().is_some_and(|v| v.entered != 0) => 1,
            _ => 0,
        };
        let partials = public.count();
        let counters = trace_ticks.then(|| {
            (
                crate::motion::tally_inventory::test_decodes(),
                crate::motion::tally_inventory::test_head_opens(),
                capture.entries().len(),
            )
        });
        let started = Instant::now();
        let mut measured = Vec::new();
        if trace_ticks {
            let outcome = tick_observed(
                &mut f.members[author],
                &f.wallet,
                &f.history,
                Some(f.txid),
                f.now,
                &mut |name, micros| measured.push((name, micros)),
            );
            eprintln!("Dependency tick outcome: author={author} turn={turn} at={} pending_capacity={} arrivals={} published={} cooperative_yield={}",
                f.now, outcome.pending_capacity, outcome.arrivals, outcome.published, outcome.cooperative_yield);
        } else {
            tick(
                &mut f.members[author],
                &f.wallet,
                &f.history,
                Some(f.txid),
                f.now,
            );
        }
        let elapsed = started.elapsed().as_micros();
        for (name, micros) in measured {
            eprintln!("Dependency tick phase: author={author} turn={turn} state={phase} phase={name} work_us={micros}");
        }
        if let Some((decoded, opened, entered)) = counters {
            let inventory_decodes = crate::motion::tally_inventory::test_decodes() - decoded;
            let head_opens = crate::motion::tally_inventory::test_head_opens() - opened;
            let private_entries = capture.entries().len() - entered;
            eprintln!("Dependency tick total: author={author} turn={turn} state={phase} work_us={elapsed}");
            eprintln!("Dependency tick counters: author={author} turn={turn} state={phase} inventory_decodes={inventory_decodes} head_opens={head_opens} private_entries={private_entries}");
            assert!(
                private_entries <= 1,
                "one original fixture tick entered multiple private components"
            );
        }
        let cost = &mut costs.phases[phase];
        cost.turns += 1;
        cost.micros += elapsed;
        cost.longest = cost.longest.max(elapsed);
        cost.partials += public.count() - partials;
        let delivery = f.members[author].payment_delivery(&f.txid, f.now).unwrap();
        if delivery
            .as_ref()
            .is_some_and(|d| d.phase == crate::table::member::PaymentDeliveryPhase::Shared)
        {
            let member = &f.members[author];
            let episode = member
                .ledger
                .signing_delivery_episode(&f.txid)
                .unwrap()
                .unwrap();
            if let crate::store::signing_delivery::Phase::Reading {
                observation, until, ..
            } = episode.phase
            {
                if f.now >= until {
                    member.courier.trace_observation(observation, f.now);
                    panic!("Original dependency read expired: author={author} turn={turn} now={} until={until} started={} expires={}", f.now, episode.started, episode.expires);
                }
            }
        }
        if delivery.is_some_and(|d| d.phase == crate::table::member::PaymentDeliveryPhase::Checked)
            && f.members[author]
                .ledger
                .fixed_act_lookup(id)
                .unwrap()
                .is_some_and(|a| a.released.is_some())
        {
            eprintln!(
                "Dependency terminal polls: author={author} turns={} at={}",
                turn + 1,
                f.now
            );
            delivered = true;
            break;
        }
        let episode = f.members[author]
            .ledger
            .signing_delivery_episode(&f.txid)
            .unwrap()
            .unwrap();
        // A live read projects Checking. Shared is reached again at refusal,
        // so the expiry-only branch above cannot trigger an in-flight sample.
        if trace_ticks {
            if let crate::store::signing_delivery::Phase::Reading {
                observation, until, ..
            } = episode.phase
            {
                eprintln!(
                    "Dependency finite read: author={author} turn={turn} observation={observation} started={} now={} until={until}",
                    episode.last_at, f.now,
                );
            }
        }
        assert!(episode.running() && !episode.expired(f.now),
            "Original dependency episode ended: author={author} turn={turn} now={} started={} expires={} running={}",
            f.now, episode.started, episode.expires, episode.running());
    }
    assert!(
        delivered,
        "original author {author} did not complete public handoff"
    );
    let entries = capture.entries();
    assert_eq!(
        entries.len(),
        groups(checked, author).len() * usize::from(checked.profile().inputs)
    );
    assert!(entries.iter().all(|(seat, _)| usize::from(*seat) == author));
    assert_eq!(entries.iter().collect::<BTreeSet<_>>().len(), entries.len());
    eprintln!(
        "Dependency setup: author={author} private_entries={} originals_delivered=true",
        entries.len()
    );
}

fn measure(
    f: &mut ApprovalFixture<impl WalletView>,
    author: usize,
    checked: &Checked,
    samples: usize,
    role: &str,
) {
    let profile = if checked.profile().scheme == crate::motion::nonce_window::Scheme::Frost {
        "frost-3of5"
    } else {
        "musig2-20of20"
    };
    let components = groups(checked, author).len() * 32;
    let prior = author - 1;
    assert_eq!(checked.profile().inputs, 32);
    assert_eq!(
        checked.manifest().groups.len(),
        if profile == "frost-3of5" { 6 } else { 1 }
    );
    let capture = private_entry_observer::Capture::start();
    let owner = Arc::new(());
    let ready = prepare(f, author, checked, &owner);
    let m = &mut f.members[author];
    let act = ready.act(&m.ledger, checked).unwrap();
    let id = act.plan.id().unwrap();
    let reference = m.tally_dependency_bundle(checked, &act, f.now).unwrap();
    let originals = reference
        .items()
        .iter()
        .map(|i| (i.logical, i.seal.clone(), i.at))
        .collect::<Vec<_>>();
    let journal = m.ledger.fixed_test_journal().journal_bytes();
    let history = f.history.lock().unwrap().events.clone();
    assert_eq!(
        m.ledger
            .fixed_session_approvals(&f.txid, checked.id())
            .unwrap()
            .len(),
        prior
    );
    assert!(act.dependencies.is_none());
    no_private(&m.ledger, id);
    eprintln!("Dependency sequence fixture: profile={profile} role={role} inputs=32 groups={} components={components} prior={prior} items={} samples={samples}", checked.manifest().groups.len(), originals.len());
    for sample in 0..samples {
        // A new Checked deliberately starts with no cached approval proofs.
        // Build it outside the public-preparation timing. Every sample must
        // check each earlier vector once, then reuse only that exact proof.
        let cold = m.fixed_held_session(&f.wallet, &f.txid).unwrap().unwrap();
        assert!(cold.same_public_context(checked));
        let checked = &cold;
        let checks = approval_verification_observer::Capture::start();
        let start = Instant::now();
        let mut work = Preparation::new(
            &m.ledger,
            checked,
            author as u8,
            &m.stream,
            m.publisher.public(),
            f.now,
        )
        .unwrap();
        let construction = start.elapsed().as_micros();
        let mut longest = 0;
        let mut steps = 0;
        let mut finished = None;
        for turn in 0..8192 {
            let before = checks.count();
            let start = Instant::now();
            ready.act(&m.ledger, checked).unwrap();
            let next = work
                .step(
                    &m.ledger,
                    checked,
                    author as u8,
                    &m.stream,
                    &m.publisher,
                    &mut m.runtime,
                )
                .unwrap();
            let elapsed = start.elapsed().as_micros();
            longest = longest.max(elapsed);
            steps = turn + 1;
            assert!(
                checks.count() - before <= 1,
                "one public turn drained multiple partials"
            );
            eprintln!("Dependency sequence step: profile={profile} role={role} sample={sample} turn={turn} work_us={elapsed}");
            if let Poll::Ready(bundle) = next {
                finished = Some(bundle);
                break;
            }
        }
        assert_eq!(
            checks.count(),
            prior * components,
            "every cold earlier vector is checked exactly once"
        );
        let partials = checks.count();
        drop(checks);
        let bundle = finished.expect("bounded original dependency sequence completes");
        assert_eq!(bundle.act(), id);
        assert_eq!(
            bundle
                .items()
                .iter()
                .map(|i| (i.logical, i.seal.clone(), i.at))
                .collect::<Vec<_>>(),
            originals
        );
        bundle
            .verify(checked, author as u8, &m.stream, m.publisher.public())
            .unwrap();
        assert_eq!(m.ledger.fixed_test_journal().journal_bytes(), journal);
        assert_eq!(f.history.lock().unwrap().events, history);
        no_private(&m.ledger, id);
        assert!(capture.entries().is_empty());
        eprintln!("Dependency sequence cost: profile={profile} role={role} sample={sample} start_us={construction} step_max_us={longest} steps={steps} partials={partials}");
    }
}

fn cleanup(f: ApprovalFixture<impl WalletView>) {
    let ApprovalFixture {
        members, layouts, ..
    } = f;
    drop(members);
    for layout in layouts {
        std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
    }
}

fn sequences(musig: bool, samples: usize, trace_ticks: bool) {
    let mut first = fixture_maximum(musig);
    let clock = VisitClock::new(first.now);
    let checked = receive(&mut first, &clock, 1, 0);
    measure(&mut first, 1, &checked, samples, "first");
    cleanup(first);
    let mut last = fixture_maximum(musig);
    let clock = VisitClock::new(last.now);
    let target = if musig { 19 } else { 2 };
    for author in 1..target {
        let checked = receive(&mut last, &clock, author, author - 1);
        publish_prior(&mut last, author, &checked, &clock, trace_ticks);
    }
    let checked = receive(&mut last, &clock, target, target - 1);
    measure(&mut last, target, &checked, samples, "final");
    cleanup(last);
}

#[test]
#[ignore = "maximum protected-storage fixture smoke; opt in before collecting performance samples"]
fn tally_dependency_sequences_frost_smoke() {
    sequences(false, 2, true);
}
#[test]
#[ignore = "maximum protected-storage fixture smoke; opt in before collecting performance samples"]
fn tally_dependency_sequences_musig_smoke() {
    sequences(true, 2, true);
}
#[test]
#[ignore = "100 maximum public dependency sequences; not full native/private/suspension G3"]
fn tally_dependency_sequences_frost_cost() {
    sequences(false, 100, false);
}
#[test]
#[ignore = "100 maximum public dependency sequences; not full native/private/suspension G3"]
fn tally_dependency_sequences_musig_cost() {
    sequences(true, 100, false);
}

#[test]
#[ignore = "maximum first-cosigner original handoff; preserves production read deadline"]
fn tally_dependency_first_prior_musig_smoke() {
    let mut f = fixture_maximum(true);
    let clock = VisitClock::new(f.now);
    let checked = receive(&mut f, &clock, 1, 0);
    publish_prior(&mut f, 1, &checked, &clock, false);
    cleanup(f);
}

#[test]
#[ignore = "diagnose maximum two-cosigner handoffs under original read limits"]
fn tally_dependency_two_prior_musig_diagnostic() {
    let mut f = fixture_maximum(true);
    let clock = VisitClock::new(f.now);
    for author in 1..=2 {
        eprintln!(
            "Dependency diagnostic receiving: author={author} now={} requests={}",
            clock.now(),
            f.history.lock().unwrap().requests
        );
        let checked = receive(&mut f, &clock, author, author - 1);
        eprintln!(
            "Dependency diagnostic approving: author={author} now={} requests={}",
            clock.now(),
            f.history.lock().unwrap().requests
        );
        publish_prior(&mut f, author, &checked, &clock, true);
        eprintln!(
            "Dependency diagnostic handed off: author={author} now={} requests={}",
            clock.now(),
            f.history.lock().unwrap().requests
        );
    }
    cleanup(f);
}

#[test]
fn tally_dependency_reuses_exact_public_proofs_but_requires_current_sources() {
    for musig in [false, true] {
        let setup = if musig {
            setup_profile(3, 3, true)
        } else {
            setup_threshold(3)
        };
        let mut f = approval_fixture_from_setup(setup, None);
        let clock = VisitClock::new(f.now);
        let earlier = receive(&mut f, &clock, 1, 0);
        publish_prior(&mut f, 1, &earlier, &clock, false);
        let checked = receive(&mut f, &clock, 2, 1);
        let capture = private_entry_observer::Capture::start();
        let owner = Arc::new(());
        let ready = prepare(&mut f, 2, &checked, &owner);
        let m = &mut f.members[2];
        let act = ready.act(&m.ledger, &checked).unwrap();
        let id = act.plan.id().unwrap();
        let slot = m
            .ledger
            .fixed_session_approvals(&f.txid, checked.id())
            .unwrap()[0];
        let original = m.ledger.fixed_read_object(slot).unwrap();
        let approval = crate::motion::sign_protocol::Approval::decode(&original.body).unwrap();
        let components: usize = approval
            .contributions
            .iter()
            .map(|c| c.partials.len())
            .sum();
        assert!(components > 0);
        assert!(checked
            .cached_public_approval(&approval, original.author)
            .is_none());
        let journal = m.ledger.fixed_test_journal().journal_bytes();
        let history = f.history.lock().unwrap().events.clone();
        let mut originals = None;
        let mut cold_steps = 0;
        assert_eq!(original.originals.len(), 1);
        for pass in 0..4 {
            if pass == 2 {
                // Keep the exact cached approval body but damage its present
                // signed origin. Mathematical proof alone cannot admit it.
                let mut damaged = original.originals[0].clone();
                *damaged.last_mut().unwrap() ^= 1;
                assert_eq!(
                    m.ledger
                        .connection()
                        .execute(
                            "UPDATE fixed_inbox_parts SET seal=?1 WHERE slot=?2",
                            rusqlite::params![damaged, slot.as_slice()],
                        )
                        .unwrap(),
                    1
                );
            }
            let checks = approval_verification_observer::Capture::start();
            let envelopes = crate::table::tally_delivery::artifact_observer::Capture::start();
            let mut work = Preparation::new(
                &m.ledger,
                &checked,
                2,
                &m.stream,
                m.publisher.public(),
                f.now,
            )
            .unwrap();
            let mut removed = false;
            let mut done = false;
            for turn in 0..1024 {
                // Wait until the selected approval was authenticated and the
                // complete bundle has reached outer-envelope verification.
                // A warm proof must not hide a source lost before delivery.
                if pass == 3 && !removed && envelopes.count() > 0 {
                    assert_eq!(
                        m.ledger
                            .connection()
                            .execute(
                                "DELETE FROM fixed_inbox_slots WHERE slot=?1",
                                [slot.as_slice()],
                            )
                            .unwrap(),
                        1
                    );
                    removed = true;
                }
                let before = checks.count();
                let result = work.step(
                    &m.ledger,
                    &checked,
                    2,
                    &m.stream,
                    &m.publisher,
                    &mut m.runtime,
                );
                assert!(checks.count() - before <= 1);
                match result {
                    Ok(Poll::Pending) => continue,
                    Ok(Poll::Ready(bundle)) => {
                        assert_ne!(pass, 3, "warm mathematics hid missing current storage");
                        let current = bundle
                            .items()
                            .iter()
                            .map(|i| (i.logical, i.seal.clone(), i.at))
                            .collect::<Vec<_>>();
                        if pass == 0 {
                            originals = Some(current);
                            cold_steps = turn + 1;
                        } else if pass == 1 {
                            assert_eq!(Some(current), originals);
                            assert!(turn + 1 < cold_steps);
                        } else {
                            assert!(current
                                .iter()
                                .all(|(_, seal, _)| seal != &original.originals[0]));
                            assert!(current.len() < originals.as_ref().unwrap().len());
                        }
                        assert!(envelopes.count() > 0);
                        done = true;
                        break;
                    }
                    Err(_) => {
                        assert!(pass == 2 || pass == 3 && removed);
                        done = true;
                        break;
                    }
                }
            }
            assert!(done);
            if pass == 2 {
                assert_eq!(
                    m.ledger
                        .connection()
                        .execute(
                            "UPDATE fixed_inbox_parts SET seal=?1 WHERE slot=?2",
                            rusqlite::params![&original.originals[0], slot.as_slice()],
                        )
                        .unwrap(),
                    1
                );
                assert!(m.ledger.fixed_read_object(slot).unwrap() == original);
            }
            assert_eq!(checks.count(), if pass == 0 { components } else { 0 });
            assert!(checked
                .cached_public_approval(&approval, original.author)
                .is_some());
            no_private(&m.ledger, id);
            assert!(capture.entries().is_empty());
            assert_eq!(m.ledger.fixed_test_journal().journal_bytes(), journal);
            assert_eq!(f.history.lock().unwrap().events, history);
        }
        drop(ready);
        cleanup(f);
    }
}
