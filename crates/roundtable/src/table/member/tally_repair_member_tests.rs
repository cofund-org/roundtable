//! Authenticated table repair through the real courier/receive/storage worker.
//! Advisory uncertainty must never turn into consent or a signature count.
use super::*;
use crate::{
    motion::{
        sign_protocol::{self, ManifestOffer},
        tally_checkpoint::{Checkpoint, Delta},
        tally_policy::Policy,
        tally_readiness::{Reason, State},
    },
    table::member::{TallyReason, TallyRepairState, TallyWorkState},
};

struct Fixture {
    f: ApprovalFixture,
    policy: Policy,
    active: Checkpoint,
    header: [u8; 32],
    manifest: Vec<u8>,
    baseline_events: BTreeMap<String, Value>,
    export_sample: u8,
}
impl Fixture {
    fn new(musig: bool) -> Self {
        // A remote named owner is distinct from both the proposer and the
        // never-signing observer in both schemes.
        let setup = setup_profile(if musig { 3 } else { 2 }, 3, musig);
        let mut f = approval_fixture_from_setup(setup, None);
        let checked = f.members[1]
            .fixed_held_session(&f.wallet, &f.txid)
            .unwrap()
            .unwrap();
        let header = checked
            .manifest()
            .offers
            .iter()
            .find_map(|o| match o {
                ManifestOffer::Tally(o) if o.header.owner == 2 => Some(o.header.id().unwrap()),
                _ => None,
            })
            .unwrap();
        let manifest = checked.manifest().encode().unwrap();
        let owner = &f.members[2];
        let policy = owner.ledger.tally_policy().unwrap().unwrap();
        let slot = owner
            .ledger
            .tally_checkpoint_slot((policy.id().unwrap(), policy.roster[2].0))
            .unwrap();
        let event = owner
            .ledger
            .tally_checkpoint_event(slot.latest().unwrap().unwrap())
            .unwrap();
        let active = crate::envelope::tally::open_original(
            &event,
            &owner.stream,
            &policy,
            2,
            owner.publisher.public(),
            crate::socket::event::Window {
                table_created: 1,
                backdate_margin: 0,
                now: f.now,
            },
        )
        .unwrap()
        .checkpoint()
        .clone();
        assert!(active.windows.iter().any(|w| w.header == header));
        let target = crate::socket::event::lower_hex(&owner.publisher.public().serialize());
        let baseline_events = f
            .history
            .lock()
            .unwrap()
            .events
            .iter()
            .filter(|(_, event)| event["pubkey"] != target)
            .map(|(id, event)| (id.clone(), event.clone()))
            .collect();
        f.now = f.now.max(u64::from(active.timestamp)) + 100;
        f.history.lock().unwrap().completion_hints = true;
        let mut result = Self {
            f,
            policy,
            active,
            header,
            manifest,
            baseline_events,
            export_sample: 0,
        };
        result.reset_repair();
        result
    }

    fn reset_repair(&mut self) {
        let m = &mut self.f.members[1];
        drain_storage(m).unwrap();
        m.tally_interrupt_repair();
        // Lose only rebuildable evidence. The admitted immutable manifest,
        // independent private journal and seen/cursor state remain intact.
        m.ledger.connection().execute_batch(
            "DELETE FROM peer_sql_charges WHERE id IN (SELECT id FROM tally_peer_inventory WHERE owner=2);
             DELETE FROM tally_peer_inventory WHERE owner=2;
             DELETE FROM peer_sql_charges WHERE id IN (SELECT id FROM tally_session_evidence_heads WHERE scope IN (SELECT id FROM tally_session_evidence_scopes WHERE owner=2));
             DELETE FROM peer_sql_charges WHERE id IN (SELECT id FROM tally_session_evidence_scopes WHERE owner=2);
             DELETE FROM tally_session_evidence_heads WHERE scope IN (SELECT id FROM tally_session_evidence_scopes WHERE owner=2);
             DELETE FROM tally_session_evidence_scopes WHERE owner=2;"
        ).unwrap();
        // Keep the observer's own checkpoint history: losing that as well
        // would correctly trigger local retirement during supply reconciliation.
        self.f.history.lock().unwrap().events = self.baseline_events.clone();
        self.rebuild_runtime();
        let m = &self.f.members[1];
        let checked = m
            .fixed_held_session(&self.f.wallet, &self.f.txid)
            .unwrap()
            .unwrap();
        let assessment = m.tally_session_assessment(&checked).unwrap();
        let target = assessment.authors.iter().find(|a| a.owner == 2).unwrap();
        assert!(target.unknown && !target.unavailable);
        assert!(target.reasons.contains(&Reason::EvidenceMissing));
    }

    fn rebuild_runtime(&mut self) {
        let m = &mut self.f.members[1];
        drain_storage(m).unwrap();
        m.tally_interrupt_repair();
        m.tally = Some(crate::table::member::tally::State::new(self.policy.clone()));
        m.courier = Member::courier_for(
            Plane::Table,
            &m.identity,
            m.table_root,
            m.publisher.public(),
            m.publishers.clone(),
            &m.relays,
            &m.ledger,
            self.f.now,
        )
        .unwrap()
        .1;
        let history = self.f.history.clone();
        let clock = history.lock().unwrap().time.clone();
        clock.store(self.f.now, Ordering::Relaxed);
        m.runtime = Runtime::new(RelayClock(clock), OsEntropy, move |url, _| {
            Ok(RuntimeLink::new(Relay {
                evidence: BTreeMap::new(),
                history: history.clone(),
                incoming: VecDeque::new(),
                subscriptions: BTreeMap::new(),
                delivered: BTreeSet::new(),
                authority: Authority::adopted(),
                url: url.into(),
                prefix_serial: 0,
                prefixes: BTreeMap::new(),
            }))
        });
        m.set_transport_authority(Authority::adopted());
        sample(m, 150);
    }

    fn retired(&self) -> Checkpoint {
        let mut next = self.active.clone();
        next.previous = next.digest().unwrap();
        next.sequence += 1;
        next.timestamp += 1;
        next.attempt = [61; 32];
        next.context = [0; 32];
        next.plan = [0; 32];
        next.delta.clear();
        next.windows.retain(|w| w.header != self.header);
        next
    }

    fn publish(&mut self, cp: &Checkpoint, signer: usize, forged: bool, at: u64) -> [u8; 32] {
        let owner = &self.f.members[signer];
        let payload = Payload::FixedSigning {
            wallet_id: cp.wallet,
            unsigned_txid: Txid::all_zeros(),
            body: sign_protocol::encode_checkpoint(cp).unwrap(),
        };
        // Generic carrier deliberately permits structurally valid but wrongly
        // bound checkpoint payloads. Production intake must authenticate them.
        let mut seal = crate::envelope::build::build_seal(
            &owner.stream,
            &owner.seal,
            &payload,
            &cp.wallet,
            u64::from(cp.timestamp),
            &mut OsEntropy,
        )
        .unwrap();
        if forged {
            let mut value: Value = serde_json::from_slice(&seal).unwrap();
            value["sig"] = Value::String("00".repeat(64));
            seal = serde_json::to_vec(&value).unwrap();
        }
        let content =
            crate::envelope::build::encrypt(owner.stream.conversation(), &seal, &mut OsEntropy)
                .unwrap();
        let event = crate::socket::event::mint(
            &owner.publisher,
            crate::ROUNDTABLE_KIND,
            "[]",
            &content,
            at,
        )
        .unwrap();
        self.f.history.lock().unwrap().events.insert(
            crate::socket::event::lower_hex(&event.id),
            serde_json::from_slice(&event.event).unwrap(),
        );
        event.id
    }

    fn repair(&mut self) -> crate::table::member::TallyRepairStatus {
        self.start_repair();
        self.finish_repair()
    }

    fn start_repair(&mut self) {
        let m = &mut self.f.members[1];
        m.request_tally_repair(&self.f.wallet, &self.f.txid)
            .unwrap();
        m.tally_repair_turn(&self.f.wallet, self.f.now, None)
            .unwrap();
        assert_eq!(
            m.tally_repair_status(&self.f.txid).unwrap().state,
            TallyRepairState::Reading
        );
    }

    fn turn(&mut self) -> crate::table::member::TallyRepairStatus {
        self.f.now += 1;
        tick(
            &mut self.f.members[1],
            &self.f.wallet,
            &self.f.history,
            Some(self.f.txid),
            self.f.now,
        );
        self.f.members[1].tally_repair_status(&self.f.txid).unwrap()
    }

    fn finish_repair(&mut self) -> crate::table::member::TallyRepairStatus {
        for _ in 0..100 {
            let status = self.turn();
            if matches!(
                status.state,
                TallyRepairState::Finished | TallyRepairState::Incomplete
            ) {
                return status;
            }
        }
        let m = &self.f.members[1];
        m.courier
            .trace_observation(m.ledger.next_signing_observation().unwrap(), self.f.now);
        panic!(
            "repair did not reach its bounded outcome: {:?}",
            m.tally_repair_status(&self.f.txid)
        );
    }

    fn assert_status(&mut self, reason: Reason, unavailable: bool) {
        let m = &mut self.f.members[1];
        sample(m, 150);
        let checked = m
            .fixed_held_session(&self.f.wallet, &self.f.txid)
            .unwrap()
            .unwrap();
        assert_eq!(checked.manifest().encode().unwrap(), self.manifest);
        let assessment = m.tally_session_assessment(&checked).unwrap();
        let target = assessment.authors.iter().find(|a| a.owner == 2).unwrap();
        assert_eq!(target.unavailable, unavailable);
        assert!(target.reasons.contains(&reason), "{target:?}");
        let required_everywhere = assessment.groups.iter().all(|g| g.mask & 4 != 0);
        let expected = if !required_everywhere {
            State::Pending
        } else if unavailable {
            State::Blocked
        } else {
            State::Unknown
        };
        assert_eq!(assessment.state, expected, "{assessment:?}");
        assert!(assessment
            .groups
            .iter()
            .filter(|g| g.mask & 4 != 0)
            .all(|g| if unavailable {
                g.blocked & 4 != 0
            } else {
                g.unknown & 4 != 0
            }));
        assert_eq!(
            assessment.signatures(),
            1,
            "checkpoint evidence is not a contribution"
        );
        assert!(
            !assessment
                .authors
                .iter()
                .find(|a| a.owner == 1)
                .unwrap()
                .unavailable,
            "another owner's statement must not retire the observer's own resources"
        );
        let projected = m
            .tally_payment_status(&self.f.wallet, &self.f.txid)
            .unwrap()
            .unwrap();
        assert_eq!(projected.work, TallyWorkState::from(expected));
        assert_eq!(projected.signatures, 1);
        assert!(!projected.approved && !projected.completion_known);
        assert!(projected
            .sessions
            .iter()
            .flat_map(|s| &s.authors)
            .any(|a| a.owner == 2 && a.reasons.contains(&TallyReason::from(reason))));
        assert!(m
            .ledger
            .exact_authorization(&self.f.txid)
            .unwrap()
            .is_none());
        self.export_sample += 1;
        export_presentation(
            self.export_sample,
            m.musig2_policy().is_some(),
            self.f.txid,
            reason,
            unavailable,
            projected.clone().into_observation(),
        );
        if expected == State::Blocked {
            let review = m.review_motion(&self.f.wallet, &self.f.txid).unwrap();
            assert!(!projected.can_approve);
            assert_eq!(
                m.commit_approval(&self.f.wallet, &Chain, &review, self.f.now),
                Err(SpendError::SigningRouteBlocked)
            );
        }
    }

    fn cleanup(self) {
        drop(self.f.members);
        for layout in self.f.layouts {
            std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
        }
    }
}

/// Opt-in output from the actual authenticated consumer, never committed goldens
/// or a synthesized copy of its assessment. The native/UI qualification consumes
/// these same public values. An ordinary unit test run writes nothing.
fn export_presentation(
    sample: u8,
    musig: bool,
    txid: Txid,
    reason: Reason,
    unavailable: bool,
    status: crate::app::observations::TallyStatus,
) {
    let Some(dir) = std::env::var_os("ROUNDTABLE_REPAIR_FIXTURE_DIR") else {
        return;
    };
    let dir = std::path::PathBuf::from(dir);
    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    assert!(
        dir.is_absolute() && !dir.starts_with(repo),
        "generated evidence must stay outside the repository"
    );
    std::fs::create_dir_all(&dir).unwrap();
    let thread = std::thread::current();
    let scenario = thread.name().unwrap().rsplit("::").next().unwrap();
    let scheme = if musig { "musig2" } else { "frost" };
    let path = dir.join(format!("{scenario}-{scheme}-{sample:02}.json"));
    let value = json!({
        "version": 1, "scenario": scenario, "scheme": scheme, "sample": sample,
        "txid": txid.to_string(), "observer_seat": 2, "members": 3,
        "expected_reason": format!("{reason:?}"), "expected_unavailable": unavailable,
        "status": status,
    });
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .unwrap();
    serde_json::to_writer_pretty(file, &value).unwrap();
}

#[test]
fn tally_repair_member_forged_and_cross_scope_evidence_stays_unknown_both_schemes() {
    for musig in [false, true] {
        let mut f = Fixture::new(musig);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        for case in 0..8 {
            if case != 0 {
                f.reset_repair();
            }
            let mut cp = f.active.clone();
            let mut signer = 2;
            let forged = case == 0;
            match case {
                1 => signer = 0,
                2 => cp.policy = [91; 32],
                3 => cp.wallet = [92; 32],
                4 => cp.configuration = [93; 32],
                5 => cp = f.retired(),
                6 => {
                    let checked = f.f.members[1]
                        .fixed_held_session(&f.f.wallet, &f.f.txid)
                        .unwrap()
                        .unwrap();
                    let foreign = checked
                        .manifest()
                        .offers
                        .iter()
                        .find_map(|o| match o {
                            ManifestOffer::Tally(o) if o.header.owner == 1 => {
                                Some(o.header.id().unwrap())
                            }
                            _ => None,
                        })
                        .unwrap();
                    cp.windows
                        .iter_mut()
                        .find(|w| w.header == f.header)
                        .unwrap()
                        .header = foreign;
                    cp.windows.sort_by_key(|w| w.header);
                }
                7 => cp.network = [96; 32],
                _ => {}
            }
            f.publish(&cp, signer, forged, f.f.now);
            assert_eq!(f.repair().state, TallyRepairState::Finished, "case {case}");
            f.assert_status(Reason::EvidenceMissing, false);
            let (_, heads) = f.f.members[1]
                .ledger
                .tally_session_heads(&f.policy, &f.f.members[1].stream, 2)
                .unwrap();
            assert_eq!(
                heads.len(),
                usize::from(matches!(case, 5 | 6)),
                "case {case}"
            );
            assert!(capture.entries().is_empty());
        }
        f.cleanup();
    }
}

#[test]
fn tally_repair_member_retirement_reorders_replays_and_reopens_both_schemes() {
    for musig in [false, true] {
        let mut f = Fixture::new(musig);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        for reverse in [false, true] {
            if reverse {
                f.reset_repair();
            }
            let active = f.active.clone();
            let retired = f.retired();
            let proofs = if reverse {
                [&retired, &active]
            } else {
                [&active, &retired]
            };
            let mut ids = Vec::new();
            for (i, cp) in proofs.iter().enumerate() {
                ids.push(f.publish(cp, 2, false, f.f.now - i as u64));
            }
            // A separately wrapped duplicate must not inflate contributions or
            // change the ordered retirement. All inner seals are genuine.
            ids.push(f.publish(&active, 2, false, f.f.now - 2));
            let status = f.repair();
            assert_eq!(status.state, TallyRepairState::Finished);
            assert!(status.evidence >= 2);
            f.assert_status(Reason::Retired, true);
            assert!(ids.iter().all(|id| f.f.members[1].ledger.seen(id).unwrap()));
            let cursor = f.f.members[1].ledger.cursor(Plane::Table).unwrap();
            restart(
                &mut f.f.members[1],
                &f.f.layouts[1],
                "repair-matrix-retirement",
            );
            f.rebuild_runtime();
            f.assert_status(Reason::Retired, true);
            assert_eq!(f.repair().state, TallyRepairState::Finished);
            f.assert_status(Reason::Retired, true);
            assert!(f.f.members[1].ledger.cursor(Plane::Table).unwrap() >= cursor);
            assert!(capture.entries().is_empty());
        }
        f.cleanup();
    }
}

#[test]
fn tally_repair_member_conflict_and_wrong_count_block_without_consent_both_schemes() {
    for musig in [false, true] {
        let mut f = Fixture::new(musig);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        for conflict in [false, true] {
            if conflict {
                f.reset_repair();
            }
            let mut cp = f.active.clone();
            if conflict {
                f.publish(&cp, 2, false, f.f.now);
                cp.runtime = [94; 32];
            } else {
                let entry = cp
                    .windows
                    .iter_mut()
                    .find(|w| w.header == f.header)
                    .unwrap();
                assert!(entry.count > 1);
                entry.count -= 1;
            }
            f.publish(&cp, 2, false, f.f.now - 1);
            assert_eq!(f.repair().state, TallyRepairState::Finished);
            f.assert_status(Reason::HistoryConflict, true);
            assert!(capture.entries().is_empty());
        }
        f.cleanup();
    }
}

#[test]
fn tally_repair_member_hidden_activation_stays_unknown_until_received_both_schemes() {
    for musig in [false, true] {
        let mut f = Fixture::new(musig);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let active = f.active.clone();
        let retired = f.retired();
        let activation = f.publish(&active, 2, false, f.f.now - 1);
        let omission = f.publish(&retired, 2, false, f.f.now);
        let hidden = crate::socket::event::lower_hex(&activation);
        f.f.history.lock().unwrap().hidden.insert(hidden.clone());
        // Even an explicit relay terminator cannot prove it returned all data.
        assert_eq!(f.repair().state, TallyRepairState::Finished);
        f.assert_status(Reason::EvidenceMissing, false);
        assert!(!f.f.members[1].ledger.seen(&activation).unwrap());
        assert!(f.f.members[1].ledger.seen(&omission).unwrap());
        f.f.history.lock().unwrap().hidden.remove(&hidden);
        assert_eq!(f.repair().state, TallyRepairState::Finished);
        f.assert_status(Reason::Retired, true);
        assert!(f.f.members[1].ledger.seen(&activation).unwrap());
        assert!(capture.entries().is_empty());
        f.cleanup();
    }
}

#[test]
fn tally_repair_member_event_budget_refuses_seen_replay_without_permission_both_schemes() {
    for musig in [false, true] {
        let mut f = Fixture::new(musig);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let active = f.active.clone();
        let retired = f.retired();
        let activation = f.publish(&active, 2, false, f.f.now - 1);
        let omission = f.publish(&retired, 2, false, f.f.now);
        assert_eq!(f.repair().state, TallyRepairState::Finished);
        f.assert_status(Reason::Retired, true);
        let history = f.f.history.lock().unwrap().events.clone();
        f.reset_repair();
        f.f.history.lock().unwrap().events = history;
        assert!([activation, omission]
            .iter()
            .all(|id| f.f.members[1].ledger.seen(id).unwrap()));
        f.start_repair();
        f.f.members[1].tally_test_repair_event_limit(1);
        let status = f.finish_repair();
        assert_eq!(status.state, TallyRepairState::Incomplete);
        assert!(status.evidence <= 1);
        // The omission precedes the activation in the same publisher's page.
        // Seen IDs cannot use ordinary intake to evade the repair admission cap.
        f.assert_status(Reason::EvidenceMissing, false);
        assert!(capture.entries().is_empty());
        f.cleanup();
    }
}

#[test]
fn tally_repair_member_ambiguous_pages_expire_as_incomplete_both_schemes() {
    for musig in [false, true] {
        let mut f = Fixture::new(musig);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        f.f.history.lock().unwrap().completion_hints = false;
        let retired = f.retired();
        f.publish(&retired, 2, false, f.f.now);
        f.start_repair();
        for _ in 0..40 {
            assert_eq!(f.turn().state, TallyRepairState::Reading);
        }
        f.assert_status(Reason::EvidenceMissing, false);
        // Advance the original monotonic deadline with the existing test seam;
        // no sleeping, renewed deadline, or fabricated completion receipt.
        f.f.members[1].tally_test_expire_repair();
        assert_eq!(f.finish_repair().state, TallyRepairState::Incomplete);
        f.assert_status(Reason::EvidenceMissing, false);
        assert!(capture.entries().is_empty());
        f.cleanup();
    }
}

#[test]
fn tally_repair_member_full_cache_retains_unknown_and_owner_isolation_both_schemes() {
    use crate::motion::tally_witness::MAX_HEADS;
    for musig in [false, true] {
        let mut f = Fixture::new(musig);
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        let checked = f.f.members[1]
            .fixed_held_session(&f.f.wallet, &f.f.txid)
            .unwrap()
            .unwrap();
        let groups = checked
            .manifest()
            .groups
            .iter()
            .filter(|g| g.mask & 4 != 0)
            .map(|g| g.mask)
            .collect::<Vec<_>>();
        let offer = checked
            .manifest()
            .offers
            .iter()
            .find(|o| match o {
                ManifestOffer::Tally(o) => o.header.id().unwrap() == f.header,
                _ => false,
            })
            .unwrap()
            .id()
            .unwrap();
        let plan = checked.plan(2, &groups).unwrap();
        let required = plan.claims.iter().find(|(id, _)| *id == offer).unwrap().1;
        let window = f
            .active
            .windows
            .iter()
            .find(|w| w.header == f.header)
            .unwrap();
        let unused = crate::motion::tally_checkpoint::full_mask(window.count).unwrap() & !required;
        assert_ne!(unused, 0);
        let bit = 1u32 << unused.trailing_zeros();
        let mut previous = f.active.clone();
        for i in 0..MAX_HEADS + 2 {
            let mut next = previous.clone();
            next.previous = previous.digest().unwrap();
            next.sequence += 1;
            next.timestamp += 1;
            next.attempt = [100 + i as u8; 32];
            next.context = [97; 32];
            next.plan = [98; 32];
            next.windows
                .iter_mut()
                .find(|w| w.header == f.header)
                .unwrap()
                .unavailable |= bit;
            next.delta = vec![Delta {
                header: f.header,
                mask: bit,
            }];
            // Every attributed delta for an admitted manifest is retained.
            // The required slots themselves remain unused in this schedule.
            f.publish(&next, 2, false, f.f.now - i as u64);
            previous = next;
        }
        assert_eq!(f.repair().state, TallyRepairState::Incomplete);
        let m = &f.f.members[1];
        let (incomplete, heads) = m
            .ledger
            .tally_session_heads(&f.policy, &m.stream, 2)
            .unwrap();
        assert!(incomplete);
        assert_eq!(heads.len(), MAX_HEADS);
        assert!(heads.iter().all(|h| h
            .checkpoint()
            .windows
            .iter()
            .find(|w| w.header == f.header)
            .unwrap()
            .unavailable
            & required
            == 0));
        f.assert_status(Reason::EvidenceMissing, false);
        restart(
            &mut f.f.members[1],
            &f.f.layouts[1],
            "repair-matrix-capacity",
        );
        f.rebuild_runtime();
        f.assert_status(Reason::EvidenceMissing, false);
        assert!(capture.entries().is_empty());
        f.cleanup();
    }
}

#[test]
fn tally_repair_discovery_rechecks_its_source_before_starting_history_both_schemes() {
    for musig in [false, true] {
        let mut f = Fixture::new(musig);
        let txid = f.f.txid;
        let now = f.f.now;
        let wallet = &f.f.wallet;
        let member = &mut f.f.members[1];
        member.fixed_manifest_cache = Default::default();
        let journal = member.ledger.fixed_test_journal();
        let ticket = journal.admission.fixed_by_proposer[&(txid.to_byte_array(), 0)];
        let reference = &journal.admission.entries[&ticket].prepared.bundle;
        let path = f.f.layouts[1]
            .signing
            .join("objects")
            .join(crate::socket::event::lower_hex(&reference.digest));
        let original = std::fs::read(&path).unwrap();
        let perms = std::fs::metadata(&path).unwrap().permissions();
        let sequence = member.ledger.next_signing_observation().unwrap();
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        member
            .tally_repair_turn(
                wallet,
                now,
                Some(crate::elapsed::Deadline::expired()),
            )
            .unwrap();
        assert!(!member.repair_proof_ready());
        member.tally_repair_turn(wallet, now, None).unwrap();
        assert!(
            member.repair_proof_ready(),
            "startup discovered the retained original"
        );
        assert!(member.public_inbox_continuation_ready());
        assert_eq!(
            member.tally_repair_status(&txid).unwrap().state,
            TallyRepairState::NotRequested
        );
        assert!(!member
            .continue_public_inbox_until(wallet, now, crate::elapsed::Deadline::expired())
            .unwrap());
        member.tally_interrupt_repair();
        assert!(
            !member.repair_proof_ready(),
            "signing handoff withdraws the local hint"
        );
        let end = crate::elapsed::Deadline::after(Duration::from_secs(20)).unwrap();
        assert!(!member.step_repair_proof_until(now, end).unwrap());
        member.tally_repair_turn(wallet, now, Some(end)).unwrap(); // Resume the original decode.
        member.tally_repair_turn(wallet, now, Some(end)).unwrap(); // Queue the original manifest check.
        assert!(member.repair_proof_ready());
        let mut steps = 0;
        while member.repair_proof_ready() {
            assert!(end.remaining().is_ok());
            member.retain_tally_display_interests(None, &[]);
            assert!(member
                .continue_public_inbox_until(wallet, now, end)
                .unwrap());
            steps += 1;
        }
        assert!(steps > 2);
        assert!(member.courier.observation_progress(sequence).is_none());
        std::fs::remove_file(&path).unwrap();
        // Optional assessment can refuse a payment-scoped failure or return a
        // hard store error. Neither permits a relay scope on the old snapshot.
        let _lost = member.tally_repair_turn(wallet, now, Some(end));
        assert!(member.courier.observation_progress(sequence).is_none());
        assert_eq!(
            member.tally_repair_status(&txid).unwrap().state,
            TallyRepairState::NotRequested
        );
        std::fs::write(&path, original).unwrap();
        std::fs::set_permissions(&path, perms).unwrap();
        member.tally_note_repair_admission(txid);
        loop {
            assert!(
                end.remaining().is_ok(),
                "restored candidate fell behind the startup cursor"
            );
            member.tally_repair_turn(wallet, now, Some(end)).unwrap();
            if member.tally_repair_status(&txid).unwrap().state == TallyRepairState::Reading {
                break;
            }
        }
        assert!(member.courier.observation_progress(sequence).is_some());
        assert_eq!(member.ledger.next_signing_observation().unwrap(), sequence);
        assert_eq!(
            member.ledger.fixed_test_journal().journal_bytes(),
            journal.journal_bytes()
        );
        assert!(capture.entries().is_empty());
        f.cleanup();
    }
}

#[test]
fn tally_repair_public_poll_progresses_without_chain_or_private_tail_both_schemes() {
    for musig in [false, true] {
        let mut f = Fixture::new(musig);
        f.start_repair();
        let observation = f.f.members[1].ledger.next_signing_observation().unwrap();
        for _ in 0..40 {
            if f.f.members[1].courier.observation_pollable(observation) {
                break;
            }
            assert_eq!(f.turn().state, TallyRepairState::Reading);
        }
        let member = &mut f.f.members[1];
        assert!(member.courier.observation_pollable(observation));
        assert!(!member.tally_payment_continuation_pending());
        let original = member.courier.observation_deadline(observation).unwrap();
        let supply = member.ledger.tally_supply().unwrap();
        let consent = member.ledger.exact_authorization(&f.f.txid).unwrap();
        let delivery = member.ledger.signing_delivery_episode(&f.f.txid).unwrap();
        member.clear_tally_chain();
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        assert!(
            member.tally_delivery_read_pending(f.f.now).unwrap(),
            "an active repair needs the bounded public-read path during chain acquisition"
        );
        let mut complete = false;
        for _ in 0..150 {
            assert!(member.poll_tally_delivery_read(f.f.now).unwrap());
            assert!(member.storage_pending());
            assert!(member.tally_receive_deadline().unwrap().expires_at() <= original.expires_at());
            assert!(!member.poll_tally_delivery_read(f.f.now).unwrap());
            run_receive(member, &f.f.wallet)
                .unwrap()
                .expect("original public receive");
            assert_eq!(member.ledger.tally_supply().unwrap(), supply);
            assert_eq!(
                member.ledger.exact_authorization(&f.f.txid).unwrap(),
                consent
            );
            assert_eq!(
                member.ledger.signing_delivery_episode(&f.f.txid).unwrap(),
                delivery
            );
            assert!(member.tally.as_ref().unwrap().view.is_none());
            if member.courier.observation_complete(observation) {
                complete = true;
                break;
            }
        }
        assert!(
            complete,
            "original repair cut did not finish its actual receive receipts"
        );
        assert!(!member.tally_delivery_read_pending(f.f.now).unwrap());
        assert!(!member.poll_tally_delivery_read(f.f.now).unwrap());
        member
            .tally_repair_turn(&f.f.wallet, f.f.now, None)
            .unwrap();
        assert_eq!(
            member.tally_repair_status(&f.f.txid).unwrap().state,
            TallyRepairState::Finished
        );
        assert!(capture.entries().is_empty());
        f.cleanup();
    }
}

#[test]
fn tally_repair_foreground_read_keeps_queued_deadline_both_schemes() {
    use crate::elapsed::{Deadline, Instant};
    for musig in [false, true] {
        for interrupt in [false, true] {
            let mut f = Fixture::new(musig);
            let member = &mut f.f.members[1];
            let wallet = &f.f.wallet;
            let txid = f.f.txid;
            let now = f.f.now;
            member.fixed_manifest_cache = Default::default();
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            let before = Instant::now().unwrap();
            assert_eq!(
                member.request_tally_repair(wallet, &txid).unwrap().state,
                TallyRepairState::Queued
            );
            let admitted = Instant::now().unwrap();
            let observation = member.ledger.next_signing_observation().unwrap();
            let setup = Deadline::after(Duration::from_secs(20)).unwrap();
            while member.tally_repair_status(&txid).unwrap().state == TallyRepairState::Queued {
                assert!(setup.remaining().is_ok(), "original repair setup stalled");
                member.tally_repair_turn(wallet, now, Some(setup)).unwrap();
            }
            assert_eq!(
                member.tally_repair_status(&txid).unwrap().state,
                TallyRepairState::Reading
            );
            let original = member
                .courier
                .observation_deadline(observation)
                .expect("native repair needs bounded foreground read priority");
            let lifetime = Duration::from_secs(60);
            assert!(original.expires_at() >= before.checked_add(lifetime).unwrap());
            assert!(
                original.expires_at() <= admitted.checked_add(lifetime).unwrap(),
                "cold proof setup must not grant a new history-read lifetime"
            );
            for _ in 0..10 {
                assert_eq!(
                    member.request_tally_repair(wallet, &txid).unwrap().state,
                    TallyRepairState::Reading
                );
                assert_eq!(
                    member
                        .courier
                        .observation_deadline(observation)
                        .unwrap()
                        .expires_at(),
                    original.expires_at(),
                    "duplicate requests cannot renew network priority"
                );
            }
            assert_eq!(
                member.ledger.next_signing_observation().unwrap(),
                observation
            );
            if interrupt {
                member.tally_interrupt_repair();
            } else {
                member.tally_test_expire_repair();
                assert!(!member.tally_delivery_read_pending(now).unwrap());
                assert!(!member.poll_tally_delivery_read(now).unwrap());
                member.tally_repair_turn(wallet, now, None).unwrap();
            }
            assert_eq!(
                member.tally_repair_status(&txid).unwrap().state,
                TallyRepairState::Incomplete
            );
            assert!(member.courier.observation_deadline(observation).is_none());
            assert!(member.courier.observation_progress(observation).is_none());
            assert!(!member.tally_delivery_read_pending(now).unwrap());
            assert!(!member.poll_tally_delivery_read(now).unwrap());
            assert!(capture.entries().is_empty());
            f.cleanup();
        }
    }
}

#[test]
fn tally_repair_queued_scope_cannot_outlive_its_original_deadline() {
    for musig in [false, true] {
        let mut f = Fixture::new(musig);
        let member = &mut f.f.members[1];
        let wallet = &f.f.wallet;
        let txid = f.f.txid;
        let now = f.f.now;
        let seq = member.ledger.next_signing_observation().unwrap();
        member.fixed_manifest_cache = Default::default();
        let sources = member.held_sources(&txid).unwrap();
        assert!(!sources.is_empty());
        assert_eq!(
            member.request_tally_repair(wallet, &txid).unwrap().state,
            TallyRepairState::Queued
        );
        assert!(
            sources.iter().all(|source| member
                .fixed_manifest_cache
                .get(&source.bytes, source.author)
                .is_none()),
            "a cold manual request must defer the original's mathematics"
        );
        let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
        member.tally_repair_turn(wallet, now, None).unwrap();
        assert!(member.repair_proof_ready());
        assert_eq!(
            member.tally_repair_status(&txid).unwrap().state,
            TallyRepairState::Queued
        );
        assert!(member.courier.observation_progress(seq).is_none());
        member.tally_interrupt_repair();
        assert!(!member.repair_proof_ready());
        member.tally_test_expire_repair();
        assert_eq!(
            member.request_tally_repair(wallet, &txid).unwrap().state,
            TallyRepairState::Queued
        );
        member.tally_repair_turn(wallet, now, None).unwrap();
        assert_eq!(
            member.tally_repair_status(&txid).unwrap().state,
            TallyRepairState::Incomplete
        );
        assert!(member.courier.observation_progress(seq).is_none());
        assert_eq!(member.ledger.next_signing_observation().unwrap(), seq);
        let end = crate::elapsed::Deadline::after(Duration::from_secs(15)).unwrap();
        for _ in 0..100 {
            member.tally_repair_turn(wallet, now, Some(end)).unwrap();
        }
        assert_eq!(
            member.tally_repair_status(&txid).unwrap().state,
            TallyRepairState::Incomplete,
            "startup discovery cannot grant an expired manual check another lifetime"
        );
        assert!(member.courier.observation_progress(seq).is_none());
        assert!(capture.entries().is_empty());
        f.cleanup();
    }
}
