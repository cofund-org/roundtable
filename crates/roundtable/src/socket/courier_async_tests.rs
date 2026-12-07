//! Reducer/actor boundary regressions; all traffic remains in process.
use super::*;
use crate::socket::hub::{Authority, WriteClass, WritePermit, WriteState};
use crate::socket::seams::{ControlWrite, LinkStep, RequestPurpose};
use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey};
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    rc::Rc,
};
const NOW: u64 = 1_800_000_000;

#[test]
fn observation_deadline_refusal_survives_fresh_samples_and_priority_updates() {
    use crate::elapsed::Error;
    for error in [Error::Unavailable, Error::Backwards, Error::Expired] {
        let (mut courier, _, _, _) = create();
        courier.begin_observation(81, NOW);
        let original = NativeDeadline::after(Duration::from_secs(10)).unwrap();
        courier.prioritize_observation(81, original);
        assert_eq!(courier.observation_deadline(81), Some(original));
        assert_eq!(courier.observation_deadline_with(81, |_| Err(error)), None);
        courier.prioritize_observation(81, NativeDeadline::after(Duration::from_secs(20)).unwrap());
        assert_eq!(
            courier.observation_deadline_with(81, |_| panic!(
                "a refused observation must not resample"
            )),
            None
        );
        assert_eq!(courier.observation_priority_deadline(), None);
        assert!(
            courier.observation_progress(81).is_some(),
            "retained public facts still belong to this cut"
        );
        courier.begin_observation(82, NOW);
        courier.prioritize_observation(82, original);
        assert_eq!(courier.observation_deadline(81), None);
        assert_eq!(courier.observation_deadline(82), Some(original));
    }
}

struct Signer(Keypair);
impl Signer {
    fn new() -> Self {
        Self(Keypair::from_secret_key(
            &Secp256k1::new(),
            &SecretKey::from_slice(&[42; 32]).unwrap(),
        ))
    }
}
impl StreamSigner for Signer {
    fn public(&self) -> XOnlyPublicKey {
        self.0.x_only_public_key().0
    }
    fn sign(&self, digest: &[u8; 32]) -> Option<[u8; 64]> {
        Some(
            Secp256k1::new()
                .sign_schnorr_no_aux_rand(&Message::from_digest(*digest), &self.0)
                .serialize(),
        )
    }
}
struct ClockAt(u64);
impl Clock for ClockAt {
    fn now_unix(&self) -> u64 {
        self.0
    }
}
struct Random(u8);
impl Entropy for Random {
    fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
        self.0 += 1;
        bytes.fill(self.0);
        Some(())
    }
}
#[derive(Default)]
struct Script {
    incoming: VecDeque<Result<LinkStep, LinkError>>,
    requests: Vec<(SubscriptionId, RequestPurpose)>,
    request_limits: Vec<(SubscriptionId, u64)>,
    request_deadlines: Vec<(SubscriptionId, crate::elapsed::Deadline)>,
    request_since: Vec<(SubscriptionId, u64)>,
    publications: Vec<WritePermit>,
    /// Finish the actor write before the courier reaches the next due row.
    finish_on_publish: Option<WriteState>,
    standing_more: bool,
    sealed: bool,
    sends: usize,
    close_error: Option<LinkError>,
    request_error: Option<LinkError>,
    finite_attempts: usize,
    auto_finite: bool,
    hold_live: bool,
    advance_on_written: Option<(Rc<Cell<u64>>, u64)>,
    auth_request_pending: bool,
    auth_write_pending: bool,
    auth_writes: Vec<[u8; 32]>,
    prefix_serial: u64,
    prefixes: BTreeMap<u64, usize>,
    continuous_noise: bool,
    quiet_once: bool,
    prefix_capture_blocked: bool,
    /// Admit one unstarted write at a time, as a shared connection does. The
    /// scripted writer starts the waiting one after this many refused offers.
    single_slot: Option<usize>,
    refused_offers: usize,
    /// Granted offers, including any that the courier never submitted.
    offers: Vec<WritePermit>,
}
#[derive(Clone)]
struct Async(Rc<RefCell<Script>>);
impl RelayLink for Async {
    fn seal_ingress(&mut self) {
        self.0.borrow_mut().sealed = true;
    }
    fn ingress_drained(&self) -> bool {
        let script = self.0.borrow();
        script.sealed && script.incoming.is_empty()
    }
    fn capture_observation_prefix(&mut self) -> Option<u64> {
        let mut script = self.0.borrow_mut();
        if script.prefix_capture_blocked {
            return None;
        }
        if script.prefixes.len() >= 2 {
            return None;
        }
        script.prefix_serial += 1;
        let token = script.prefix_serial;
        let remaining = script.incoming.len();
        script.prefixes.insert(token, remaining);
        Some(token)
    }
    fn supports_observation_prefix(&self) -> bool {
        true
    }
    fn observation_prefix_drained(&self, token: u64) -> bool {
        self.0.borrow().prefixes.get(&token) == Some(&0)
    }
    fn release_observation_prefix(&mut self, token: u64) {
        self.0.borrow_mut().prefixes.remove(&token);
    }
    fn asynchronous(&self) -> bool {
        true
    }
    fn authentication_request(
        &mut self,
        _: &str,
    ) -> Result<crate::socket::hub::AuthRequest, LinkError> {
        Ok(if self.0.borrow().auth_request_pending {
            crate::socket::hub::AuthRequest::Pending
        } else {
            crate::socket::hub::AuthRequest::Proof([42; 16])
        })
    }
    fn control_pending(&self) -> bool {
        self.0.borrow().auth_write_pending
    }
    fn request(
        &mut self,
        bytes: &[u8],
        purpose: RequestPurpose,
        deadline: Deadline,
    ) -> Result<(), LinkError> {
        let json: serde_json::Value = serde_json::from_slice(bytes).unwrap();
        let id = SubscriptionId::from_wire(json[1].as_str().unwrap().as_bytes()).unwrap();
        let mut script = self.0.borrow_mut();
        if purpose.finite() {
            script.finite_attempts += 1;
            if let Some(error) = script.request_error.take() {
                return Err(error);
            }
        }
        script.requests.push((id, purpose));
        script.request_deadlines.push((id, deadline.bound()));
        script
            .request_limits
            .push((id, json[2]["limit"].as_u64().unwrap()));
        script
            .request_since
            .push((id, json[2]["since"].as_u64().unwrap_or_default()));
        if (!purpose.finite() || script.auto_finite)
            && !(purpose == RequestPurpose::Live && script.hold_live)
        {
            script.incoming.push_back(Ok(LinkStep::Written(
                ControlWrite::Request(id),
                crate::elapsed::Instant::now().unwrap(),
            )));
            let hint = if purpose == RequestPurpose::Live && script.standing_more {
                "more"
            } else {
                "finish"
            };
            script.incoming.push_back(Ok(LinkStep::Message(
                format!("[\"EOSE\",{},[\"{hint}\"]]", json[1]).into_bytes(),
            )));
        }
        Ok(())
    }
    fn publish_authorized(
        &mut self,
        _: &[u8],
        permit: WritePermit,
        _: Deadline,
    ) -> Result<(), LinkError> {
        assert!(permit.submit());
        let mut script = self.0.borrow_mut();
        if let Some(state) = script.finish_on_publish {
            assert!(permit.start());
            permit.finish(state);
        }
        script.publications.push(permit);
        Ok(())
    }
    fn offer_write_permit(
        &self,
        event_id: [u8; 32],
        grant_id: [u8; 32],
        carrier: Authority,
        class: WriteClass,
        expires: crate::elapsed::Deadline,
    ) -> Option<WritePermit> {
        let mut script = self.0.borrow_mut();
        if let Some(after) = script.single_slot {
            if let Some(waiting) = script
                .publications
                .last()
                .filter(|permit| permit.state() == WriteState::Submitted)
                .cloned()
            {
                if script.refused_offers < after {
                    script.refused_offers += 1;
                    return None;
                }
                script.refused_offers = 0;
                assert!(waiting.start());
            }
        }
        let permit = WritePermit::offer(
            Authority::adopted(),
            carrier,
            grant_id,
            event_id,
            class,
            expires,
        );
        script.offers.push(permit.clone());
        Some(permit)
    }
    fn send(&mut self, bytes: &[u8], deadline: Deadline) -> Result<(), LinkError> {
        if deadline.is_expired() {
            return Err(LinkError::Deferred);
        }
        let mut script = self.0.borrow_mut();
        assert!(!script.sealed, "write after receive-prefix seal");
        script.sends += 1;
        let value: serde_json::Value = serde_json::from_slice(bytes).unwrap();
        if value[0] == "CLOSE" {
            if let Some(error) = script.close_error.take() {
                return Err(error);
            }
        }
        if value[0] == "AUTH" {
            let id =
                crate::socket::hex::decode_32(value[1]["id"].as_str().unwrap().as_bytes()).unwrap();
            script.auth_writes.push(id);
            script.auth_write_pending = true;
            script.incoming.push_back(Ok(LinkStep::Written(
                ControlWrite::Authentication(id),
                crate::elapsed::Instant::now().unwrap(),
            )));
        }
        Ok(())
    }
    fn step(&mut self, _: Deadline) -> Result<LinkStep, LinkError> {
        let mut script = self.0.borrow_mut();
        if std::mem::take(&mut script.quiet_once) {
            return Ok(LinkStep::Quiet);
        }
        let had_input = !script.incoming.is_empty();
        let step = script.incoming.pop_front().unwrap_or(Ok(LinkStep::Quiet));
        if had_input {
            for remaining in script.prefixes.values_mut() {
                *remaining = remaining.saturating_sub(1);
            }
            if script.continuous_noise {
                script.incoming.push_back(Ok(LinkStep::Message(
                    b"[\"NOTICE\",\"later traffic\"]".to_vec(),
                )));
            }
        }
        if matches!(
            &step,
            Ok(LinkStep::Written(ControlWrite::Authentication(_), _))
        ) {
            script.auth_write_pending = false;
        }
        if matches!(&step, Ok(LinkStep::Written(..))) {
            if let Some((clock, now)) = script.advance_on_written.take() {
                clock.set(now);
            }
        }
        step
    }
}

#[test]
fn finite_observation_finishes_without_global_quiet_and_stays_historical() {
    let (mut courier, signer, mut entropy, script) = create();
    courier
        .enable_scoped_recovery("setup", &[9; 32], &[], NOW)
        .unwrap();
    script.borrow_mut().auto_finite = true;
    open(&mut courier, &signer, &mut entropy, &script);
    courier.begin_observation(1, NOW);
    script.borrow_mut().continuous_noise = true;
    script
        .borrow_mut()
        .incoming
        .push_back(Ok(LinkStep::Message(b"[\"NOTICE\",\"busy\"]".to_vec())));
    for tick in 0..80 {
        let progress = pump(&mut courier, &signer, &mut entropy, &script, NOW + tick);
        let handled = progress.admitted.iter().map(|event| event.id).collect();
        let checkpoints = progress
            .recovery_pages
            .iter()
            .map(|page| page.resolve(&handled, NOW + tick + 5))
            .collect::<Vec<_>>();
        courier.recovery_committed(&checkpoints, &handled);
        courier.observation_processed();
        if courier.observation_complete(1) {
            break;
        }
    }
    assert!(
        courier.observation_complete(1),
        "ongoing later input prevented a finite check from finishing"
    );
    assert!(
        !script.borrow().incoming.is_empty(),
        "fixture accidentally became globally quiet"
    );
    courier.detach_transport(NOW + 81);
    assert!(
        courier.observation_complete(1),
        "disconnect erased a processed historical observation"
    );
    courier.begin_observation(2, NOW + 81);
    assert!(!courier.observation_complete(1));
    assert!(
        !courier.observation_complete(2),
        "a new request inherited the previous check's receipt"
    );
}
#[test]
fn finite_read_reports_each_route_only_after_commit_and_prefix_drain() {
    let signer = Signer::new();
    let urls = (1..=3)
        .map(|port| format!("ws://127.0.0.1:{port}/"))
        .collect::<Vec<_>>();
    let scripts = (0..3)
        .map(|_| Rc::new(RefCell::new(Script::default())))
        .collect::<Vec<_>>();
    scripts[0].borrow_mut().auto_finite = true;
    scripts[1].borrow_mut().auto_finite = true;
    // Route 2 remains connected but never flushes/finishes its finite query.
    let mut c = Courier::new(
        crate::TableStream::new(signer.public()),
        urls.clone(),
        NOW - 100,
        Window {
            table_created: NOW - 100,
            backdate_margin: 0,
            now: NOW,
        },
    )
    .unwrap();
    c.enable_scoped_recovery("table", &[9; 32], &[], NOW)
        .unwrap();
    assert!(c.observation_progress(0).is_none());
    c.begin_observation(17, NOW);
    let mut entropy = Random(0);
    let mut before_commit_checked = false;
    for tick in 0..40 {
        let p = c.pump(
            &signer,
            &ClockAt(NOW + tick),
            &mut entropy,
            &mut |url: &str| {
                Ok(Async(
                    scripts[urls.iter().position(|u| u == url).unwrap()].clone(),
                ))
            },
            32,
            Deadline::after(Duration::from_secs(1)),
        );
        if !p.recovery_pages.is_empty() && !before_commit_checked {
            c.observation_processed();
            assert_eq!(
                c.observation_progress(17).unwrap().processed_routes,
                0,
                "received EOSE is not a committed observation"
            );
            before_commit_checked = true;
        }
        let handled = p.admitted.iter().map(|event| event.id).collect();
        let checkpoints = p
            .recovery_pages
            .iter()
            .map(|p| p.resolve(&handled, NOW + tick + 5))
            .collect::<Vec<_>>();
        c.recovery_committed(&checkpoints, &handled);
        // Block only the final owner prefix. Blocking from connection open
        // would also prevent the lane from delivering its finite page end.
        if c.stations[1].incremental.observation_complete(17) {
            scripts[1].borrow_mut().prefix_capture_blocked = true;
        }
        c.observation_processed();
        let progress = c.observation_progress(17).unwrap();
        assert_eq!(progress.requested_routes, 0b111);
        assert_eq!(
            progress.processed_routes & 0b110,
            0,
            "neither the undrained nor unfinished route can count"
        );
        if progress.processed_routes == 1 && c.stations[1].incremental.observation_complete(17) {
            break;
        }
    }
    assert!(before_commit_checked);
    assert!(
        c.stations[1].incremental.observation_complete(17),
        "the second route must reach F3 before testing its blocked prefix"
    );
    assert_eq!(c.observation_progress(17).unwrap().processed_routes, 1);
    scripts[1].borrow_mut().prefix_capture_blocked = false;
    for tick in 40..45 {
        let p = c.pump(
            &signer,
            &ClockAt(NOW + tick),
            &mut entropy,
            &mut |url: &str| {
                Ok(Async(
                    scripts[urls.iter().position(|u| u == url).unwrap()].clone(),
                ))
            },
            32,
            Deadline::after(Duration::from_secs(1)),
        );
        let handled = p.admitted.iter().map(|event| event.id).collect();
        let checkpoints = p
            .recovery_pages
            .iter()
            .map(|p| p.resolve(&handled, NOW + tick + 5))
            .collect::<Vec<_>>();
        c.recovery_committed(&checkpoints, &handled);
        c.observation_processed();
        if c.observation_progress(17).unwrap().processed_routes == 0b011 {
            break;
        }
    }
    let progress = c.observation_progress(17).unwrap();
    assert_eq!(progress.processed_routes, 0b011);
    assert_eq!(progress.explicit_finish_routes, 0b011);
    assert!(
        !c.observation_complete(17),
        "the existing all-route contract is unchanged"
    );
    assert_eq!(c.observation_explicit_finish(17), None);
    c.detach_transport(NOW + 46);
    assert_eq!(c.observation_progress(17), Some(progress));
    c.begin_observation(18, NOW + 47);
    assert!(c.observation_progress(17).is_none());
    assert_eq!(c.observation_progress(18).unwrap().processed_routes, 0);
}

#[test]
fn local_proof_admission_wait_does_not_spend_the_remote_auth_timeout() {
    let (mut c, s, mut e, script) = create();
    script.borrow_mut().auth_request_pending = true;
    script.borrow_mut().incoming.push_back(Ok(LinkStep::Message(
        b"[\"AUTH\",\"proof-budget\"]".to_vec(),
    )));
    pump(&mut c, &s, &mut e, &script, NOW);
    pump(&mut c, &s, &mut e, &script, NOW + 61);
    assert!(
        c.stations[0].lane.is_some(),
        "local proof admission was misclassified as a relay timeout"
    );
    assert_eq!(c.stations[0].failures, 0);
    assert!(script.borrow().auth_writes.is_empty());
    assert!(
        c.work(NOW + 61)
            .next_wakeup_unix
            .is_some_and(|at| at > NOW + 61),
        "pending local proof created an expired wakeup spin"
    );

    // Once a proof really flushes, retain the original network timeout.
    script.borrow_mut().auth_request_pending = false;
    pump(&mut c, &s, &mut e, &script, NOW + 62);
    pump(&mut c, &s, &mut e, &script, NOW + 62);
    assert_eq!(script.borrow().auth_writes.len(), 1);
    assert_eq!(c.stations[0].connected_at, NOW + 62);
    pump(&mut c, &s, &mut e, &script, NOW + 76);
    assert!(c.stations[0].lane.is_some());
    pump(&mut c, &s, &mut e, &script, NOW + 77);
    assert!(c.stations[0].lane.is_none());
    assert_eq!(c.stations[0].failures, 1);
}

#[test]
fn reauthentication_reinstalls_live_without_waiting_for_optional_deep_audit() {
    let (mut c, s, mut e, script) = create();
    c.enable_scoped_recovery("setup", &[9; 32], &[], NOW)
        .unwrap();
    script.borrow_mut().auto_finite = true;
    for _ in 0..12 {
        let p = pump(&mut c, &s, &mut e, &script, NOW);
        let cp = p
            .recovery_pages
            .iter()
            .map(|page| page.resolve(&BTreeSet::new(), NOW + 5))
            .collect::<Vec<_>>();
        c.recovery_committed(&cp, &BTreeSet::new());
    }
    assert!(c.recovery_complete());
    let old_live = c.stations[0].standing.unwrap();
    script.borrow_mut().incoming.push_back(Ok(LinkStep::Message(
        format!(
            "[\"CLOSED\",\"{}\",\"auth-required: renewed proof\"]",
            old_live.as_str()
        )
        .into_bytes(),
    )));
    let p = pump(&mut c, &s, &mut e, &script, NOW + 10);
    let cp = p
        .recovery_pages
        .iter()
        .map(|page| page.resolve(&BTreeSet::new(), NOW + 15))
        .collect::<Vec<_>>();
    c.recovery_committed(&cp, &BTreeSet::new());
    assert!(!c.recovery_complete());
    assert!(c.stations[0].standing.is_none());
    assert!(
        !c.stations[0].zero_limit_refused,
        "AUTH required incorrectly consumed the limit-zero compatibility fallback"
    );
    script
        .borrow_mut()
        .incoming
        .push_back(Ok(LinkStep::Message(b"[\"AUTH\",\"new-job\"]".to_vec())));
    pump(&mut c, &s, &mut e, &script, NOW + 10);
    let proof = *script.borrow().auth_writes.last().unwrap();
    script.borrow_mut().incoming.push_back(Ok(LinkStep::Message(
        format!(
            "[\"OK\",\"{}\",true,\"\"]",
            crate::socket::event::lower_hex(&proof)
        )
        .into_bytes(),
    )));
    for _ in 0..5 {
        pump(&mut c, &s, &mut e, &script, NOW + 10);
    }
    assert!(c.stations[0].lane.as_ref().unwrap().is_open());
    let new_live = c.stations[0]
        .standing
        .expect("authenticated live delivery waited for optional full-audit coverage");
    assert_ne!(new_live, old_live);
    assert!(
        !c.recovery_complete(),
        "listener replacement falsely certified the old AUTH gap"
    );
    let live_count = script
        .borrow()
        .requests
        .iter()
        .filter(|(_, purpose)| *purpose == RequestPurpose::Live)
        .count();
    for _ in 0..10 {
        pump(&mut c, &s, &mut e, &script, NOW + 10);
    }
    assert_eq!(
        script
            .borrow()
            .requests
            .iter()
            .filter(|(_, purpose)| *purpose == RequestPurpose::Live)
            .count(),
        live_count,
        "one authorization change repeatedly replaced its listener"
    );
}

#[test]
fn remote_live_close_can_try_limit_one_while_finite_history_is_incomplete() {
    let (mut c, s, mut e, script) = create();
    c.enable_scoped_recovery("setup", &[9; 32], &[], NOW)
        .unwrap();
    open(&mut c, &s, &mut e, &script);
    let old_live = c.stations[0].standing.unwrap();
    assert!(script.borrow().request_limits.contains(&(old_live, 0)));
    assert!(!c.recovery_complete());
    script.borrow_mut().incoming.push_back(Ok(LinkStep::Message(
        format!(
            "[\"CLOSED\",\"{}\",\"unsupported limit\"]",
            old_live.as_str()
        )
        .into_bytes(),
    )));
    pump(&mut c, &s, &mut e, &script, NOW);
    let replacement = c.stations[0]
        .standing
        .expect("limit-one fallback waited for optional finite history");
    assert_ne!(replacement, old_live);
    assert!(script.borrow().request_limits.contains(&(replacement, 1)));
    for _ in 0..5 {
        pump(&mut c, &s, &mut e, &script, NOW);
    }
    assert_eq!(
        script
            .borrow()
            .requests
            .iter()
            .filter(|(_, purpose)| *purpose == RequestPurpose::Live)
            .count(),
        2
    );
    assert!(!c.recovery_complete());
    // The existing one-time compatibility fallback is not an infinite retry.
    script.borrow_mut().incoming.push_back(Ok(LinkStep::Message(
        format!(
            "[\"CLOSED\",\"{}\",\"still unavailable\"]",
            replacement.as_str()
        )
        .into_bytes(),
    )));
    pump(&mut c, &s, &mut e, &script, NOW);
    assert!(c.stations[0].lane.is_none());
    assert_eq!(c.stations[0].failures, 1);
}

#[test]
fn restored_complete_history_needs_initial_live_written_before_courier_completion() {
    let (mut original, signer, mut entropy, script) = create();
    original
        .enable_scoped_recovery("setup", &[9; 32], &[], NOW)
        .unwrap();
    script.borrow_mut().auto_finite = true;
    let mut saved = Vec::new();
    for _ in 0..12 {
        let progress = pump(&mut original, &signer, &mut entropy, &script, NOW);
        let cp = progress
            .recovery_pages
            .iter()
            .map(|page| page.resolve(&BTreeSet::new(), NOW + 5))
            .collect::<Vec<_>>();
        for checkpoint in &cp {
            saved.retain(|old: &crate::socket::recovery_state::RecoveryCheckpoint| {
                old.relay != checkpoint.relay || old.publisher != checkpoint.publisher
            });
            saved.push(checkpoint.clone());
        }
        original.recovery_committed(&cp, &BTreeSet::new());
    }
    assert!(original.recovery_complete());
    assert!(!saved.is_empty());
    let (mut restored, signer, mut entropy, script) = create();
    restored
        .enable_scoped_recovery("setup", &[9; 32], &saved, NOW)
        .unwrap();
    script.borrow_mut().auto_finite = true;
    // Run the actual asynchronous Lane bootstrap, stopping at the same seam
    // where Courier can exhaust its turn before open_standing. Saved optional
    // history is complete, but this process has never flushed a live listener.
    let mut lane = Lane::new(Async(script.clone()), "ws://127.0.0.1:1/");
    lane.bootstrap(
        SubscriptionId::from_random([99; 16]),
        "{\"limit\":0}",
        Deadline::after(Duration::from_secs(1)),
    )
    .unwrap();
    lane.pump(
        &signer,
        &ClockAt(NOW),
        32,
        Deadline::after(Duration::from_secs(1)),
    )
    .unwrap();
    assert!(lane.is_open());
    restored.stations[0].lane = Some(lane);
    assert!(
        !restored.recovery_complete(),
        "saved history certified a new process before its initial live handoff"
    );
    for _ in 0..12 {
        let progress = pump(&mut restored, &signer, &mut entropy, &script, NOW);
        let cp = progress
            .recovery_pages
            .iter()
            .map(|page| page.resolve(&BTreeSet::new(), NOW + 5))
            .collect::<Vec<_>>();
        restored.recovery_committed(&cp, &BTreeSet::new());
    }
    assert!(restored.recovery_complete());
}

#[test]
fn bridge_upper_uses_clock_after_actual_flush_not_before_pump() {
    struct MovingClock(Rc<Cell<u64>>);
    impl Clock for MovingClock {
        fn now_unix(&self) -> u64 {
            self.0.get()
        }
    }
    let (mut c, s, mut e, script) = create();
    c.enable_scoped_recovery("setup", &[9; 32], &[], NOW)
        .unwrap();
    script.borrow_mut().hold_live = true;
    open(&mut c, &s, &mut e, &script);
    let live = c.stations[0].standing.unwrap();
    let wall = Rc::new(Cell::new(NOW));
    script.borrow_mut().advance_on_written = Some((wall.clone(), NOW + 1));
    script.borrow_mut().incoming.push_back(Ok(LinkStep::Written(
        ControlWrite::Request(live),
        crate::elapsed::Instant::now().unwrap(),
    )));
    let progress = c.pump(
        &s,
        &MovingClock(wall),
        &mut e,
        &mut |_: &str| Ok(Async(script.clone())),
        32,
        Deadline::after(Duration::from_secs(1)),
    );
    let checkpoints = progress
        .recovery_pages
        .iter()
        .map(|page| page.resolve(&BTreeSet::new(), NOW + 5))
        .collect::<Vec<_>>();
    assert!(checkpoints.iter().all(|cp| cp
        .state
        .queued
        .iter()
        .any(|range| range.until == NOW + 1)));
    assert!(!checkpoints.is_empty());
}
#[test]
fn detached_owner_requeues_active_recovery_and_finishes_without_remote_backoff() {
    let (mut c, s, mut e, script) = create();
    c.enable_scoped_recovery("setup", &[9; 32], &[], NOW)
        .unwrap();
    open(&mut c, &s, &mut e, &script);
    let old = c.stations[0].history.as_ref().unwrap().subscription;
    script.borrow_mut().incoming.push_back(Ok(LinkStep::Written(
        ControlWrite::Request(old),
        crate::elapsed::Instant::now().unwrap(),
    )));
    pump(&mut c, &s, &mut e, &script, NOW);
    c.detach_transport(NOW);
    assert!(!c.recovery_complete());
    script.borrow_mut().incoming.clear();
    script.borrow_mut().auto_finite = true;
    for _ in 0..20 {
        let progress = pump(&mut c, &s, &mut e, &script, NOW);
        let checkpoints = progress
            .recovery_pages
            .iter()
            .map(|page| page.resolve(&BTreeSet::new(), NOW + 5))
            .collect::<Vec<_>>();
        c.recovery_committed(&checkpoints, &BTreeSet::new());
        if c.recovery_complete() {
            break;
        }
    }
    assert!(
        c.recovery_complete(),
        "detached request ID kept the new owner stalled"
    );
    assert!(script
        .borrow()
        .requests
        .iter()
        .any(|(id, purpose)| *purpose == RequestPurpose::Finite && *id != old));
}
#[test]
fn retirement_in_same_turn_preserves_finite_query_validation_and_completion() {
    for complete in [false, true] {
        let (mut c, s, mut e, script) = create();
        c.enable_scoped_recovery("setup", &[9; 32], &[], NOW)
            .unwrap();
        open(&mut c, &s, &mut e, &script);
        let sub = c.stations[0].history.as_ref().unwrap().subscription;
        script.borrow_mut().incoming.push_back(Ok(LinkStep::Written(
            ControlWrite::Request(sub),
            crate::elapsed::Instant::now().unwrap(),
        )));
        let at = if complete {
            NOW
        } else {
            NOW + crate::addressing::FUTURE_BOUND_SECONDS + 1
        };
        let event =
            super::super::event::mint(&s, crate::ROUNDTABLE_KIND, "[]", "finite prefix", at)
                .unwrap();
        script.borrow_mut().incoming.push_back(Ok(LinkStep::Message(
            format!(
                "[\"EVENT\",\"{}\",{}]",
                sub.as_str(),
                String::from_utf8(event.event).unwrap()
            )
            .into_bytes(),
        )));
        if complete {
            script.borrow_mut().incoming.push_back(Ok(LinkStep::Message(
                format!("[\"EOSE\",\"{}\",[\"finish\"]]", sub.as_str()).into_bytes(),
            )));
        }
        script
            .borrow_mut()
            .incoming
            .push_back(Ok(LinkStep::Retired(sub)));
        let progress = pump(&mut c, &s, &mut e, &script, NOW + 5);
        assert_eq!(
            progress.admitted.len(),
            usize::from(complete),
            "retirement erased the finite filter before its prefix was classified"
        );
        assert_eq!(progress.inadmissible, usize::from(!complete));
        let handled = progress.admitted.iter().map(|event| event.id).collect();
        let checkpoints = progress
            .recovery_pages
            .iter()
            .map(|page| page.resolve(&handled, NOW + 10))
            .collect::<Vec<_>>();
        if complete {
            assert!(
                checkpoints.iter().any(|cp| cp.state.walk.is_some()),
                "valid head completion was discarded by later retirement"
            );
        }
    }
}
#[test]
fn live_installation_waits_for_written_then_requires_committed_bridge() {
    let (mut c, s, mut e, script) = create();
    c.enable_scoped_recovery("setup", &[9; 32], &[], NOW)
        .unwrap();
    script.borrow_mut().auto_finite = true;
    script.borrow_mut().hold_live = true;
    for _ in 0..12 {
        let progress = pump(&mut c, &s, &mut e, &script, NOW);
        let checkpoints = progress
            .recovery_pages
            .iter()
            .map(|page| page.resolve(&BTreeSet::new(), NOW + 5))
            .collect::<Vec<_>>();
        c.recovery_committed(&checkpoints, &BTreeSet::new());
    }
    assert!(
        !c.recovery_complete(),
        "a queued live request falsely certified the handoff snapshot"
    );
    let live = c.stations[0].standing.unwrap();
    script.borrow_mut().incoming.push_back(Ok(LinkStep::Written(
        ControlWrite::Request(live),
        crate::elapsed::Instant::now().unwrap(),
    )));
    let progress = pump(&mut c, &s, &mut e, &script, NOW + 30);
    assert!(
        !progress.recovery_pages.is_empty(),
        "actual live installation did not create a bridge obligation"
    );
    assert!(!c.recovery_complete());
    let checkpoints = progress
        .recovery_pages
        .iter()
        .map(|page| page.resolve(&BTreeSet::new(), NOW + 35))
        .collect::<Vec<_>>();
    c.recovery_committed(&checkpoints, &BTreeSet::new());
    script.borrow_mut().auto_finite = false;
    pump(&mut c, &s, &mut e, &script, NOW + 30);
    let range = c.stations[0].current.as_ref().unwrap().subscription;
    script.borrow_mut().incoming.push_back(Ok(LinkStep::Written(
        ControlWrite::Request(range),
        crate::elapsed::Instant::now().unwrap(),
    )));
    script.borrow_mut().incoming.push_back(Ok(LinkStep::Message(
        format!("[\"EOSE\",\"{}\",[\"finish\"]]", range.as_str()).into_bytes(),
    )));
    let progress = pump(&mut c, &s, &mut e, &script, NOW + 30);
    assert!(
        !c.recovery_complete(),
        "EOSE alone crossed the application commit boundary"
    );
    let checkpoints = progress
        .recovery_pages
        .iter()
        .map(|page| page.resolve(&BTreeSet::new(), NOW + 35))
        .collect::<Vec<_>>();
    c.recovery_committed(&checkpoints, &BTreeSet::new());
    assert!(c.recovery_complete());
}
type TestCourier = Courier<crate::TableStream, Async>;
fn create() -> (TestCourier, Signer, Random, Rc<RefCell<Script>>) {
    let (mut courier, signer, entropy) = create_routes(1);
    courier
        .enable_scoped_recovery("setup", &[9; 32], &[], NOW)
        .unwrap();
    (
        courier,
        signer,
        entropy,
        Rc::new(RefCell::new(Script::default())),
    )
}

fn create_routes(relay_count: usize) -> (TestCourier, Signer, Random) {
    let signer = Signer::new();
    let courier = Courier::new(
        crate::TableStream::new(signer.public()),
        (1..=relay_count)
            .map(|port| format!("ws://127.0.0.1:{port}/"))
            .collect(),
        NOW - 100,
        Window {
            table_created: NOW - 100,
            backdate_margin: 0,
            now: NOW,
        },
    )
    .unwrap();
    (courier, signer, Random(0))
}

#[test]
fn scoped_bootstrap_uses_table_floor_instead_of_legacy_cursor() {
    let signer = Signer::new();
    let script = Rc::new(RefCell::new(Script::default()));
    let mut courier = Courier::new(
        crate::TableStream::new(signer.public()),
        vec!["ws://127.0.0.1:1/".into()],
        0,
        Window {
            table_created: NOW - 100,
            backdate_margin: 0,
            now: NOW,
        },
    )
    .unwrap();
    courier
        .enable_scoped_recovery("setup", &[9; 32], &[], NOW)
        .unwrap();
    let mut entropy = Random(0);
    for _ in 0..4 {
        courier.pump(
            &signer,
            &ClockAt(NOW),
            &mut entropy,
            &mut |_: &str| Ok(Async(script.clone())),
            32,
            Deadline::after(Duration::from_secs(1)),
        );
    }
    let since = script
        .borrow()
        .request_since
        .first()
        .map(|(_, since)| *since);
    assert_eq!(since, Some(NOW - 100));
}
fn pump(
    c: &mut TestCourier,
    s: &Signer,
    e: &mut Random,
    script: &Rc<RefCell<Script>>,
    now: u64,
) -> Progress {
    c.pump(
        s,
        &ClockAt(now),
        e,
        &mut |_: &str| Ok(Async(script.clone())),
        32,
        Deadline::after(Duration::from_secs(1)),
    )
}
fn open(c: &mut TestCourier, s: &Signer, e: &mut Random, script: &Rc<RefCell<Script>>) {
    for _ in 0..3 {
        pump(c, s, e, script, NOW);
    }
    assert!(c.stations[0].lane.as_ref().unwrap().is_open());
}
#[test]
fn queued_finite_page_has_no_timer_and_protected_page_uses_original_written_deadline() {
    let (mut c, s, mut e, script) = create();
    open(&mut c, &s, &mut e, &script);
    let id = c.stations[0].history.as_ref().unwrap().subscription;
    assert_eq!(c.stations[0].history.as_ref().unwrap().started_at, None);
    pump(&mut c, &s, &mut e, &script, NOW + 1000);
    assert_eq!(c.stations[0].history.as_ref().unwrap().subscription, id);
    script.borrow_mut().incoming.push_back(Ok(LinkStep::Written(
        ControlWrite::Request(id),
        crate::elapsed::Instant::now()
            .unwrap()
            .checked_sub(Duration::from_secs(40))
            .unwrap(),
    )));
    pump(&mut c, &s, &mut e, &script, NOW + 1000);
    assert_eq!(
        c.stations[0].history.as_ref().unwrap().started_at,
        Some(NOW + 960)
    );
    pump(&mut c, &s, &mut e, &script, NOW + 1259);
    assert_eq!(c.stations[0].history.as_ref().unwrap().subscription, id);
    // A duplicate completion cannot renew its fixed age.
    script.borrow_mut().incoming.push_back(Ok(LinkStep::Written(
        ControlWrite::Request(id),
        crate::elapsed::Instant::now().unwrap(),
    )));
    pump(&mut c, &s, &mut e, &script, NOW + 1260);
    assert!(c.stations[0]
        .history
        .as_ref()
        .is_none_or(|request| request.subscription != id));
    let purposes = script
        .borrow()
        .requests
        .iter()
        .map(|(_, purpose)| *purpose)
        .collect::<Vec<_>>();
    assert!(purposes.contains(&RequestPurpose::Interactive));
    assert!(purposes.contains(&RequestPurpose::Live));
    assert!(purposes.contains(&RequestPurpose::Finite));
}
#[test]
fn valid_event_and_finished_page_survive_following_eof() {
    let (mut c, s, mut e, script) = create();
    open(&mut c, &s, &mut e, &script);
    let id = c.stations[0].history.as_ref().unwrap().subscription;
    let event =
        super::super::event::mint(&s, crate::ROUNDTABLE_KIND, "[]", "ciphertext", NOW - 1).unwrap();
    let id =
        serde_json::from_slice::<serde_json::Value>(&super::super::grammar::build_req(id, "{}"))
            .unwrap()[1]
            .clone();
    script.borrow_mut().incoming.extend([
        Ok(LinkStep::Message(
            format!(
                "[\"EVENT\",{id},{}]",
                String::from_utf8(event.event).unwrap()
            )
            .into_bytes(),
        )),
        Ok(LinkStep::Message(
            format!("[\"EOSE\",{id},[\"finish\"]]").into_bytes(),
        )),
        Err(LinkError::Closed),
    ]);
    let progress = pump(&mut c, &s, &mut e, &script, NOW);
    assert_eq!(progress.admitted.len(), 1);
    assert_eq!(progress.admitted[0].id, event.id);
    let candidate = progress
        .recovery_pages
        .iter()
        .find(|page| page.event_ids().any(|id| id == event.id))
        .expect("the finished page must retain its application obligation after EOF");
    assert!(candidate
        .resolve(&BTreeSet::new(), NOW + 5)
        .state
        .deferred
        .contains(&event.id));
    let handled = BTreeSet::from([event.id]);
    let committed = candidate.resolve(&handled, NOW + 5);
    assert!(!committed.state.deferred.contains(&event.id));
    c.recovery_committed(&[committed], &handled);
    assert_eq!(progress.relays_down, 1);
}
/// S21: when the relay's OK message cannot reach the courier (a full inbox
/// refused it), the hub's Accepted verdict on the write settles the attempt.
/// No expiry and no second write follow. A Refused verdict without its
/// message settles nothing.
#[test]
fn an_accepted_write_permit_settles_its_attempt_without_the_ok_message() {
    for (verdict, settles) in [(WriteState::Accepted, true), (WriteState::Refused, false)] {
        let (mut c, s, mut e, script) = create();
        c.publish_only();
        c.enable_proposal_window();
        open(&mut c, &s, &mut e, &script);
        let event =
            super::super::event::mint(&s, crate::ROUNDTABLE_KIND, "[]", "outbound", NOW).unwrap();
        c.publish(event.id, event.event, 0);
        pump(&mut c, &s, &mut e, &script, NOW);
        let permit = script.borrow().publications[0].clone();
        assert!(permit.start());
        permit.finish(WriteState::Flushed);
        pump(&mut c, &s, &mut e, &script, NOW + 1);
        assert!(matches!(
            c.outbox.row(&event.id).unwrap().attempt_state(0),
            Some(PublicationState::InFlight { .. })
        ));
        permit.finish(verdict);
        let progress = pump(&mut c, &s, &mut e, &script, NOW + 2);
        let state = c.outbox.row(&event.id).and_then(|row| row.attempt_state(0));
        if settles {
            // Acknowledged at its only relay: published, not merely dropped.
            assert!(progress.published.contains(&event.id), "{state:?}");
            assert!(
                !matches!(
                    state,
                    Some(PublicationState::InFlight { .. } | PublicationState::Pending { .. })
                ),
                "{state:?}"
            );
            pump(&mut c, &s, &mut e, &script, NOW + 40);
            assert_eq!(script.borrow().publications.len(), 1, "no second write");
        } else {
            assert!(
                matches!(state, Some(PublicationState::InFlight { .. })),
                "{state:?}"
            );
        }
    }
}
#[test]
fn queued_publication_starts_ack_timer_only_after_actor_flush() {
    let (mut c, s, mut e, script) = create();
    c.publish_only();
    c.enable_proposal_window();
    open(&mut c, &s, &mut e, &script);
    let event =
        super::super::event::mint(&s, crate::ROUNDTABLE_KIND, "[]", "outbound", NOW).unwrap();
    c.publish(event.id, event.event, 0);
    pump(&mut c, &s, &mut e, &script, NOW);
    let permit = script.borrow().publications[0].clone();
    assert_eq!(permit.state(), WriteState::Submitted);
    c.publication_progress_committed();
    assert!(
        c.outbox.row(&event.id).is_some(),
        "queued exact bytes must remain resident before flush"
    );
    pump(&mut c, &s, &mut e, &script, NOW + 1000);
    assert!(matches!(
        c.outbox.row(&event.id).unwrap().attempt_state(0),
        Some(PublicationState::Pending { .. })
    ));
    assert_eq!(script.borrow().publications.len(), 1);
    assert!(permit.start());
    permit.finish(WriteState::Flushed);
    pump(&mut c, &s, &mut e, &script, NOW + 1001);
    assert_eq!(
        c.outbox.row(&event.id).unwrap().attempt_state(0),
        Some(PublicationState::InFlight {
            sent_at: NOW + 1001,
            failures: 0
        })
    );
}
/// A shared connection admits one unstarted write at a time. Short turns
/// yield to its writer and resume without spending a new delivery attempt.
#[test]
fn bounded_turns_send_every_due_publication_through_a_single_write_slot() {
    let (mut c, s, mut e, script) = create();
    c.publish_only();
    c.enable_proposal_window();
    open(&mut c, &s, &mut e, &script);
    script.borrow_mut().single_slot = Some(3);
    for n in 0..3u64 {
        let event =
            super::super::event::mint(&s, crate::ROUNDTABLE_KIND, "[]", "outbound", NOW + n)
                .unwrap();
        c.publish(event.id, event.event, 0);
    }
    pump(&mut c, &s, &mut e, &script, NOW);
    assert_eq!(script.borrow().publications.len(), 1);
    for _ in 0..12 {
        pump(&mut c, &s, &mut e, &script, NOW);
        if script.borrow().publications.len() == 3 {
            break;
        }
    }
    assert_eq!(
        script.borrow().publications.len(),
        3,
        "refused={}, states={:?}, due={:?}",
        script.borrow().refused_offers,
        script
            .borrow()
            .publications
            .iter()
            .map(|p| p.state())
            .collect::<Vec<_>>(),
        c.outbox
            .rows()
            .map(|r| r.attempt_state(0))
            .collect::<Vec<_>>()
    );
    assert_eq!(script.borrow().offers.len(), 3);
}
#[test]
fn a_busy_write_slot_yields_without_repeated_offer_probes() {
    let (mut c, s, mut e, script) = create();
    c.publish_only();
    c.enable_proposal_window();
    open(&mut c, &s, &mut e, &script);
    script.borrow_mut().single_slot = Some(usize::MAX);
    for n in 0..3u64 {
        let event =
            super::super::event::mint(&s, crate::ROUNDTABLE_KIND, "[]", "outbound", NOW + n)
                .unwrap();
        c.publish(event.id, event.event, 0);
    }
    pump(&mut c, &s, &mut e, &script, NOW);
    let script = script.borrow();
    assert_eq!(script.publications.len(), 1);
    assert!(script.refused_offers<=1,
        "a busy socket slot must yield, not poll repeatedly while the caller holds its wallet lock: {} probes",script.refused_offers);
    assert_eq!(
        script.offers.len(),
        1,
        "no unused offer may hold the shared writer"
    );
}

#[test]
fn finished_writes_on_other_relays_keep_capacity_until_observed() {
    fn pump_routes(
        courier: &mut TestCourier,
        signer: &Signer,
        entropy: &mut Random,
        scripts: &[Rc<RefCell<Script>>; 2],
    ) {
        courier.pump(
            signer,
            &ClockAt(NOW),
            entropy,
            &mut |url: &str| {
                let route = match url {
                    "ws://127.0.0.1:1/" => 0,
                    "ws://127.0.0.1:2/" => 1,
                    _ => panic!("unexpected fixture relay"),
                };
                Ok(Async(scripts[route].clone()))
            },
            32,
            Deadline::after(Duration::from_secs(1)),
        );
    }
    for completion in [
        WriteState::Flushed,
        WriteState::Accepted,
        WriteState::Refused,
        WriteState::Unknown,
    ] {
        let (mut c, s, mut e) = create_routes(2);
        let scripts = std::array::from_fn(|_| Rc::new(RefCell::new(Script::default())));
        c.publish_only();
        c.enable_proposal_window();
        for _ in 0..8 {
            pump_routes(&mut c, &s, &mut e, &scripts);
        }
        assert!(c
            .stations
            .iter()
            .all(|station| station.lane.as_ref().is_some_and(Lane::is_open)));
        let window = super::super::outbox::PROPOSAL_IN_FLIGHT_LIMIT;
        for n in 0..window / 2 {
            let event = super::super::event::mint(
                &s,
                crate::ROUNDTABLE_KIND,
                "[]",
                "outbound",
                NOW + n as u64,
            )
            .unwrap();
            c.publish(event.id, event.event, 0);
        }
        for _ in 0..4 {
            pump_routes(&mut c, &s, &mut e, &scripts);
        }
        assert_eq!(
            scripts
                .iter()
                .map(|script| script.borrow().publications.len())
                .sum::<usize>(),
            window
        );
        for script in &scripts {
            for permit in &script.borrow().publications {
                assert!(permit.start());
                permit.finish(completion);
            }
        }
        let event = super::super::event::mint(
            &s,
            crate::ROUNDTABLE_KIND,
            "[]",
            "next",
            NOW + window as u64,
        )
        .unwrap();
        c.publish(event.id, event.event, 0);
        // This visit collects route1's receipts. The actor has also finished
        // route0, whose receipts the courier has not visited yet.
        c.drain_outbox(
            1,
            32,
            Deadline::after(Duration::from_secs(1)),
            NOW + 1,
            &mut Progress::default(),
        );
        assert_eq!(
            scripts
                .iter()
                .map(|script| script.borrow().publications.len())
                .sum::<usize>(),
            window,
            "{completion:?} on another relay still reserves its original slot"
        );
        c.observe_publication_writes(0, NOW + 1, false);
        let flights = c
            .outbox
            .rows()
            .flat_map(|row| (0..2).filter_map(move |route| row.attempt_state(route)))
            .filter(|state| matches!(state, PublicationState::InFlight { .. }))
            .count();
        assert_eq!(flights, window);
    }
}

#[test]
fn flushed_unobserved_publications_keep_the_shared_send_window_reserved() {
    for completion in [
        WriteState::Flushed,
        WriteState::Accepted,
        WriteState::Refused,
        WriteState::Unknown,
    ] {
        let (mut c, s, mut e, script) = create();
        c.publish_only();
        c.enable_proposal_window();
        open(&mut c, &s, &mut e, &script);
        script.borrow_mut().finish_on_publish = Some(completion);
        let window = super::super::outbox::PROPOSAL_IN_FLIGHT_LIMIT;
        for n in 0..=window {
            let event = super::super::event::mint(
                &s,
                crate::ROUNDTABLE_KIND,
                "[]",
                "outbound",
                NOW + n as u64,
            )
            .unwrap();
            c.publish(event.id, event.event, 0);
        }
        pump(&mut c, &s, &mut e, &script, NOW);
        assert_eq!(
            script.borrow().publications.len(),
            window,
            "{completion:?} still owns capacity before its receipt is observed"
        );
        pump(&mut c, &s, &mut e, &script, NOW + 1);
        if completion == WriteState::Accepted {
            // The hub finishes a permit as Accepted only from the relay's own
            // OK for those bytes, so that verdict is the receipt (S21): its
            // slot is free at the next pump without the OK message itself.
            assert_eq!(script.borrow().publications.len(), window + 1);
            continue;
        }
        assert_eq!(script.borrow().publications.len(), window);
        let acknowledged = c.write_permits.keys().next().unwrap().0;
        script.borrow_mut().incoming.push_back(Ok(LinkStep::Message(
            serde_json::json!([
                "OK",
                super::super::event::lower_hex(&acknowledged),
                true,
                "saved"
            ])
            .to_string()
            .into_bytes(),
        )));
        // Collection may follow sending within a pump. The next pump can use
        // the one acknowledged slot, without waiting for an attempt timeout.
        pump(&mut c, &s, &mut e, &script, NOW + 2);
        pump(&mut c, &s, &mut e, &script, NOW + 2);
        assert_eq!(script.borrow().publications.len(), window + 1);
        assert_eq!(script.borrow().offers.len(), window + 1);
    }
}

#[test]
fn an_original_timeout_requeues_younger_writes_without_counting_them_as_timeouts() {
    let (mut c, s, mut e, script) = create();
    c.publish_only();
    c.enable_proposal_window();
    open(&mut c, &s, &mut e, &script);
    script.borrow_mut().finish_on_publish = Some(WriteState::Flushed);
    let mut events = Vec::new();
    for offset in 0..2 {
        let event = super::super::event::mint(
            &s,
            crate::ROUNDTABLE_KIND,
            "[]",
            "unanswered original",
            NOW + offset,
        )
        .unwrap();
        c.publish(event.id, event.event.clone(), 0);
        pump(&mut c, &s, &mut e, &script, NOW + offset);
        c.observe_publication_writes(0, NOW + offset, false);
        assert_eq!(
            c.outbox.row(&event.id).unwrap().attempt_state(0),
            Some(PublicationState::InFlight {
                sent_at: NOW + offset,
                failures: 0,
            })
        );
        events.push(event);
    }
    let at = NOW + super::super::outbox::ATTEMPT_TIMEOUT_SECONDS;
    pump(&mut c, &s, &mut e, &script, at);
    assert!(
        c.stations[0].lane.is_none(),
        "the expired original retires the connection"
    );
    assert!(matches!(
        c.outbox.row(&events[0].id).unwrap().attempt_state(0),
        Some(PublicationState::Pending { not_before, failures: 1, reason: None }) if not_before > at
    ));
    assert!(matches!(
        c.outbox.row(&events[1].id).unwrap().attempt_state(0),
        Some(PublicationState::Pending { not_before, failures: 0, reason: None }) if not_before >= at
    ));
    for event in events {
        assert_eq!(c.outbox.row(&event.id).unwrap().event, event.event);
    }
    assert_eq!(script.borrow().publications.len(), 2);
}

#[test]
fn a_full_send_window_takes_no_offer_it_cannot_use() {
    let (mut c, s, mut e, script) = create();
    c.publish_only();
    c.enable_proposal_window();
    open(&mut c, &s, &mut e, &script);
    let window = super::super::outbox::PROPOSAL_IN_FLIGHT_LIMIT as u64;
    for n in 0..=window {
        let event =
            super::super::event::mint(&s, crate::ROUNDTABLE_KIND, "[]", "outbound", NOW + n)
                .unwrap();
        c.publish(event.id, event.event, 0);
    }
    pump(&mut c, &s, &mut e, &script, NOW);
    for permit in script.borrow().publications.iter() {
        assert!(permit.start());
        permit.finish(WriteState::Flushed);
    }
    // These writes still await relay acknowledgements. The last due event
    // cannot be sent, so it must not acquire an offer shared with other wallets.
    pump(&mut c, &s, &mut e, &script, NOW + 1);
    let script = script.borrow();
    assert_eq!(script.publications.len(), window as usize);
    assert_eq!(
        script
            .offers
            .iter()
            .filter(|permit| permit.state() == WriteState::Offered)
            .count(),
        0,
        "an offer was taken and left unused"
    );
}
#[test]
fn canceled_before_start_is_not_an_attempt_or_a_remote_outage() {
    let (mut c, s, mut e, script) = create();
    c.publish_only();
    c.require_write_permits();
    open(&mut c, &s, &mut e, &script);
    let event = super::super::event::mint(&s, crate::ROUNDTABLE_KIND, "[]", "cancel", NOW).unwrap();
    c.publish(event.id, event.event, 0);
    let owner = Authority::adopted();
    let permit = WritePermit::offer(
        owner.clone(),
        Authority::adopted(),
        [3; 32],
        event.id,
        WriteClass::DurableOriginal,
        crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap(),
    );
    assert!(permit.arm());
    assert!(c.attach_write_permit(event.id, 0, permit.clone()));
    pump(&mut c, &s, &mut e, &script, NOW);
    owner.revoke();
    assert!(!permit.start());
    script
        .borrow_mut()
        .incoming
        .push_back(Err(LinkError::Canceled));
    let progress = pump(&mut c, &s, &mut e, &script, NOW + 1);
    assert_eq!(permit.state(), WriteState::RevokedBeforeStart);
    assert_eq!(progress.relays_down, 0);
    assert_eq!(c.stations[0].failures, 0);
    assert!(c.stations[0].diagnostics.last_failure.is_none());
    assert!(matches!(
        c.outbox.row(&event.id).unwrap().attempt_state(0),
        Some(PublicationState::Pending { failures: 0, .. })
    ));
}
#[test]
fn local_admission_failure_never_ratchets_remote_backoff() {
    let (mut c, s, mut e, _) = create();
    for now in NOW..NOW + 4 {
        let progress = c.pump(
            &s,
            &ClockAt(now),
            &mut e,
            &mut |_: &str| Err(LinkError::Deferred),
            16,
            Deadline::after(Duration::from_secs(1)),
        );
        assert_eq!(progress.relays_down, 0);
        assert_eq!(c.stations[0].failures, 0);
        assert!(c.stations[0].diagnostics.last_failure.is_none());
    }
}

#[test]
fn bounded_eose_prefix_waits_for_already_queued_auth_veto() {
    for (challenge, capture_blocked) in [(false, false), (true, false), (false, true), (true, true)]
    {
        let (mut c, s, mut e, script) = create();
        open(&mut c, &s, &mut e, &script);
        let id = c.stations[0].history.as_ref().unwrap().subscription;
        let wire = serde_json::from_slice::<serde_json::Value>(&super::super::grammar::build_req(
            id, "{}",
        ))
        .unwrap()[1]
            .clone();
        script.borrow_mut().incoming.extend([
            Ok(LinkStep::Message(
                format!("[\"EOSE\",{wire},[\"finish\"]]").into_bytes(),
            )),
            Ok(LinkStep::Message(if challenge {
                b"[\"AUTH\",\"queued-challenge\"]".to_vec()
            } else {
                format!("[\"CLOSED\",{wire},\"auth-required: proof\"]").into_bytes()
            })),
        ]);
        script.borrow_mut().prefix_capture_blocked = capture_blocked;
        let lane = c.stations[0].lane.as_mut().unwrap();
        let first = lane
            .pump(
                &s,
                &ClockAt(NOW),
                1,
                Deadline::after(Duration::from_secs(1)),
            )
            .unwrap();
        assert!(
            first.completed.is_empty(),
            "EOSE must await the captured prefix"
        );
        // SharedLink reports local try-lock deferral as Quiet. It is not an
        // empty admitted prefix when a previously captured marker is pending.
        script.borrow_mut().quiet_once = true;
        let deferred = lane
            .pump(
                &s,
                &ClockAt(NOW),
                1,
                Deadline::after(Duration::from_secs(1)),
            )
            .unwrap();
        assert!(
            deferred.completed.is_empty(),
            "local deferral must not certify a pending prefix"
        );
        script.borrow_mut().prefix_capture_blocked = false;
        let second = lane
            .pump(
                &s,
                &ClockAt(NOW),
                1,
                Deadline::after(Duration::from_secs(1)),
            )
            .unwrap();
        assert!(second.completed.is_empty());
        assert!(second.requests_invalidated || second.authentication_required);
    }
}

#[test]
fn standing_zero_limit_more_is_not_an_auth_barrier_for_independent_recovery() {
    let (mut c, s, mut e, script) = create();
    c.enable_scoped_recovery("setup", &[9; 32], &[], NOW)
        .unwrap();
    script.borrow_mut().standing_more = true;
    open(&mut c, &s, &mut e, &script);
    let candidates = c.stations[0].incremental.candidates(NOW);
    for candidate in candidates {
        let checkpoint = candidate.resolve(&BTreeSet::new(), NOW + 5);
        assert!(
            !checkpoint.state.barrier,
            "a deliberately omitted live prefix cannot create an AUTH barrier"
        );
    }
    assert!(
        c.stations[0].history.is_some(),
        "independent finite catch-up must remain active"
    );
}

#[test]
fn sealed_prefix_drains_across_budgets_without_reconnecting_or_writing() {
    let (mut c, s, mut e, script) = create();
    open(&mut c, &s, &mut e, &script);
    let sub = c.stations[0].standing.unwrap();
    let mut expected = Vec::new();
    for content in ["claim", "refusal", "receipt"] {
        let event =
            super::super::event::mint(&s, crate::ROUNDTABLE_KIND, "[]", content, NOW).unwrap();
        expected.push(event.id);
        script.borrow_mut().incoming.push_back(Ok(LinkStep::Message(
            format!(
                "[\"EVENT\",\"{}\",{}]",
                sub.as_str(),
                String::from_utf8(event.event).unwrap()
            )
            .into_bytes(),
        )));
    }
    let before = (script.borrow().requests.len(), script.borrow().sends);
    c.seal_ingress();
    assert!(!c.ingress_drained());
    c.publish([77; 32], b"queued must remain unsent".to_vec(), 0);
    let mut got = Vec::new();
    for _ in 0..4 {
        let p = c.pump(
            &s,
            &ClockAt(NOW),
            &mut e,
            &mut |_: &str| -> Result<Async, LinkError> { panic!("reconnect after seal") },
            1,
            Deadline::after(Duration::from_secs(1)),
        );
        got.extend(p.admitted.into_iter().map(|event| event.id));
        if got.len() < expected.len() {
            assert!(!c.ingress_drained());
        }
    }
    assert_eq!(got, expected);
    assert!(c.ingress_drained());
    assert!(!c.ingress_failed());
    assert_eq!(
        before,
        (script.borrow().requests.len(), script.borrow().sends)
    );
    assert!(script.borrow().publications.is_empty());
}
#[test]
fn failed_sealed_prefix_never_becomes_successfully_drained() {
    for gap in [false, true] {
        let (mut c, s, mut e, script) = create();
        open(&mut c, &s, &mut e, &script);
        script.borrow_mut().incoming.push_back(if gap {
            Ok(LinkStep::Lagged)
        } else {
            Err(LinkError::Closed)
        });
        if !gap {
            // A failure that leaves admitted bytes inaccessible cannot certify
            // the frozen prefix, unlike EOF after its last captured byte.
            script
                .borrow_mut()
                .incoming
                .push_back(Ok(LinkStep::Message(b"unreduced prefix".to_vec())));
        }
        c.seal_ingress();
        for _ in 0..2 {
            pump(&mut c, &s, &mut e, &script, NOW);
        }
        assert!(c.ingress_failed());
        assert!(!c.ingress_drained());
    }
}

#[test]
fn empty_offline_seal_and_valid_prefix_before_eof_are_successfully_reduced() {
    for prefix in [false, true] {
        let (mut c, s, mut e, script) = create();
        open(&mut c, &s, &mut e, &script);
        let mut expected = Vec::new();
        if prefix {
            let sub = c.stations[0].standing.unwrap();
            let event = super::super::event::mint(
                &s,
                crate::ROUNDTABLE_KIND,
                "[]",
                "captured evidence",
                NOW,
            )
            .unwrap();
            expected.push(event.id);
            script.borrow_mut().incoming.push_back(Ok(LinkStep::Message(
                format!(
                    "[\"EVENT\",\"{}\",{}]",
                    sub.as_str(),
                    String::from_utf8(event.event).unwrap()
                )
                .into_bytes(),
            )));
        }
        script
            .borrow_mut()
            .incoming
            .push_back(Err(LinkError::Closed));
        c.seal_ingress();
        let p = pump(&mut c, &s, &mut e, &script, NOW);
        assert_eq!(
            p.admitted
                .into_iter()
                .map(|event| event.id)
                .collect::<Vec<_>>(),
            expected
        );
        assert!(c.ingress_drained());
        assert!(
            !c.ingress_failed(),
            "EOF cannot erase successfully reduced evidence"
        );
        assert!(
            !c.recovery_complete(),
            "offline best effort is not a complete history scan"
        );
    }
}

#[test]
fn fresh_delivery_read_retires_unfinished_range_without_waiting_for_its_timeout() {
    let (mut c, s, mut e, script) = create();
    c.enable_scoped_recovery("table", &[9; 32], &[], NOW)
        .unwrap();
    open(&mut c, &s, &mut e, &script);
    c.begin_observation(71, NOW);
    for tick in 0..5 {
        pump(&mut c, &s, &mut e, &script, NOW + tick);
    }
    assert!(c.stations[0].current.is_some());
    assert!(!c.observation_complete(71));
    c.begin_fresh_observation(72, NOW + 5).unwrap();
    script.borrow_mut().auto_finite = true;
    for tick in 5..30 {
        // Repeated caller polling must not keep moving the cut.
        c.begin_fresh_observation(72, NOW + tick).unwrap();
        let progress = pump(&mut c, &s, &mut e, &script, NOW + tick);
        let handled = progress.admitted.iter().map(|event| event.id).collect();
        let checkpoints = progress
            .recovery_pages
            .iter()
            .map(|p| p.resolve(&handled, NOW + tick + 1))
            .collect::<Vec<_>>();
        c.recovery_committed(&checkpoints, &handled);
        c.observation_processed();
        if c.observation_complete(72) {
            break;
        }
    }
    assert!(
        c.observation_complete(72),
        "old range prevented the post-send read"
    );
    assert!(!c.observation_complete(71));
    assert!(
        c.stations[0].lane.as_ref().unwrap().is_open(),
        "refreshing a goal must keep the usable connection"
    );
}

#[test]
fn entropy_failure_prevents_default_link_authentication_without_an_os_fallback() {
    // This port intentionally uses the generic RelayLink default. Its only
    // randomness must come from the calling protocol runtime.
    struct Unmanaged(Async);
    impl RelayLink for Unmanaged {
        fn send(&mut self, bytes: &[u8], deadline: Deadline) -> Result<(), LinkError> {
            self.0.send(bytes, deadline)
        }
        fn step(&mut self, deadline: Deadline) -> Result<LinkStep, LinkError> {
            self.0.step(deadline)
        }
    }
    struct Source {
        available: bool,
        calls: usize,
    }
    impl Entropy for Source {
        fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
            self.calls += 1;
            assert_eq!(bytes.len(), 16);
            bytes.fill(7);
            self.available.then_some(())
        }
    }
    struct CountSigner {
        inner: Signer,
        calls: Cell<usize>,
    }
    impl StreamSigner for CountSigner {
        fn public(&self) -> XOnlyPublicKey {
            self.inner.public()
        }
        fn sign(&self, digest: &[u8; 32]) -> Option<[u8; 64]> {
            self.calls.set(self.calls.get() + 1);
            self.inner.sign(digest)
        }
    }
    for available in [false, true] {
        let script = Rc::new(RefCell::new(Script::default()));
        script.borrow_mut().incoming.push_back(Ok(LinkStep::Message(
            b"[\"AUTH\",\"entropy-test\"]".to_vec(),
        )));
        let mut lane = Lane::new(Unmanaged(Async(script.clone())), "ws://127.0.0.1:1/");
        let signer = CountSigner {
            inner: Signer::new(),
            calls: Cell::new(0),
        };
        let mut source = Source {
            available,
            calls: 0,
        };
        let turn = lane
            .pump_with_entropy(
                &signer,
                &ClockAt(NOW),
                &mut source,
                16,
                Deadline::after(Duration::from_secs(1)),
            )
            .unwrap();
        assert_eq!(source.calls, 1);
        assert_eq!(signer.calls.get(), usize::from(available));
        assert_eq!(script.borrow().sends, usize::from(available));
        if available {
            assert!(turn.failure.is_none());
            assert!(matches!(lane.phase(), AuthPhase::AuthSent(_)));
        } else {
            assert_eq!(turn.failure, Some(LaneError::Link(LinkError::Broken)));
            assert!(!lane.is_open());
        }
    }
}

#[test]
fn finite_read_keeps_connection_when_close_has_no_local_admission() {
    let (mut c, s, mut e, script) = create();
    c.enable_scoped_recovery("table", &[9; 32], &[], NOW)
        .unwrap();
    script.borrow_mut().auto_finite = true;
    open(&mut c, &s, &mut e, &script);
    c.begin_fresh_observation(81, NOW).unwrap();
    script.borrow_mut().close_error = Some(LinkError::Deferred);
    for tick in 0..40 {
        let p = pump(&mut c, &s, &mut e, &script, NOW + tick);
        assert!(
            c.stations[0].lane.is_some(),
            "local CLOSE deferral discarded the connection"
        );
        assert_eq!(c.observation_episode, 81);
        let handled = p.admitted.iter().map(|event| event.id).collect();
        let checkpoints = p
            .recovery_pages
            .iter()
            .map(|page| page.resolve(&handled, NOW + tick + 1))
            .collect::<Vec<_>>();
        c.recovery_committed(&checkpoints, &handled);
        c.observation_processed();
        if c.observation_complete(81) {
            break;
        }
        assert!(
            c.observation_pollable(81),
            "deferred close stranded the original public read"
        );
    }
    assert!(
        script.borrow().close_error.is_none(),
        "fixture never attempted CLOSE"
    );
    assert!(c.observation_complete(81));
}

#[test]
fn finite_read_keeps_expired_close_owed_without_writing_or_reopening() {
    let (mut c, s, mut e, script) = create();
    c.enable_scoped_recovery("table", &[9; 32], &[], NOW)
        .unwrap();
    open(&mut c, &s, &mut e, &script);
    c.begin_observation(82, NOW);
    let id = script.borrow().requests.last().unwrap().0;
    let before = script.borrow().sends;
    c.stations[0]
        .lane
        .as_mut()
        .unwrap()
        .retire(
            id,
            Deadline::from_bound(crate::elapsed::Deadline::expired()),
        )
        .unwrap();
    assert_eq!(
        script.borrow().sends,
        before,
        "expired turn submitted a CLOSE"
    );
    assert!(
        !c.stations[0].lane.as_ref().unwrap().is_open(),
        "new requests passed an owed CLOSE"
    );
    assert!(
        c.observation_pollable(82),
        "the next public poll must be allowed to close the old request"
    );
    pump(&mut c, &s, &mut e, &script, NOW + 1);
    assert!(script.borrow().sends > before);
    assert!(c.stations[0].lane.as_ref().unwrap().is_open());
}

#[test]
fn finite_read_close_failure_still_retires_broken_or_revoked_connection() {
    for error in [
        LinkError::Broken,
        LinkError::Closed,
        LinkError::Canceled,
        LinkError::Refused,
    ] {
        let (mut c, s, mut e, script) = create();
        c.enable_scoped_recovery("table", &[9; 32], &[], NOW)
            .unwrap();
        script.borrow_mut().auto_finite = true;
        open(&mut c, &s, &mut e, &script);
        c.begin_fresh_observation(83, NOW).unwrap();
        script.borrow_mut().close_error = Some(error);
        for tick in 0..40 {
            let p = pump(&mut c, &s, &mut e, &script, NOW + tick);
            let handled = p.admitted.iter().map(|event| event.id).collect();
            let checkpoints = p
                .recovery_pages
                .iter()
                .map(|page| page.resolve(&handled, NOW + tick + 1))
                .collect::<Vec<_>>();
            c.recovery_committed(&checkpoints, &handled);
            if script.borrow().close_error.is_none() {
                break;
            }
        }
        assert!(script.borrow().close_error.is_none());
        assert!(
            c.stations[0].lane.is_none(),
            "non-deferrable CLOSE failure was hidden: {error:?}"
        );
        assert!(!c.observation_complete(83));
    }
}

#[test]
fn finite_read_request_deferral_keeps_connection_and_original_observation() {
    let (mut c, s, mut e, script) = create();
    c.enable_scoped_recovery("table", &[9; 32], &[], NOW)
        .unwrap();
    script.borrow_mut().auto_finite = true;
    open(&mut c, &s, &mut e, &script);
    c.begin_fresh_observation(84, NOW).unwrap();
    script.borrow_mut().request_error = Some(LinkError::Deferred);
    let attempts = c.stations[0].diagnostics.attempts;
    for tick in 0..40 {
        let p = pump(&mut c, &s, &mut e, &script, NOW + tick);
        assert!(
            c.stations[0].lane.is_some(),
            "local REQ deferral discarded the connection"
        );
        assert_eq!(c.stations[0].diagnostics.attempts, attempts);
        assert_eq!(c.observation_episode, 84);
        let handled = p.admitted.iter().map(|event| event.id).collect();
        let checkpoints = p
            .recovery_pages
            .iter()
            .map(|page| page.resolve(&handled, NOW + tick + 1))
            .collect::<Vec<_>>();
        c.recovery_committed(&checkpoints, &handled);
        c.observation_processed();
        if c.observation_complete(84) {
            break;
        }
    }
    assert!(
        script.borrow().request_error.is_none(),
        "no deferred REQ attempted"
    );
    assert!(c.observation_complete(84), "original read never completed");
}

#[test]
fn finite_read_request_failure_still_retires_broken_or_revoked_connection() {
    for error in [
        LinkError::Broken,
        LinkError::Closed,
        LinkError::Canceled,
        LinkError::Refused,
    ] {
        let (mut c, s, mut e, script) = create();
        c.enable_scoped_recovery("table", &[9; 32], &[], NOW)
            .unwrap();
        script.borrow_mut().auto_finite = true;
        open(&mut c, &s, &mut e, &script);
        c.begin_fresh_observation(85, NOW).unwrap();
        script.borrow_mut().request_error = Some(error);
        for tick in 0..40 {
            let p = pump(&mut c, &s, &mut e, &script, NOW + tick);
            let handled = p.admitted.iter().map(|event| event.id).collect();
            let checkpoints = p
                .recovery_pages
                .iter()
                .map(|page| page.resolve(&handled, NOW + tick + 1))
                .collect::<Vec<_>>();
            c.recovery_committed(&checkpoints, &handled);
            if script.borrow().request_error.is_none() {
                break;
            }
        }
        assert!(script.borrow().request_error.is_none());
        assert!(
            c.stations[0].lane.is_none(),
            "non-deferrable REQ failure hidden: {error:?}"
        );
        assert!(!c.observation_complete(85));
    }
}

#[test]
fn finite_read_request_deferrals_keep_the_shared_credit_bound() {
    let (mut c, s, mut e, script) = create();
    c.enable_scoped_recovery("table", &[9; 32], &[], NOW)
        .unwrap();
    script.borrow_mut().auto_finite = true;
    open(&mut c, &s, &mut e, &script);
    c.begin_fresh_observation(86, NOW).unwrap();
    let before = script.borrow().finite_attempts;
    for _ in 0..30 {
        script.borrow_mut().request_error = Some(LinkError::Deferred);
        let p = pump(&mut c, &s, &mut e, &script, NOW);
        assert!(c.stations[0].lane.is_some());
        let handled = p.admitted.iter().map(|event| event.id).collect();
        let checkpoints = p
            .recovery_pages
            .iter()
            .map(|page| page.resolve(&handled, NOW))
            .collect::<Vec<_>>();
        c.recovery_committed(&checkpoints, &handled);
        c.observation_processed();
        assert!(!c.observation_complete(86));
    }
    let attempted = script.borrow().finite_attempts - before;
    assert!(
        attempted > 0 && attempted <= 6,
        "deferral bypassed the shared burst: {attempted}"
    );
    let before = script.borrow().finite_attempts;
    pump(&mut c, &s, &mut e, &script, NOW);
    assert_eq!(
        script.borrow().finite_attempts,
        before,
        "polling minted a new credit"
    );
}

/// Preparing a filter can exhaust the reducer slice before any link call. Such
/// work owes its ordinary receipt, but must not spend the only network credit.
#[test]
fn finite_read_expired_preparation_preserves_unattempted_credit_and_original_debt() {
    struct ExpiringEntropy<'a> {
        inner: &'a mut Random,
        deadline: Deadline,
    }
    impl Entropy for ExpiringEntropy<'_> {
        fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
            self.inner.fill(bytes)?;
            while let Some(remaining) = self.deadline.remaining() {
                std::thread::sleep(remaining);
            }
            Some(())
        }
    }
    for head in [false, true] {
        for shared in [false, true] {
            let (mut c, s, mut e, script) = create();
            c.enable_scoped_recovery("table", &[9; 32], &[], NOW)
                .unwrap();
            script.borrow_mut().auto_finite = true;
            for tick in 0..40 {
                let p = pump(&mut c, &s, &mut e, &script, NOW + tick);
                let handled = p.admitted.iter().map(|event| event.id).collect();
                let checkpoints = p
                    .recovery_pages
                    .iter()
                    .map(|page| page.resolve(&handled, NOW + tick))
                    .collect::<Vec<_>>();
                c.recovery_committed(&checkpoints, &handled);
                if c.recovery_complete() {
                    break;
                }
            }
            assert!(c.recovery_complete());
            let at = NOW + 100;
            c.begin_fresh_observation(87, at).unwrap();
            assert!(c.stations[0].incremental.ready(head, at));
            c.recovery.observe(at - 1);
            while c.recovery.available() {
                c.recovery.charge();
            }
            c.recovery.observe(at);
            let mut allowance = RecoverySchedule::new(at - 1);
            while allowance.available() {
                allowance.charge();
            }
            allowance.observe(at);
            let mut allowance = shared.then_some(&mut allowance);
            let before = script.borrow().finite_attempts;
            let connections = c.stations[0].diagnostics.attempts;
            let deadline = Deadline::after(Duration::from_millis(20));
            let mut expiring = ExpiringEntropy {
                inner: &mut e,
                deadline,
            };
            assert!(
                !c.drive_incremental(0, head, &mut expiring, deadline, at, &mut allowance)
                    .unwrap(),
                "expired preparation attempted a network request"
            );
            assert_eq!(script.borrow().finite_attempts, before);
            assert!(
                c.recovery_available(&allowance),
                "unattempted work spent a credit"
            );
            assert_eq!(c.observation_episode, 87);
            assert_eq!(c.stations[0].diagnostics.attempts, connections);
            assert!(c.stations[0].lane.as_ref().unwrap().is_open());
            assert!(c.stations[0].history.is_none() && c.stations[0].current.is_none());
            let r = &c.stations[0].incremental;
            let candidates = r.candidates(at);
            assert!(
                !candidates.is_empty(),
                "unattempted preparation lost its receipt"
            );
            assert!(!r.ready(head, at), "retry overtook the original receipt");
            assert!(!c.observation_complete(87));
            let checkpoints = candidates
                .iter()
                .map(|page| page.resolve(&BTreeSet::new(), at))
                .collect::<Vec<_>>();
            c.recovery_committed(&checkpoints, &BTreeSet::new());
            assert!(
                !c.observation_complete(87),
                "local retirement fabricated coverage"
            );
            assert!(c
                .drive_incremental(
                    0,
                    head,
                    &mut e,
                    Deadline::after(Duration::from_secs(1)),
                    at,
                    &mut allowance
                )
                .unwrap());
            assert_eq!(script.borrow().finite_attempts, before + 1);
            assert!(
                !c.recovery_available(&allowance),
                "real attempt did not spend the credit"
            );
            assert!(!c
                .drive_incremental(
                    0,
                    !head,
                    &mut e,
                    Deadline::after(Duration::from_secs(1)),
                    at,
                    &mut allowance
                )
                .unwrap());
            assert_eq!(script.borrow().finite_attempts, before + 1);
            assert_eq!(c.observation_episode, 87);
        }
    }
}

#[path = "courier_owned_observation_tests.rs"]
mod owned_observation;

#[test]
fn foreground_observation_keeps_original_deadline_and_releases_advisory_heads() {
    let (mut c, s, mut e, script) = create();
    c.enable_scoped_recovery("table", &[9; 32], &[], NOW)
        .unwrap();
    open(&mut c, &s, &mut e, &script);
    c.begin_fresh_observation(92, NOW).unwrap();
    let until = crate::elapsed::Deadline::after(Duration::from_secs(30)).unwrap();
    c.prioritize_observation(92, until);
    let later = crate::elapsed::Deadline::after(Duration::from_secs(60)).unwrap();
    c.prioritize_observation(92, later);
    // Intersection retains the earlier end and the stricter lower bound.
    // Separate kernel reads need not have identical start timestamps.
    let expected = until.intersect(later);
    c.prioritize_observation(93, crate::elapsed::Deadline::expired());
    assert_eq!(
        c.observation_priority_deadline().map(|d| d.expires_at()),
        Some(until.expires_at())
    );
    let before = script.borrow().requests.len();
    script.borrow_mut().auto_finite = true;
    for tick in 0..30 {
        c.begin_fresh_observation(92, NOW + tick).unwrap();
        let progress = pump(&mut c, &s, &mut e, &script, NOW + tick);
        let handled = progress.admitted.iter().map(|event| event.id).collect();
        let checkpoints = progress
            .recovery_pages
            .iter()
            .map(|page| page.resolve(&handled, NOW + tick + 1))
            .collect::<Vec<_>>();
        c.recovery_committed(&checkpoints, &handled);
        c.observation_processed();
        assert!(
            c.stations[0].history.is_none(),
            "advisory head took the foreground page slot"
        );
        if c.observation_complete(92) {
            break;
        }
    }
    assert!(c.observation_complete(92));
    let requests = script.borrow();
    let observed = requests.requests[before..]
        .iter()
        .filter(|(_, purpose)| *purpose == RequestPurpose::Observation)
        .collect::<Vec<_>>();
    assert!(!observed.is_empty());
    for (id, _) in observed {
        assert_eq!(
            requests
                .request_deadlines
                .iter()
                .find(|(sent, _)| sent == id)
                .unwrap()
                .1,
            expected
        );
    }
    drop(requests);
    c.prioritize_observation(92, crate::elapsed::Deadline::expired());
    c.prioritize_observation(92, until);
    assert_eq!(
        c.observation_priority_deadline(),
        None,
        "expired priority was renewed"
    );
    pump(&mut c, &s, &mut e, &script, NOW + 61);
    assert!(
        c.stations[0].history.is_some(),
        "expired priority stranded ordinary heads"
    );
    c.begin_fresh_observation(93, NOW + 62).unwrap();
    assert_eq!(
        c.observation_priority, None,
        "replacement inherited old priority"
    );
}

#[path = "courier_intake_budget_tests.rs"]
mod intake_budget;
