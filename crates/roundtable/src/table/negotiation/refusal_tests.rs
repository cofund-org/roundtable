use super::super::test_support::{account, key, layout, setup};
use super::*;
use crate::socket::{
    grammar::SubscriptionId,
    seams::{Clock, Deadline, Entropy, LinkError, LinkStep, RelayLink, RequestPurpose},
};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::{Arc, Mutex},
};

const NOW: u64 = 1_800_620_000;
struct At;
impl Clock for At {
    fn now_unix(&self) -> u64 {
        NOW
    }
}
struct Random(u8);
struct MovingAt(Arc<std::sync::atomic::AtomicU64>);
impl Clock for MovingAt {
    fn now_unix(&self) -> u64 {
        self.0.load(std::sync::atomic::Ordering::Relaxed)
    }
}
impl Entropy for Random {
    fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
        self.0 = self.0.wrapping_add(1);
        bytes.fill(self.0);
        Some(())
    }
}
#[derive(Default)]
struct Script {
    allowed: BTreeSet<(String, String)>,
    gaps: BTreeSet<(String, String)>,
}
struct Link {
    script: Arc<Mutex<Script>>,
    url: String,
    author: String,
    held: Vec<SubscriptionId>,
    incoming: VecDeque<LinkStep>,
    prefix_serial: u64,
    prefixes: BTreeMap<u64, usize>,
}
impl Link {
    fn finish(&mut self, id: SubscriptionId) {
        self.incoming.push_back(LinkStep::Message(
            format!("[\"EOSE\",\"{}\",[\"finish\"]]", id.as_str()).into_bytes(),
        ));
    }
}
impl RelayLink for Link {
    fn request(
        &mut self,
        raw: &[u8],
        purpose: RequestPurpose,
        _: Deadline,
    ) -> Result<(), LinkError> {
        let value: serde_json::Value = serde_json::from_slice(raw).unwrap();
        let sub = SubscriptionId::from_wire(value[1].as_str().unwrap().as_bytes()).unwrap();
        self.author = value[2]["authors"][0].as_str().unwrap().into();
        if purpose != RequestPurpose::Finite
            || self
                .script
                .lock()
                .unwrap()
                .allowed
                .contains(&(self.author.clone(), self.url.clone()))
        {
            self.finish(sub);
        } else {
            self.held.push(sub);
        }
        Ok(())
    }
    fn send(&mut self, raw: &[u8], _: Deadline) -> Result<(), LinkError> {
        let value: serde_json::Value = serde_json::from_slice(raw).unwrap();
        assert_eq!(
            value[0], "CLOSE",
            "read-only observer sent application traffic"
        );
        let sub = SubscriptionId::from_wire(value[1].as_str().unwrap().as_bytes()).unwrap();
        self.held.retain(|held| *held != sub);
        Ok(())
    }
    fn step(&mut self, _: Deadline) -> Result<LinkStep, LinkError> {
        let key = (self.author.clone(), self.url.clone());
        if self.script.lock().unwrap().gaps.remove(&key) {
            return Ok(LinkStep::Lagged);
        }
        if self.script.lock().unwrap().allowed.contains(&key) {
            for sub in std::mem::take(&mut self.held) {
                self.finish(sub);
            }
        }
        let next = self.incoming.pop_front();
        if next.is_some() {
            for remaining in self.prefixes.values_mut() {
                *remaining = remaining.saturating_sub(1);
            }
        }
        Ok(next.unwrap_or(LinkStep::Quiet))
    }
    fn capture_observation_prefix(&mut self) -> Option<u64> {
        self.prefix_serial += 1;
        self.prefixes
            .insert(self.prefix_serial, self.incoming.len());
        Some(self.prefix_serial)
    }
    fn supports_observation_prefix(&self) -> bool {
        true
    }
    fn observation_prefix_drained(&self, token: u64) -> bool {
        self.prefixes.get(&token) == Some(&0)
    }
    fn release_observation_prefix(&mut self, token: u64) {
        self.prefixes.remove(&token);
    }
}

#[test]
fn queued_expired_observer_bound_cannot_start_either_lane() {
    let founder = Participant::found(
        &layout("observer-original-deadline"),
        setup(),
        key(121),
        account(122),
        NOW,
    )
    .unwrap();
    let mut observer = InvitationObserver::new(&founder.invitation(1).unwrap(), NOW).unwrap();
    observer.runtime = Runtime::new(At, Random(0), |_, _| {
        panic!("expired observer dispatched a new connection")
    });
    observer.begin_check(1, NOW);
    observer
        .poll_until(NOW, crate::elapsed::Deadline::expired())
        .unwrap();
    assert!(!observer.check_complete(1));
    assert!(observer.refusals.is_empty());
}

#[test]
fn scanned_requires_both_planes_and_every_route_without_a_gap() {
    let mut options = setup();
    options.formation_routes = vec![
        "wss://observer-a.example/".into(),
        "wss://observer-b.example/".into(),
    ];
    let routes = options.formation_routes.clone();
    let founder = Participant::found(
        &layout("observer-complete-scan"),
        options,
        key(121),
        account(122),
        NOW,
    )
    .unwrap();
    let mut observer = InvitationObserver::new(&founder.invitation(1).unwrap(), NOW).unwrap();
    let setup_author = observer.channels.stream(false).public().to_string();
    let control_author = observer.channels.stream(true).public().to_string();
    let script = Arc::new(Mutex::new(Script::default()));
    for url in &routes {
        script
            .lock()
            .unwrap()
            .allowed
            .insert((setup_author.clone(), url.clone()));
    }
    let for_connector = script.clone();
    observer.runtime = Runtime::new(At, Random(0), move |url, _| {
        Ok(RuntimeLink::new(Link {
            script: for_connector.clone(),
            url: url.into(),
            author: String::new(),
            held: Vec::new(),
            incoming: VecDeque::new(),
            prefix_serial: 0,
            prefixes: BTreeMap::new(),
        }))
    });
    for _ in 0..24 {
        assert!(!observer.poll(NOW).unwrap().scanned);
    }
    assert!(
        observer.lanes[0].recovery_complete(),
        "setup did not finish its independent scan"
    );
    assert!(
        !observer.lanes[1].recovery_complete(),
        "control was deliberately stalled"
    );

    script
        .lock()
        .unwrap()
        .allowed
        .insert((control_author.clone(), routes[0].clone()));
    for _ in 0..24 {
        assert!(
            !observer.poll(NOW).unwrap().scanned,
            "one control route cannot certify both routes"
        );
    }
    script
        .lock()
        .unwrap()
        .allowed
        .insert((control_author.clone(), routes[1].clone()));
    let mut scanned = false;
    for _ in 0..24 {
        scanned |= observer.poll(NOW).unwrap().scanned;
    }
    assert!(
        scanned,
        "fully handled setup/control coverage should report the completed scan"
    );
    assert!(
        observer.poll(NOW).unwrap().scanned,
        "completion is retained state, not only this turn's checkpoint delta"
    );

    let invitation = founder.invitation(1).unwrap();
    let claim = sign_claim(
        &observer.intent,
        1,
        &key(123),
        &key(124),
        Some(&invitation.invitation_secret),
    )
    .unwrap();
    let refusal = sign_reject(
        Authority {
            setup: observer.intent.intent().unwrap().id(),
            seat: 1,
            invitation: false,
            claim: Some(claim.subject().unwrap().id),
        },
        RejectReason::UserRefused,
        None,
        &key(123),
        &observer.intent,
        std::slice::from_ref(&claim),
    )
    .unwrap();
    observer.pending.push(refusal);
    assert!(
        !observer.poll(NOW).unwrap().scanned,
        "unvalidated refusal dependency is still unfinished work"
    );
    observer.claims.push(claim);
    let validated = observer.poll(NOW).unwrap();
    assert!(validated.scanned);
    assert_eq!(validated.refusals.len(), 1);

    let control_second = (control_author, routes[1].clone());
    script.lock().unwrap().allowed.remove(&control_second);
    script.lock().unwrap().gaps.insert(control_second);
    assert!(
        !observer.poll(NOW).unwrap().scanned,
        "a current gap invalidates a prior completed scan"
    );
}

#[test]
fn finite_check_waits_for_captured_claims_but_later_input_does_not_reopen_it() {
    let options = setup();
    let routes = options.formation_routes.clone();
    let founder = Participant::found(
        &layout("observer-finite-dependency"),
        options,
        key(121),
        account(122),
        NOW,
    )
    .unwrap();
    let invitation = founder.invitation(1).unwrap();
    let mut observer = InvitationObserver::new(&invitation, NOW).unwrap();
    let script = Arc::new(Mutex::new(Script::default()));
    for control in [false, true] {
        for url in &routes {
            script.lock().unwrap().allowed.insert((
                observer.channels.stream(control).public().to_string(),
                url.clone(),
            ));
        }
    }
    let for_connector = script.clone();
    let time = Arc::new(std::sync::atomic::AtomicU64::new(NOW));
    observer.runtime = Runtime::new(MovingAt(time.clone()), Random(0), move |url, _| {
        Ok(RuntimeLink::new(Link {
            script: for_connector.clone(),
            url: url.into(),
            author: String::new(),
            held: vec![],
            incoming: VecDeque::new(),
            prefix_serial: 0,
            prefixes: BTreeMap::new(),
        }))
    });
    let make_refusal = |coordination, transport| {
        let claim = sign_claim(
            &invitation.intent,
            1,
            &key(coordination),
            &key(transport),
            Some(&invitation.invitation_secret),
        )
        .unwrap();
        let refusal = sign_reject(
            Authority {
                setup: invitation.intent.intent().unwrap().id(),
                seat: 1,
                invitation: false,
                claim: Some(claim.subject().unwrap().id),
            },
            RejectReason::UserRefused,
            None,
            &key(coordination),
            &invitation.intent,
            std::slice::from_ref(&claim),
        )
        .unwrap();
        (claim, refusal)
    };
    let (claim, refusal) = make_refusal(123, 124);
    observer.pending.push(refusal);
    observer.begin_check(1, NOW);
    for tick in 0..128 {
        time.store(NOW + tick, std::sync::atomic::Ordering::Relaxed);
        observer
            .poll_bounded(NOW + tick, Duration::from_millis(75))
            .unwrap();
        if observer.check_dependencies.is_some() {
            break;
        }
    }
    assert!(
        observer
            .lanes
            .iter()
            .all(|lane| lane.observation_complete(1)),
        "all finite route receipts must finish"
    );
    assert!(observer
        .lanes
        .iter()
        .all(|lane| lane.observation_explicit_finish(1) == Some(true)));
    assert!(
        !observer.check_complete(1),
        "an unresolved captured Claim must hold the check open"
    );
    assert!(
        observer.refusals.is_empty(),
        "a missing Claim is not verified refusal evidence"
    );

    observer.claims.push(claim);
    let observed = observer
        .poll_bounded(NOW, Duration::from_millis(75))
        .unwrap();
    assert_eq!(observed.refusals.len(), 1);
    assert!(observer.check_complete(1));

    let (later_claim, later_refusal) = make_refusal(125, 126);
    observer.pending.push(later_refusal);
    observer
        .poll_bounded(NOW, Duration::from_millis(75))
        .unwrap();
    assert!(
        observer.check_complete(1),
        "later unverified input must not rewrite a historical receipt"
    );
    observer.begin_check(2, NOW);
    assert!(!observer.check_complete(1));
    for tick in 0..128 {
        time.store(NOW + 128 + tick, std::sync::atomic::Ordering::Relaxed);
        observer
            .poll_bounded(NOW + 128 + tick, Duration::from_millis(75))
            .unwrap();
        if observer.check_dependencies.is_some() {
            break;
        }
    }
    assert!(observer
        .lanes
        .iter()
        .all(|lane| lane.observation_complete(2)));
    assert!(
        !observer.check_complete(2),
        "the fresh goal includes the now-existing dependency"
    );
    observer.claims.push(later_claim);
    let observed = observer
        .poll_bounded(NOW, Duration::from_millis(75))
        .unwrap();
    assert_eq!(
        observed.refusals.len(),
        1,
        "the same seat's refusal remains deduplicated"
    );
    assert!(
        observer.pending.is_empty(),
        "the later Claim must still resolve its pending refusal"
    );
    assert!(observer.check_complete(2));
}
