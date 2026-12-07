//! A rate wait must not give younger requests a new place in the queue.
use super::*;

fn request(port: &ScopePort, byte: u8, queued: Instant) -> Outgoing {
    let bytes = grammar::build_req(SubscriptionId::from_random([byte; 16]), "{\"limit\":1}");
    let credit = port.hub.memory.reserve(bytes.len(), false).unwrap();
    port.owner.outgoing_count.fetch_add(1, Ordering::AcqRel);
    port.owner
        .outgoing_bytes
        .fetch_add(bytes.len(), Ordering::AcqRel);
    let charge = Charge {
        owner: port.owner.clone(),
        bytes: bytes.len(),
        _endpoint: QueueCharge(Arc::new(AtomicUsize::new(1))),
    };
    let (reply, _) = std::sync::mpsc::sync_channel(1);
    Outgoing {
        evidence: None,
        times: Arc::new(Mutex::new(WriteTimes::default())),
        purpose: Some(RequestPurpose::Finite),
        waiting_page_bytes: None,
        owner: port.owner.clone(),
        bytes: Envelope::new(&bytes, credit),
        deadline: crate::elapsed::Deadline::after(Duration::from_secs(60)).unwrap(),
        permit: None,
        reply,
        _charge: charge,
        queued,
        retry_at: queued,
        request_rate_wait: false,
        started: Arc::new(AtomicBool::new(false)),
        canceled: Authority::adopted(),
    }
}

#[test]
fn a_refilled_request_token_serves_the_older_waiter_first() {
    let hub = SharedRelayHub::isolated().unwrap();
    let _no_dial = hub
        .active
        .clone()
        .try_acquire_many_owned(policy::ACTIVE_ENDPOINTS as u32)
        .unwrap();
    let port = hub
        .attach("ws://127.0.0.1:9", Authority::adopted())
        .unwrap();
    let start = Instant::now();
    let mut rate = policy::Bucket::new(6, 1, start);
    assert!(rate.charge(6, start));
    let mut old = request(&port, 201, start + Duration::from_millis(50));
    let last_retry = start + Duration::from_millis(950);
    assert!(!rate.charge(1, last_retry));
    old.defer_request_rate();
    let younger = request(&port, 202, start + Duration::from_millis(1_000));
    let now = start + Duration::from_millis(1_001);
    assert!(rate.can_charge(1, now));
    let pending = VecDeque::from([old, younger]);
    assert_eq!(
        select_outgoing(&pending, now, 0, rate.can_charge(1, now)),
        Some(0),
        "a local retry timer let the younger request consume the older waiter's refilled token"
    );
    hub.revoke();
}

#[test]
fn a_rate_wait_yields_to_controls_without_resetting_deadlines_or_fairness() {
    let hub = SharedRelayHub::isolated().unwrap();
    let _no_dial = hub
        .active
        .clone()
        .try_acquire_many_owned(policy::ACTIVE_ENDPOINTS as u32)
        .unwrap();
    let port = hub
        .attach("ws://127.0.0.1:9", Authority::adopted())
        .unwrap();
    let start = Instant::now();
    let mut old = request(&port, 203, start);
    let original_deadline = old.deadline;
    old.defer_request_rate();
    assert_eq!(old.deadline, original_deadline);
    let mut interactive = request(&port, 204, start + Duration::from_millis(1));
    interactive.purpose = Some(RequestPurpose::Interactive);
    interactive.defer_request_rate();
    let mut pending = VecDeque::from([old, interactive]);
    let now = start + Duration::from_millis(2);
    assert_eq!(
        select_outgoing(&pending, now, 0, false),
        None,
        "rate waiters must yield instead of spinning or borrowing another token"
    );
    assert_eq!(select_outgoing(&pending, now, 0, true), Some(1));
    assert_eq!(
        select_outgoing(&pending, now, 2, true),
        Some(0),
        "two priority writes must still yield to ordinary work"
    );
    let mut close = request(&port, 205, now);
    let bytes = grammar::build_close(SubscriptionId::from_random([203; 16]));
    close.bytes = Envelope::new(&bytes, port.hub.memory.reserve(bytes.len(), false).unwrap());
    close.purpose = None;
    pending.push_back(close);
    assert_eq!(
        select_outgoing(&pending, now, 0, false),
        Some(2),
        "cleanup must run while all REQs wait for the shared token"
    );
    pending.pop_back();
    pending[0].retry_at = now + Duration::from_millis(100);
    assert_eq!(
        select_outgoing(&pending, now, 2, true),
        Some(1),
        "a separate capacity delay must not block another eligible owner"
    );
    hub.revoke();
}
