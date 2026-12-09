//! Controlled loopback qualification of shared actor admission and identity.
use super::*;
use crate::socket::{
    grammar::{self, RelayMessage, SubscriptionId},
    lane::{AuthPhase, Lane},
    seams::{Clock, Deadline, RequestPurpose, StreamSigner},
};
use bitcoin::secp256k1::{Keypair, Message as Digest, Secp256k1, SecretKey, XOnlyPublicKey};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::TcpListener,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio_tungstenite::tungstenite::{self, Message};
#[derive(Default)]
struct Seen {
    connections: usize,
    active: BTreeSet<String>,
    maximum: usize,
    requests: usize,
    auth: BTreeMap<String, usize>,
    publications: Vec<String>,
    first_page_finished: bool,
    first_page_closed_early: bool,
}
pub(super) struct Server {
    pub(super) url: String,
    stop: Arc<AtomicBool>,
    seen: Arc<Mutex<Seen>>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl Server {
    pub(super) fn start(challenge: bool) -> Self {
        Self::configured(challenge, false)
    }
    fn configured(challenge: bool, late_veto: bool) -> Self {
        Self::profile(challenge, late_veto, Duration::ZERO)
    }
    #[allow(clippy::cmp_owned)]
    fn profile(challenge: bool, late_veto: bool, first_page_delay: Duration) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let seen = Arc::new(Mutex::new(Seen::default()));
        let records = seen.clone();
        let thread = std::thread::spawn(move || {
            let until = crate::elapsed::Deadline::after(Duration::from_secs(15)).unwrap();
            let stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(error) => panic!("{error}"),
                };
                if stopped.load(Ordering::Acquire) || until.remaining().is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(2));
            };
            records.lock().unwrap().connections += 1;
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut socket = tungstenite::accept(stream).unwrap();
            socket
                .get_mut()
                .set_read_timeout(Some(Duration::from_millis(100)))
                .unwrap();
            if challenge {
                socket
                    .send(Message::Text("[\"AUTH\",\"loopback-challenge\"]".into()))
                    .unwrap();
            }
            let mut delayed_page: Option<(String, Instant)> = None;
            while !stopped.load(Ordering::Acquire) {
                if delayed_page
                    .as_ref()
                    .is_some_and(|(_, ready)| Instant::now() >= *ready)
                {
                    let (id, _) = delayed_page.take().unwrap();
                    socket
                        .send(Message::Text(
                            format!("[\"EOSE\",{id},[\"finish\"]]").into(),
                        ))
                        .unwrap();
                    records.lock().unwrap().first_page_finished = true;
                }
                let raw = match socket.read() {
                    Ok(Message::Text(raw)) => raw,
                    Ok(Message::Ping(_)) => {
                        let _ = socket.flush();
                        continue;
                    }
                    Ok(Message::Close(_)) => break,
                    Ok(_) => continue,
                    Err(tungstenite::Error::Io(error))
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        continue
                    }
                    Err(_) => break,
                };
                let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
                match value[0].as_str().unwrap() {
                    "REQ" => {
                        {
                            let mut seen = records.lock().unwrap();
                            seen.requests += 1;
                            seen.active.insert(value[1].as_str().unwrap().into());
                            seen.maximum = seen.maximum.max(seen.active.len());
                        }
                        if !first_page_delay.is_zero() && records.lock().unwrap().requests == 1 {
                            delayed_page =
                                Some((value[1].to_string(), Instant::now() + first_page_delay));
                            continue;
                        }
                        socket
                            .send(Message::Text(
                                format!("[\"EOSE\",{},[\"finish\"]]", value[1]).into(),
                            ))
                            .unwrap();
                    }
                    "CLOSE" => {
                        if delayed_page
                            .as_ref()
                            .is_some_and(|(id, _)| *id == value[1].to_string())
                        {
                            records.lock().unwrap().first_page_closed_early = true;
                        }
                        records
                            .lock()
                            .unwrap()
                            .active
                            .remove(value[1].as_str().unwrap());
                        if late_veto {
                            socket
                                .send(Message::Text(
                                    format!("[\"CLOSED\",{},\"auth-required: proof\"]", value[1])
                                        .into(),
                                ))
                                .unwrap();
                        }
                    }
                    "AUTH" => {
                        // Check that the coalesced proofs are real signer output.
                        let event = value[1].clone();
                        let public = event["pubkey"]
                            .as_str()
                            .unwrap()
                            .parse::<XOnlyPublicKey>()
                            .unwrap();
                        let id =
                            crate::socket::hex::decode_32(event["id"].as_str().unwrap().as_bytes())
                                .unwrap();
                        let signature = event["sig"]
                            .as_str()
                            .unwrap()
                            .parse::<bitcoin::secp256k1::schnorr::Signature>()
                            .unwrap();
                        Secp256k1::verification_only()
                            .verify_schnorr(&signature, &Digest::from_digest(id), &public)
                            .unwrap();
                        *records
                            .lock()
                            .unwrap()
                            .auth
                            .entry(public.to_string())
                            .or_default() += 1;
                        socket
                            .send(Message::Text(
                                format!("[\"OK\",{},true,\"\"]", event["id"]).into(),
                            ))
                            .unwrap();
                    }
                    "EVENT" => {
                        records
                            .lock()
                            .unwrap()
                            .publications
                            .push(value[1]["id"].as_str().unwrap().into());
                        socket
                            .send(Message::Text(
                                format!("[\"OK\",{},true,\"\"]", value[1]["id"]).into(),
                            ))
                            .unwrap();
                    }
                    _ => panic!("unexpected control"),
                }
            }
            let _ = socket.close(None);
        });
        Self {
            url,
            stop,
            seen,
            thread: Some(thread),
        }
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
fn drain_ready(port: &ScopePort) -> Vec<Envelope> {
    match port.drain(8) {
        Err(HubError::Deferred) => Vec::new(),
        result => result.expect("unexpected owner receive failure"),
    }
}
fn deadline() -> crate::elapsed::Deadline {
    crate::elapsed::Deadline::after(Duration::from_secs(180)).unwrap()
}

#[test]
fn finite_page_overrun_retires_without_waiting_for_consumer() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let worker = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut socket = tungstenite::accept(stream).unwrap();
        let request = socket.read().unwrap().into_text().unwrap();
        let value: serde_json::Value = serde_json::from_str(&request).unwrap();
        assert_eq!(value[0], "REQ");
        let event = crate::socket::event::mint(&Signer::new(43), 1, "[]", "overrun", 1).unwrap();
        let raw = format!(
            "[\"EVENT\",{},{}]",
            value[1],
            String::from_utf8(event.event).unwrap()
        );
        // One legal result followed by one excess result, without EOSE. The
        // consumer deliberately never drives; the actor must retire its page.
        socket.send(Message::Text(raw.clone().into())).unwrap();
        socket.send(Message::Text(raw.into())).unwrap();
        let retired = socket
            .read()
            .ok()
            .and_then(|raw| raw.into_text().ok())
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
            .is_some_and(|close| close[0] == "CLOSE" && close[1] == value[1]);
        let _ = socket.close(None);
        retired
    });
    let hub = SharedRelayHub::isolated().unwrap();
    let owner = hub.attach(&url, Authority::adopted()).unwrap();
    let _ticket = owner
        .control_request(
            &grammar::build_req(SubscriptionId::from_random([93; 16]), "{\"limit\":1}"),
            deadline(),
            RequestPurpose::Finite,
        )
        .unwrap();
    let retired = worker.join().unwrap();
    let gap = owner.drain(8).unwrap_err();
    let received = owner.drain(8).unwrap();
    assert_eq!(received.len(), 1, "only the legal prefix remains retained");
    let credit = received.into_iter().next().unwrap().into_credit();
    assert_eq!(credit.page_state(), Some(PageState::RetiredIncomplete));
    hub.revoke();
    assert_eq!(gap, HubError::Capacity);
    assert!(
        retired,
        "finite overrun kept consuming uncharged input until consumer drive/timeout"
    );
}

/// A relay that does not answer an interactive request within fifteen seconds
/// has not lost anything the owner received. The request is retired and closed
/// at the relay, and the owner's observation stays current, so a signing
/// exchange can ask again under its own deadline instead of failing.
#[test]
fn unanswered_interactive_request_is_retired_without_reporting_lost_input() {
    // The relay holds its answer to the first request for longer than the test.
    let server = Server::profile(false, false, Duration::from_secs(90));
    let hub = SharedRelayHub::isolated().unwrap();
    let port = hub.attach(&server.url, Authority::adopted()).unwrap();
    let id = SubscriptionId::from_random([7; 16]);
    let _ticket = port
        .control_request(
            &grammar::build_req(id, "{\"limit\":1}"),
            deadline(),
            RequestPurpose::Interactive,
        )
        .unwrap();
    let until = crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap();
    while server.seen.lock().unwrap().requests == 0 {
        assert!(
            until.remaining().is_ok(),
            "the request never reached the relay"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    let observation = loop {
        if let Some(observation) = port.observation_authority() {
            break observation;
        }
        assert!(until.remaining().is_ok(), "no observation authority");
        std::thread::sleep(Duration::from_millis(2));
    };
    let until = crate::elapsed::Deadline::after(Duration::from_secs(25)).unwrap();
    let retired = loop {
        if let Some(retired) = port.retired_subscription() {
            break retired;
        }
        assert!(
            until.remaining().is_ok(),
            "the unanswered request was never retired"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(retired, id);
    assert!(
        observation.is_current(),
        "an unanswered request reported lost input"
    );
    let until = crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap();
    while server.seen.lock().unwrap().active.contains(id.as_str()) {
        assert!(
            until.remaining().is_ok(),
            "the relay was never told to close it"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn interactive_request_precedes_older_background_queue_without_starvation() {
    prioritized_cohort(RequestPurpose::Interactive);
}

#[test]
fn foreground_finite_requests_keep_page_credit_and_share_with_background() {
    prioritized_cohort(RequestPurpose::Observation);
}

fn prioritized_cohort(selected: RequestPurpose) {
    // Hold the first page while the ordinary and interactive cohorts enqueue.
    let server = Server::profile(false, false, Duration::from_secs(2));
    let hub = SharedRelayHub::isolated().unwrap();
    let ports = (0..30)
        .map(|_| hub.attach(&server.url, Authority::adopted()).unwrap())
        .collect::<Vec<_>>();
    hub.set_subscription_limit(&server.url, Some(1)).unwrap();
    let mut tickets = vec![ports[0]
        .control_request(
            &grammar::build_req(SubscriptionId::from_random([1; 16]), "{\"limit\":1}"),
            deadline(),
            RequestPurpose::Finite,
        )
        .unwrap()];
    let until = crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap();
    while server.seen.lock().unwrap().requests == 0 {
        assert!(until.remaining().is_ok());
        std::thread::sleep(Duration::from_millis(2));
    }
    for (index, port) in ports.iter().enumerate().skip(1) {
        tickets.push(
            port.control_request(
                &grammar::build_req(
                    SubscriptionId::from_random([index as u8 + 1; 16]),
                    "{\"limit\":1}",
                ),
                deadline(),
                if index >= 21 {
                    selected
                } else {
                    RequestPurpose::Finite
                },
            )
            .unwrap(),
        );
    }
    let started = Instant::now();
    let mut completed = BTreeSet::new();
    let mut interactive_at = None;
    let mut interactive_order = None;
    let mut completion_order = Vec::new();
    let until = crate::elapsed::Deadline::after(Duration::from_secs(35)).unwrap();
    while completed.len() < ports.len() && until.remaining().is_ok() {
        for (index, port) in ports.iter().enumerate() {
            if completed.contains(&index) {
                continue;
            }
            for envelope in drain_ready(port) {
                if matches!(
                    grammar::parse(envelope.as_bytes()),
                    Ok(RelayMessage::Eose(_))
                ) {
                    if index == 21 {
                        interactive_at = Some(started.elapsed());
                        interactive_order = Some(completed.len());
                    }
                    completed.insert(index);
                    completion_order.push(index);
                    let credit = envelope.into_credit();
                    if selected == RequestPurpose::Observation {
                        assert!(
                            credit.page_identity().is_some(),
                            "foreground limit-one read lost page credit"
                        );
                    }
                    credit.committed();
                }
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    hub.revoke();
    eprintln!("interactive queue: selected_after={interactive_order:?} selected_at={interactive_at:?} completed={}", completed.len());
    assert_eq!(completed.len(), ports.len(), "ordinary cohort starved");
    assert!(
        interactive_order.is_some_and(|order| order <= 3),
        "selected request followed {interactive_order:?} ordinary completions"
    );
    assert!(
        interactive_at.is_some_and(|at| at <= Duration::from_secs(10)),
        "selected request took {interactive_at:?}"
    );
    // Local retry eligibility can change the order within a cohort. Count
    // actual service grants, not the request's original index.
    assert!(
        completion_order
            .iter()
            .skip(1)
            .position(|index| *index < 21)
            .is_some_and(|priority_grants| priority_grants <= 2),
        "priority cohort starved ordinary service: {completion_order:?}"
    );
    assert_eq!(server.seen.lock().unwrap().maximum, 1);
}

#[test]
fn publication_permit_cannot_pay_another_scopes_route_debt() {
    let server = Server::start(false);
    let hub = SharedRelayHub::isolated().unwrap();
    let execution = Authority::adopted();
    let first = hub.attach(&server.url, execution.clone()).unwrap();
    let second = hub.attach(&format!("{}/", server.url), execution).unwrap();
    let event =
        crate::socket::event::mint(&Signer::new(44), 1, "[]", "exact route debt", 1).unwrap();
    let until = crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap();
    let permit = loop {
        if let Some(permit) = first.offer_publication(
            event.id,
            [45; 32],
            Authority::adopted(),
            WriteClass::DurableOriginal,
            until,
        ) {
            break permit;
        }
        assert!(until.remaining().is_ok());
        std::thread::sleep(Duration::from_millis(2));
    };
    assert!(permit.arm());
    let foreign = second.publish(&event.event, permit.clone());
    if !matches!(foreign, Err(HubError::Revoked)) {
        hub.revoke();
        panic!("foreign scope accepted a different route's write permit");
    }
    assert_eq!(
        permit.state(),
        WriteState::Offered,
        "a rejected foreign call consumed the original offer"
    );
    let _ticket = first.publish(&event.event, permit.clone()).unwrap();
    while permit.state() != WriteState::Accepted {
        assert!(
            until.remaining().is_ok(),
            "original route could not consume its valid offer"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    let receipts = loop {
        let rows = drain_ready(&first);
        if !rows.is_empty() {
            break rows;
        }
        assert!(
            until.remaining().is_ok(),
            "accepted receipt was not routed to its owner"
        );
        std::thread::sleep(Duration::from_millis(2));
    };
    assert!(receipts.iter().any(|raw| matches!(
        grammar::parse(raw.as_bytes()),
        Ok(RelayMessage::Ok { accepted: true, .. })
    )));
    assert!(
        drain_ready(&second).is_empty(),
        "ACK crossed logical scope boundary"
    );
    assert_eq!(
        server.seen.lock().unwrap().publications,
        vec![crate::socket::event::lower_hex(&event.id)]
    );
    assert_eq!(server.seen.lock().unwrap().connections, 1);
    hub.revoke();
}

#[test]
fn forty_two_owners_progress_with_one_socket_and_cap_one_or_four() {
    for cap in [1, 4] {
        let server = Server::start(false);
        let hub = SharedRelayHub::isolated().unwrap();
        let ports = (0..42)
            .map(|_| hub.attach(&server.url, Authority::adopted()).unwrap())
            .collect::<Vec<_>>();
        hub.set_subscription_limit(&server.url, Some(cap)).unwrap();
        let tickets = ports
            .iter()
            .enumerate()
            .map(|(index, port)| {
                port.control_request(
                    &grammar::build_req(
                        SubscriptionId::from_random([index as u8 + 1; 16]),
                        "{\"limit\":1}",
                    ),
                    deadline(),
                    RequestPurpose::Finite,
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
        let mut completed = BTreeSet::new();
        let mut flushed = BTreeSet::new();
        let until = deadline();
        while completed.len() < ports.len() {
            for (index, port) in ports.iter().enumerate() {
                if !flushed.contains(&index) && tickets[index].try_complete().unwrap().is_some() {
                    flushed.insert(index);
                }
                for envelope in drain_ready(port) {
                    assert!(matches!(
                        grammar::parse(envelope.as_bytes()),
                        Ok(RelayMessage::Eose(_))
                    ));
                    let credit = envelope.into_credit();
                    assert!(
                        credit.page_identity().is_some(),
                        "finite limit1 must carry page credit"
                    );
                    credit.committed();
                    completed.insert(index);
                }
            }
            assert!(
                until.remaining().is_ok(),
                "cap={cap}, completed={}",
                completed.len()
            );
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(flushed.len(), 42);
        let seen = server.seen.lock().unwrap();
        assert_eq!(seen.connections, 1);
        assert_eq!(seen.requests, 42);
        assert!(
            seen.maximum <= cap,
            "observed {} with cap {cap}",
            seen.maximum
        );
        drop(seen);
        assert_eq!(hub.physical_connections(), 1);
        hub.revoke();
        drop(ports);
    }
}

#[test]
fn cap_one_protects_a_ninety_second_page_then_services_waiting_owners() {
    let server = Server::profile(false, false, Duration::from_secs(90));
    let hub = SharedRelayHub::isolated().unwrap();
    let ports = (0..3)
        .map(|_| hub.attach(&server.url, Authority::adopted()).unwrap())
        .collect::<Vec<_>>();
    hub.set_subscription_limit(&server.url, Some(1)).unwrap();
    let started = Instant::now();
    let until = crate::elapsed::Deadline::after(Duration::from_secs(110)).unwrap();
    let request = |index: usize| {
        ports[index]
            .control_request(
                &grammar::build_req(
                    SubscriptionId::from_random([index as u8 + 70; 16]),
                    "{\"limit\":1}",
                ),
                until,
                RequestPurpose::Finite,
            )
            .unwrap()
    };
    let first = request(0);
    while server.seen.lock().unwrap().requests == 0 {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "first page never admitted"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let waiters = [request(1), request(2)];
    let mut completed = BTreeMap::new();
    while completed.len() < 3 {
        for (index, port) in ports.iter().enumerate() {
            for envelope in drain_ready(port) {
                assert!(matches!(
                    grammar::parse(envelope.as_bytes()),
                    Ok(RelayMessage::Eose(_))
                ));
                assert!(
                    completed.insert(index, started.elapsed()).is_none(),
                    "a page was restarted"
                );
                envelope.into_credit().committed();
            }
        }
        let seen = server.seen.lock().unwrap();
        assert!(
            !seen.first_page_closed_early,
            "protected history was cut short by contention"
        );
        assert!(seen.maximum <= 1, "next REQ preceded the actual CLOSE");
        assert_eq!(seen.connections, 1);
        drop(seen);
        assert!(hub.physical_connections() <= 1);
        assert!(
            until.remaining().is_ok(),
            "waiting owners failed to progress: {completed:?}"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(completed[&0] >= Duration::from_secs(90));
    assert!(completed[&1] >= completed[&0] && completed[&2] >= completed[&0]);
    assert!(first.try_complete().unwrap().is_some());
    assert!(waiters
        .iter()
        .all(|ticket| ticket.try_complete().unwrap().is_some()));
    let seen = server.seen.lock().unwrap();
    assert!(seen.first_page_finished);
    assert_eq!(seen.requests, 3, "no repeated REQ for an unfinished page");
    eprintln!("cap-one protected-page: completed={completed:?} requests={} connections={} maximum_subscriptions={}", seen.requests, seen.connections, seen.maximum);
    drop(seen);
    hub.revoke();
    drop(ports);
}
struct Signer(Keypair);
impl Signer {
    fn new(seed: u8) -> Self {
        Self(Keypair::from_secret_key(
            &Secp256k1::new(),
            &SecretKey::from_slice(&[seed; 32]).unwrap(),
        ))
    }
}
impl StreamSigner for Signer {
    fn public(&self) -> XOnlyPublicKey {
        self.0.x_only_public_key().0
    }
    fn sign(&self, id: &[u8; 32]) -> Option<[u8; 64]> {
        Some(
            Secp256k1::new()
                .sign_schnorr_no_aux_rand(&Digest::from_digest(*id), &self.0)
                .serialize(),
        )
    }
}
struct Now;
impl Clock for Now {
    fn now_unix(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }
}
#[test]
fn cap_one_courier_commits_finite_live_bridge_then_tracks_next_installation() {
    use crate::socket::{courier::Courier, event::Window, seams::Entropy};
    struct Random(u64);
    impl Entropy for Random {
        fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
            self.0 += 1;
            for (i, byte) in bytes.iter_mut().enumerate() {
                *byte = self.0.to_le_bytes()[i % 8];
            }
            Some(())
        }
    }
    let server = Server::start(false);
    let hub = SharedRelayHub::isolated().unwrap();
    let signer = Signer::new(49);
    let now = Now.now_unix();
    let mut courier = Courier::<_, link::SharedLink>::new(
        crate::TableStream::new(signer.public()),
        vec![server.url.clone()],
        now - 60,
        Window {
            table_created: now - 60,
            backdate_margin: 10,
            now,
        },
    )
    .unwrap();
    courier
        .enable_scoped_recovery("setup", &[49; 32], &[], now)
        .unwrap();
    let authority = Authority::adopted();
    let mut first = Some(hub.attach(&server.url, authority.clone()).unwrap());
    hub.set_subscription_limit(&server.url, Some(1)).unwrap();
    let mut entropy = Random(0);
    let mut connect = |url: &str| {
        first
            .take()
            .map(Ok)
            .unwrap_or_else(|| hub.attach(url, authority.clone()))
            .map(link::SharedLink::from_port)
            .map_err(|_| crate::socket::seams::LinkError::Deferred)
    };
    let started = Instant::now();
    let mut commits = 0;
    while !courier.recovery_complete() {
        let now = Now.now_unix();
        let progress = courier.pump(
            &signer,
            &Now,
            &mut entropy,
            &mut connect,
            32,
            Deadline::after(Duration::from_millis(20)),
        );
        let checkpoints = progress
            .recovery_pages
            .iter()
            .map(|page| page.resolve(&BTreeSet::new(), now + 5))
            .collect::<Vec<_>>();
        for credit in progress.transport_credits {
            credit.committed();
        }
        commits += checkpoints.len();
        courier.recovery_committed(&checkpoints, &BTreeSet::new());
        assert!(
            started.elapsed() < Duration::from_secs(15),
            "cap-one finite snapshot stalled after {commits} commits: {:?}",
            courier.diagnostics()
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(
        commits >= 1,
        "no committed finite snapshot after the first installation"
    );
    assert_eq!(server.seen.lock().unwrap().maximum, 1);
    let mut next_bridge = false;
    let until = crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap();
    while until.remaining().is_ok() {
        let progress = courier.pump(
            &signer,
            &Now,
            &mut entropy,
            &mut connect,
            32,
            Deadline::after(Duration::from_millis(20)),
        );
        if !progress.recovery_pages.is_empty() {
            next_bridge = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(
        next_bridge && !courier.recovery_complete(),
        "next actual live installation erased the subsequent gap"
    );
    eprintln!("cap-one bridge: first snapshot {:?}, committed candidates {commits}, physical connections {}", started.elapsed(), server.seen.lock().unwrap().connections);
    authority.revoke();
    hub.revoke();
    drop(courier);
}
#[test]
fn closing_a_queued_request_cancels_it_before_capacity_becomes_available() {
    use crate::socket::seams::{ControlWrite, LinkStep, RelayLink};
    let server = Server::profile(false, false, Duration::from_secs(2));
    let hub = SharedRelayHub::isolated().unwrap();
    let first = hub.attach(&server.url, Authority::adopted()).unwrap();
    let mut second =
        link::SharedLink::from_port(hub.attach(&server.url, Authority::adopted()).unwrap());
    hub.set_subscription_limit(&server.url, Some(1)).unwrap();
    let _ticket = first
        .control_request(
            &grammar::build_req(SubscriptionId::from_random([94; 16]), "{\"limit\":1}"),
            deadline(),
            RequestPurpose::Finite,
        )
        .unwrap();
    let until = crate::elapsed::Deadline::after(Duration::from_secs(5)).unwrap();
    while server.seen.lock().unwrap().requests == 0 {
        assert!(until.remaining().is_ok());
        std::thread::sleep(Duration::from_millis(2));
    }
    let canceled = SubscriptionId::from_random([95; 16]);
    second
        .request(
            &grammar::build_req(canceled, "{\"limit\":1}"),
            RequestPurpose::Finite,
            Deadline::after(Duration::from_secs(1)),
        )
        .unwrap();
    second
        .send(
            &grammar::build_close(canceled),
            Deadline::after(Duration::from_secs(1)),
        )
        .unwrap();
    let mut closed = false;
    let mut first_done = false;
    while !closed || !first_done {
        if let Ok(LinkStep::Written(ControlWrite::Close(id), _)) =
            second.step(Deadline::after(Duration::from_millis(10)))
        {
            closed |= id == canceled;
        }
        for envelope in drain_ready(&first) {
            first_done = true;
            envelope.into_credit().committed();
        }
        assert!(until.remaining().is_ok());
        std::thread::sleep(Duration::from_millis(2));
    }
    std::thread::sleep(Duration::from_millis(250));
    assert_eq!(
        server.seen.lock().unwrap().requests,
        1,
        "canceled REQ flushed after CLOSE"
    );
    hub.revoke();
}

#[test]
fn finite_observation_covers_two_planes_and_three_routes_at_cap_one() {
    use crate::socket::{courier::Courier, event::Window, seams::Entropy};
    struct Random(u64);
    impl Entropy for Random {
        fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
            self.0 += 1;
            for (i, byte) in bytes.iter_mut().enumerate() {
                *byte = self.0.to_le_bytes()[i % 8];
            }
            Some(())
        }
    }
    let servers = [
        Server::start(false),
        Server::start(false),
        Server::start(false),
    ];
    let routes = servers
        .iter()
        .map(|server| server.url.clone())
        .collect::<Vec<_>>();
    let hub = SharedRelayHub::isolated().unwrap();
    let authority = Authority::adopted();
    let signer = Signer::new(59);
    let now = Now.now_unix();
    let mut couriers = ["setup", "control"].map(|plane| {
        let mut courier = Courier::<_, link::SharedLink>::new(
            crate::TableStream::new(signer.public()),
            routes.clone(),
            now - 60,
            Window {
                table_created: now - 60,
                backdate_margin: 10,
                now,
            },
        )
        .unwrap();
        courier
            .enable_scoped_recovery(plane, &[59; 32], &[], now)
            .unwrap();
        courier.begin_observation(1, now);
        courier
    });
    // Register each logical owner before dialing, then give every physical
    // endpoint one subscription slot shared by both planes.
    let mut ports = routes
        .iter()
        .flat_map(|route| {
            (0..2)
                .map(|_| (route.clone(), hub.attach(route, authority.clone()).unwrap()))
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    for route in &routes {
        hub.set_subscription_limit(route, Some(1)).unwrap();
    }
    let mut connect = |url: &str| {
        let port = ports
            .iter()
            .position(|(held, _)| held == url)
            .map(|index| ports.remove(index).1)
            .map(Ok)
            .unwrap_or_else(|| hub.attach(url, authority.clone()));
        port.map(link::SharedLink::from_port)
            .map_err(|_| crate::socket::seams::LinkError::Deferred)
    };
    let mut entropy = Random(0);
    let started = Instant::now();
    while !couriers
        .iter()
        .all(|courier| courier.observation_complete(1))
    {
        for courier in &mut couriers {
            let now = Now.now_unix();
            let progress = courier.pump(
                &signer,
                &Now,
                &mut entropy,
                &mut connect,
                32,
                Deadline::after(Duration::from_millis(20)),
            );
            let handled = progress.admitted.iter().map(|event| event.id).collect();
            let checkpoints = progress
                .recovery_pages
                .iter()
                .map(|page| page.resolve(&handled, now + 5))
                .collect::<Vec<_>>();
            for credit in progress.transport_credits {
                credit.committed();
            }
            courier.recovery_committed(&checkpoints, &handled);
            courier.observation_processed();
        }
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "finite observation required simultaneous live residency"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    for server in &servers {
        let seen = server.seen.lock().unwrap();
        assert_eq!(seen.maximum, 1);
        assert_eq!(
            seen.connections, 1,
            "planes did not reuse the physical connection"
        );
    }
    for courier in &mut couriers {
        courier.detach_transport(Now.now_unix());
        assert!(courier.observation_complete(1));
        courier.begin_observation(2, Now.now_unix());
        assert!(!courier.observation_complete(2));
    }
    authority.revoke();
    hub.revoke();
}
#[test]
fn distinct_identities_authenticate_independently_and_same_identity_coalesces() {
    let server = Server::start(true);
    let hub = SharedRelayHub::isolated().unwrap();
    let signers = [Signer::new(1), Signer::new(1), Signer::new(2)];
    let mut lanes = signers
        .iter()
        .map(|_| {
            Lane::new(
                link::SharedLink::from_port(hub.attach(&server.url, Authority::adopted()).unwrap()),
                server.url.clone(),
            )
        })
        .collect::<Vec<_>>();
    let until = crate::elapsed::Deadline::after(Duration::from_secs(15)).unwrap();
    while lanes.iter().any(|lane| lane.phase() != AuthPhase::Open) {
        for (lane, signer) in lanes.iter_mut().zip(&signers) {
            let turn = lane
                .pump(signer, &Now, 8, Deadline::after(Duration::from_millis(50)))
                .unwrap();
            // The shared actor may defer one bounded turn. The outer deadline
            // still requires all three lanes to finish authentication.
            assert!(
                matches!(
                    turn.failure,
                    None | Some(crate::socket::lane::LaneError::Link(
                        crate::socket::seams::LinkError::Deferred
                    ))
                ),
                "{:?}", turn.failure
            );
        }
        assert!(
            until.remaining().is_ok(),
            "phases: {:?}",
            lanes.iter().map(Lane::phase).collect::<Vec<_>>()
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    let seen = server.seen.lock().unwrap();
    assert_eq!(seen.connections, 1);
    assert_eq!(seen.auth.len(), 2);
    assert!(seen.auth.values().all(|count| *count == 1));
    drop(seen);
    drop(lanes.remove(0));
    assert!(lanes.iter().all(|lane| lane.phase() == AuthPhase::Open));
    hub.revoke();
    drop(lanes);
}

#[test]
fn retired_proof_owners_do_not_permanently_block_another_scope_on_the_same_connection() {
    let server = Server::start(true);
    let hub = SharedRelayHub::isolated().unwrap();
    let signer = Signer::new(51);
    let authorities = [
        Authority::adopted(),
        Authority::adopted(),
        Authority::adopted(),
    ];
    let mut ports = authorities
        .iter()
        .map(|owner| hub.attach(&server.url, owner.clone()).unwrap())
        .collect::<Vec<_>>();
    for port in &ports {
        port.set_identity(signer.public().serialize()).unwrap();
    }
    let started = Instant::now();
    let wait_proof = |port: &ScopePort| loop {
        if matches!(
            port.authentication_request("loopback-challenge").unwrap(),
            AuthRequest::Proof(_)
        ) {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "initial proof was never offered"
        );
        std::thread::sleep(Duration::from_millis(5));
    };
    wait_proof(&ports[0]);
    // The owner can retire between proof admission and synchronous signing.
    // Keep the third adopted scope present so identity retention never resets.
    authorities[0].revoke();
    wait_proof(&ports[1]);
    authorities[1].revoke();
    assert_eq!(
        ports[2]
            .authentication_request("loopback-challenge")
            .unwrap(),
        AuthRequest::Pending
    );
    let physical = ports[2].connection_id().unwrap();
    let mut live = Lane::new(
        link::SharedLink::from_port(ports.pop().unwrap()),
        server.url.clone(),
    );
    let unrelated = Signer::new(52);
    let mut other = Lane::new(
        link::SharedLink::from_port(hub.attach(&server.url, Authority::adopted()).unwrap()),
        server.url.clone(),
    );
    while live.phase() != AuthPhase::Open || other.phase() != AuthPhase::Open {
        for (lane, signer) in [(&mut live, &signer), (&mut other, &unrelated)] {
            let turn = lane
                .pump(signer, &Now, 8, Deadline::after(Duration::from_millis(20)))
                .unwrap();
            // A busy shared actor may defer this bounded turn. The assertion
            // below still requires both identities to open on the same
            // physical connection within the original progress deadline.
            assert!(
                matches!(
                    turn.failure,
                    None | Some(crate::socket::lane::LaneError::Link(
                        crate::socket::seams::LinkError::Deferred
                    ))
                ),
                "{:?}", turn.failure
            );
        }
        assert_eq!(
            live.connection_id(),
            Some(physical),
            "retry reset the physical connection"
        );
        assert!(
            started.elapsed() < Duration::from_secs(65),
            "two retired signers permanently stalled the surviving scope"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let seen = server.seen.lock().unwrap();
    assert_eq!(seen.connections, 1);
    assert_eq!(seen.auth.get(&signer.public().to_string()), Some(&1));
    assert_eq!(seen.auth.get(&unrelated.public().to_string()), Some(&1));
    drop(seen);
    hub.revoke();
}

#[test]
fn auth_required_after_actual_close_keeps_original_scope_attribution() {
    let server = Server::configured(false, true);
    let hub = SharedRelayHub::isolated().unwrap();
    let port = hub.attach(&server.url, Authority::adopted()).unwrap();
    let id = SubscriptionId::from_random([99; 16]);
    let ticket = port
        .control_request(
            &grammar::build_req(id, "{\"limit\":1}"),
            deadline(),
            RequestPurpose::Finite,
        )
        .unwrap();
    let until = crate::elapsed::Deadline::after(Duration::from_secs(10)).unwrap();
    // Deliberately do not drain the owner until the relay has observed CLOSE.
    loop {
        let seen = server.seen.lock().unwrap();
        let closed = seen.requests == 1 && seen.active.is_empty();
        drop(seen);
        if closed {
            break;
        }
        assert!(until.remaining().is_ok());
        std::thread::sleep(Duration::from_millis(2));
    }
    let mut order = Vec::new();
    while order.len() < 2 {
        for message in drain_ready(&port) {
            match grammar::parse(message.as_bytes()).unwrap() {
                RelayMessage::Eose(end) => {
                    assert_eq!(end.subscription, id);
                    order.push(0);
                }
                RelayMessage::ClosedAuthRequired(sub) => {
                    assert_eq!(sub, id);
                    order.push(1);
                }
                _ => panic!("unexpected scoped frame"),
            }
            message.into_credit().retire_incomplete();
        }
        assert!(
            until.remaining().is_ok(),
            "late auth-required lost attribution: {order:?}"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(order, vec![0, 1]);
    assert!(ticket.try_complete().unwrap().is_some());
    hub.revoke();
    drop(port);
}

#[derive(Default)]
struct WorkloadSeen {
    connections: usize,
    finite_requests: usize,
    completed_pages: usize,
    live_requests: usize,
}
struct WorkloadServer {
    url: String,
    stop: Arc<AtomicBool>,
    seen: Arc<Mutex<WorkloadSeen>>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl WorkloadServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let seen = Arc::new(Mutex::new(WorkloadSeen::default()));
        let records = seen.clone();
        let thread = std::thread::spawn(move || {
            let until = deadline();
            let stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(error) => panic!("{error}"),
                }
                if stopped.load(Ordering::Acquire) || until.remaining().is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(2));
            };
            records.lock().unwrap().connections += 1;
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut socket = tungstenite::accept(stream).unwrap();
            socket
                .get_mut()
                .set_read_timeout(Some(Duration::from_millis(25)))
                .unwrap();
            let signer = Signer::new(41);
            let timestamp = 1_800_000_000;
            let empty = crate::socket::event::mint(&signer, 1, "[]", "", timestamp).unwrap();
            let content_len = grammar::MAX_EVENT_BYTES - empty.event.len();
            while !stopped.load(Ordering::Acquire) {
                let raw = match socket.read() {
                    Ok(Message::Text(raw)) => raw,
                    Ok(Message::Ping(_)) => {
                        let _ = socket.flush();
                        continue;
                    }
                    Ok(Message::Close(_)) => break,
                    Ok(_) => continue,
                    Err(tungstenite::Error::Io(error))
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        continue
                    }
                    Err(_) => break,
                };
                let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
                match value[0].as_str().unwrap() {
                    "REQ" if value[2]["limit"] == policy::PAGE_EVENTS => {
                        let page_number = {
                            let mut seen = records.lock().unwrap();
                            seen.finite_requests += 1;
                            seen.finite_requests
                        };
                        for index in 0..policy::PAGE_EVENTS {
                            // Real signed, distinct, maximum-size event objects.
                            // Generate one at a time so the fixture does not retain a page.
                            let prefix = format!("{page_number:04}-{index:04}-");
                            let content = prefix.clone() + &"x".repeat(content_len - prefix.len());
                            let minted =
                                crate::socket::event::mint(&signer, 1, "[]", &content, timestamp)
                                    .unwrap();
                            assert_eq!(minted.event.len(), grammar::MAX_EVENT_BYTES);
                            let event = String::from_utf8(minted.event).unwrap();
                            socket
                                .send(Message::Text(
                                    format!("[\"EVENT\",{},{event}]", value[1]).into(),
                                ))
                                .unwrap();
                        }
                        socket
                            .send(Message::Text(
                                format!("[\"EOSE\",{},[\"finish\"]]", value[1]).into(),
                            ))
                            .unwrap();
                        records.lock().unwrap().completed_pages += 1;
                    }
                    "REQ" => {
                        assert_eq!(value[2]["limit"], 0);
                        records.lock().unwrap().live_requests += 1;
                        socket
                            .send(Message::Text(
                                format!("[\"EOSE\",{},[\"finish\"]]", value[1]).into(),
                            ))
                            .unwrap();
                        let event = crate::socket::event::mint(
                            &signer,
                            1,
                            "[]",
                            "live-owner-progress",
                            timestamp,
                        )
                        .unwrap();
                        socket
                            .send(Message::Text(
                                format!(
                                    "[\"EVENT\",{},{}]",
                                    value[1],
                                    String::from_utf8(event.event).unwrap()
                                )
                                .into(),
                            ))
                            .unwrap();
                    }
                    "CLOSE" => {}
                    other => panic!("unexpected workload control: {other}"),
                }
            }
            let _ = socket.close(None);
        });
        Self {
            url,
            stop,
            seen,
            thread: Some(thread),
        }
    }
}
impl Drop for WorkloadServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

// Sampled process RSS includes this test, its loopback server and the allocator.
// It is deliberately recorded separately from the actor's retained-byte credit.
fn sampled_rss_bytes() -> Option<usize> {
    let output = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    std::str::from_utf8(&output.stdout)
        .ok()?
        .trim()
        .parse::<usize>()
        .ok()?
        .checked_mul(1024)
}

#[test]
fn retained_maximum_pages_block_third_page_without_starving_live_owner() {
    let started = Instant::now();
    let rss_before = sampled_rss_bytes();
    let server = WorkloadServer::start();
    let hub = SharedRelayHub::isolated().unwrap();
    let ports = (0..4)
        .map(|_| hub.attach(&server.url, Authority::adopted()).unwrap())
        .collect::<Vec<_>>();
    let page_bytes = policy::page_bytes(policy::PAGE_EVENTS).unwrap();
    assert!(2 * page_bytes <= policy::PAGE_POOL_BYTES);
    assert!(3 * page_bytes > policy::PAGE_POOL_BYTES);
    let request = |index: usize, purpose, limit| {
        ports[index]
            .control_request(
                &grammar::build_req(
                    SubscriptionId::from_random([index as u8 + 111; 16]),
                    &format!("{{\"limit\":{limit}}}"),
                ),
                deadline(),
                purpose,
            )
            .unwrap()
    };
    let first_tickets = [
        request(0, RequestPurpose::Finite, policy::PAGE_EVENTS),
        request(1, RequestPurpose::Finite, policy::PAGE_EVENTS),
    ];
    let until = deadline();
    let mut pages = [Vec::new(), Vec::new(), Vec::new()];
    let mut complete = [false; 3];
    let mut ids = BTreeSet::new();
    let mut retained_high_water = 0;
    let mut sample_retained = || {
        let retained = hub.retained_bytes();
        retained_high_water = retained_high_water.max(retained);
        assert!(retained <= policy::PROCESS_BYTES);
        retained
    };
    while !complete[0] || !complete[1] {
        for index in 0..2 {
            for envelope in drain_ready(&ports[index]) {
                match grammar::parse(envelope.as_bytes()).unwrap() {
                    RelayMessage::Event { event, .. } => {
                        assert_eq!(event.len(), grammar::MAX_EVENT_BYTES);
                        let value: serde_json::Value = serde_json::from_slice(&event).unwrap();
                        assert!(ids.insert(value["id"].as_str().unwrap().to_owned()));
                    }
                    RelayMessage::Eose(_) => complete[index] = true,
                    _ => panic!("unexpected workload response"),
                }
                pages[index].push(envelope);
            }
        }
        sample_retained();
        assert!(until.remaining().is_ok(), "maximum pages did not complete");
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(pages[0].len(), 257);
    assert_eq!(pages[1].len(), 257);
    assert_eq!(ids.len(), 512);
    assert!(first_tickets
        .iter()
        .all(|ticket| ticket.try_complete().unwrap().is_some()));
    let third = request(2, RequestPurpose::Finite, policy::PAGE_EVENTS);
    let credits = pages[..2]
        .iter()
        .flat_map(|page| page.iter().cloned().map(Envelope::into_credit))
        .collect::<Vec<_>>();
    for credit in &credits {
        credit.committed();
    }
    assert!(credits
        .iter()
        .all(|credit| credit.page_state() == Some(PageState::Committed)));
    let retained_at_commit = sample_retained();
    assert!(retained_at_commit >= 2 * page_bytes);
    assert!(retained_at_commit < 2 * page_bytes + 2 * 1024 * 1024);
    let rss_two_pages = sampled_rss_bytes();
    let retained_envelope = pages[0][0].clone();
    let retained_credit = credits[0].clone();
    pages[0].clear();
    drop(credits);

    // The third page has no wire REQ while an earlier page is still retained.
    // A live request behind that blocked page must still make progress.
    let live_ticket = request(3, RequestPurpose::Live, 0);
    let live_until = Instant::now() + Duration::from_secs(10);
    let mut live_progress = false;
    while !live_progress {
        for envelope in drain_ready(&ports[3]) {
            if let RelayMessage::Event { event, .. } = grammar::parse(envelope.as_bytes()).unwrap()
            {
                let value: serde_json::Value = serde_json::from_slice(&event).unwrap();
                assert_eq!(value["content"], "live-owner-progress");
                live_progress = true;
            }
            assert!(envelope.into_credit().page_identity().is_none());
        }
        assert!(third.try_complete().unwrap().is_none());
        assert_eq!(server.seen.lock().unwrap().finite_requests, 2);
        sample_retained();
        assert!(
            Instant::now() < live_until,
            "live owner starved behind retained pages"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(live_ticket.try_complete().unwrap().is_some());
    drop(retained_envelope);
    let credit_only_until = Instant::now() + Duration::from_millis(300);
    while Instant::now() < credit_only_until {
        assert!(third.try_complete().unwrap().is_none());
        assert_eq!(server.seen.lock().unwrap().finite_requests, 2);
        assert!(
            sample_retained() >= 2 * page_bytes,
            "a surviving credit clone lost its reservation"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    drop(retained_credit);
    while !complete[2] {
        for envelope in drain_ready(&ports[2]) {
            match grammar::parse(envelope.as_bytes()).unwrap() {
                RelayMessage::Event { event, .. } => {
                    assert_eq!(event.len(), grammar::MAX_EVENT_BYTES);
                    let value: serde_json::Value = serde_json::from_slice(&event).unwrap();
                    assert!(ids.insert(value["id"].as_str().unwrap().to_owned()));
                }
                RelayMessage::Eose(_) => complete[2] = true,
                _ => panic!("unexpected third-page response"),
            }
            envelope.clone().into_credit().committed();
            pages[2].push(envelope);
        }
        sample_retained();
        assert!(
            until.remaining().is_ok(),
            "third page did not resume after credit release"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(pages[2].len(), 257);
    assert_eq!(ids.len(), 768);
    assert!(third.try_complete().unwrap().is_some());
    let rss_final_pages = sampled_rss_bytes();
    drop(pages);
    while sample_retained() >= page_bytes {
        assert!(
            until.remaining().is_ok(),
            "released pages leaked their reservation"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    let seen = server.seen.lock().unwrap();
    assert_eq!(seen.connections, 1);
    assert_eq!(seen.finite_requests, 3);
    assert_eq!(seen.completed_pages, 3);
    assert_eq!(seen.live_requests, 1);
    drop(seen);
    eprintln!("max-page workload: events=768 event_bytes={} page_reserved_bytes={page_bytes} retained_high_water_bytes={retained_high_water} rss_before_bytes={rss_before:?} rss_two_pages_bytes={rss_two_pages:?} rss_final_pages_bytes={rss_final_pages:?} elapsed_ms={}", grammar::MAX_EVENT_BYTES, started.elapsed().as_millis());
    hub.revoke();
    drop(ports);
}

#[test]
fn foreground_response_deadline_is_not_restarted_after_flush() {
    let server = Server::profile(false, false, Duration::from_millis(600));
    let hub = SharedRelayHub::isolated().unwrap();
    let port = hub.attach(&server.url, Authority::adopted()).unwrap();
    let ticket = port
        .control_request(
            &grammar::build_req(SubscriptionId::from_random([207; 16]), "{\"limit\":1}"),
            crate::elapsed::Deadline::after(Duration::from_millis(250)).unwrap(),
            RequestPurpose::Observation,
        )
        .unwrap();
    let until = crate::elapsed::Deadline::after(Duration::from_secs(2)).unwrap();
    let mut flushed = false;
    loop {
        if !flushed {
            flushed = ticket.try_complete().unwrap().is_some();
        }
        match port.drain(8) {
            Err(HubError::Capacity) => break,
            Err(HubError::Deferred) => {}
            Ok(messages) => assert!(messages.is_empty(), "late response became usable history"),
            Err(error) => panic!("unexpected result: {error:?}"),
        }
        assert!(
            until.remaining().is_ok(),
            "written request gained the normal finite timeout"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(
        flushed && server.seen.lock().unwrap().requests == 1,
        "the fixture must expire a request that actually reached the relay"
    );
    hub.revoke();
}

#[test]
fn retained_short_pages_return_only_unused_response_capacity() {
    let server = Server::start(false);
    let hub = SharedRelayHub::isolated().unwrap();
    let ports = (0..3)
        .map(|_| hub.attach(&server.url, Authority::adopted()).unwrap())
        .collect::<Vec<_>>();
    let mut held = Vec::new();
    for (index, port) in ports.iter().enumerate() {
        let ticket = port
            .control_request(
                &grammar::build_req(
                    SubscriptionId::from_random([index as u8 + 215; 16]),
                    &format!("{{\"limit\":{}}}", policy::PAGE_EVENTS),
                ),
                deadline(),
                RequestPurpose::Finite,
            )
            .unwrap();
        let until = crate::elapsed::Deadline::after(Duration::from_secs(3)).unwrap();
        loop {
            let replies = drain_ready(port);
            if !replies.is_empty() {
                assert_eq!(replies.len(), 1);
                assert!(matches!(
                    grammar::parse(replies[0].as_bytes()),
                    Ok(RelayMessage::Eose(_))
                ));
                held.extend(replies);
                break;
            }
            assert!(
                until.remaining().is_ok(),
                "short completed pages kept unused capacity; received {} of three",
                held.len()
            );
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(ticket.try_complete().unwrap().is_some());
    }
    // All original EOSE allocations remain retained and uncommitted while the
    // third request runs; only slots that never arrived can be returned.
    assert_eq!(held.len(), 3);
    let credits = held
        .iter()
        .cloned()
        .map(Envelope::into_credit)
        .collect::<Vec<_>>();
    let identities = credits
        .iter()
        .map(|credit| credit.page_identity().unwrap())
        .collect::<BTreeSet<_>>();
    assert_eq!(identities.len(), 3);
    assert!(hub.retained_bytes() < policy::page_bytes(policy::PAGE_EVENTS).unwrap());
    for credit in credits {
        assert_eq!(credit.page_state(), Some(PageState::Claimed));
        credit.committed();
        assert_eq!(credit.page_state(), Some(PageState::Committed));
    }
    hub.revoke();
}
