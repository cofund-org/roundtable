//! A fresh finite observation must not wait behind its own silent advisory head.
//! Real loopback WebSocket, process hub and page credits; no timer overrides.
use super::*;
use crate::socket::hub::{link::SharedLink, SharedRelayHub};
use std::net::TcpListener;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use tokio_tungstenite::tungstenite::{self, Message};

#[derive(Default)]
struct Wire {
    requests: Vec<(SubscriptionId, usize)>,
    heads: BTreeSet<SubscriptionId>,
    closed: BTreeSet<SubscriptionId>,
}
struct Peer {
    url: String,
    stop: Arc<AtomicBool>,
    wire: Arc<Mutex<Wire>>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl Peer {
    fn new(silent_head: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let wire = Arc::new(Mutex::new(Wire::default()));
        let observed = wire.clone();
        let thread = std::thread::spawn(move || {
            let stream = loop {
                if stopped.load(Ordering::Acquire) {
                    return;
                }
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) => panic!("{e}"),
                }
                std::thread::sleep(Duration::from_millis(5));
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            let mut socket = tungstenite::accept(stream).unwrap();
            socket
                .get_mut()
                .set_read_timeout(Some(Duration::from_millis(20)))
                .unwrap();
            while !stopped.load(Ordering::Acquire) {
                match socket.read() {
                    Ok(Message::Text(raw)) => {
                        let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
                        let id = SubscriptionId::from_wire(value[1].as_str().unwrap().as_bytes())
                            .unwrap();
                        match value[0].as_str().unwrap() {
                            "REQ" => {
                                let limit = value
                                    .as_array()
                                    .unwrap()
                                    .iter()
                                    .skip(2)
                                    .map(|f| f["limit"].as_u64().unwrap() as usize)
                                    .sum();
                                let head = limit == 1 && value[2].get("until").is_some();
                                {
                                    let mut wire = observed.lock().unwrap();
                                    wire.requests.push((id, limit));
                                    if head {
                                        wire.heads.insert(id);
                                    }
                                }
                                if !(silent_head && head)
                                    && socket
                                        .send(Message::Text(
                                            format!("[\"EOSE\",{},[\"finish\"]]", value[1]).into(),
                                        ))
                                        .is_err()
                                {
                                    break;
                                }
                            }
                            "CLOSE" => {
                                observed.lock().unwrap().closed.insert(id);
                            }
                            _ => panic!("unexpected control"),
                        }
                    }
                    Ok(Message::Ping(_)) => {
                        let _ = socket.flush();
                    }
                    Ok(Message::Close(_)) => break,
                    Ok(_) => {}
                    Err(tungstenite::Error::Io(e))
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) => {}
                    Err(_) => break,
                }
            }
        });
        Self {
            url,
            stop,
            wire,
            thread: Some(thread),
        }
    }
}
impl Drop for Peer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            if thread.join().is_err() && !std::thread::panicking() {
                panic!("peer failed");
            }
        }
    }
}
struct StopHub(Arc<SharedRelayHub>);
impl Drop for StopHub {
    fn drop(&mut self) {
        self.0.revoke();
    }
}
fn wall() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
fn fresh_observation(silent_head: bool) {
    let peer = Peer::new(silent_head);
    let hub = SharedRelayHub::isolated().unwrap();
    let _stop = StopHub(hub.clone());
    let signer = Signer::new();
    let mut entropy = Random(0);
    let now = wall();
    let mut courier = Courier::new(
        crate::TableStream::new(signer.public()),
        vec![peer.url.clone()],
        now - 100,
        Window {
            table_created: now - 100,
            backdate_margin: 0,
            now,
        },
    )
    .unwrap();
    courier
        .enable_scoped_recovery("table", &[9; 32], &[], now)
        .unwrap();
    let mut drive = |courier: &mut Courier<crate::TableStream, SharedLink>| {
        let now = wall();
        let progress = courier.pump(
            &signer,
            &ClockAt(now),
            &mut entropy,
            &mut |url: &str| {
                hub.attach(url, Authority::adopted())
                    .map(SharedLink::from_port)
                    .map_err(|_| LinkError::Broken)
            },
            32,
            Deadline::after(Duration::from_millis(50)),
        );
        assert!(progress.admitted.is_empty(), "fixture has no events");
        let handled = BTreeSet::new();
        let pages = progress
            .recovery_pages
            .iter()
            .map(|p| p.resolve(&handled, now))
            .collect::<Vec<_>>();
        courier.recovery_committed(&pages, &handled);
        // These are validated empty responses; acknowledge the original credit
        // only after applying their corresponding recovery receipts.
        for credit in &progress.transport_credits {
            credit.committed();
        }
        drop(progress);
        courier.observation_processed();
    };
    let setup = Instant::now() + Duration::from_secs(8);
    let head = loop {
        drive(&mut courier);
        let candidate = peer.wire.lock().unwrap().heads.iter().next().copied();
        if let Some(id) = candidate {
            if !silent_head
                || courier.stations[0]
                    .history
                    .as_ref()
                    .is_some_and(|q| q.subscription == id && q.started_at.is_some())
            {
                break id;
            }
        }
        assert!(
            Instant::now() < setup,
            "head query did not reach the actual socket"
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    let episode = 91;
    let requested_at = wall();
    courier
        .begin_fresh_observation(episode, requested_at)
        .unwrap();
    let until = Instant::now() + Duration::from_secs(8);
    while !courier.observation_complete(episode) {
        // Re-observing this same operation cannot retire/restart it.
        courier
            .begin_fresh_observation(episode, requested_at)
            .unwrap();
        drive(&mut courier);
        assert!(
            Instant::now() < until,
            "fresh observation blocked by its own silent head: silent_head={silent_head}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        courier
            .observation_progress(episode)
            .unwrap()
            .processed_routes,
        1
    );
    assert_eq!(
        peer.wire
            .lock()
            .unwrap()
            .requests
            .iter()
            .filter(|(_, n)| *n == 128)
            .count(),
        1,
        "observing the original episode must not reissue its range request"
    );
    if silent_head {
        assert!(peer.wire.lock().unwrap().closed.contains(&head));
    }
    assert!(courier.stations[0].lane.as_ref().unwrap().is_open());
    assert_eq!(courier.stations[0].diagnostics.attempts, 1);
}
#[test]
fn fresh_observation_after_responsive_head_completes() {
    fresh_observation(false);
}
#[test]
fn fresh_observation_retires_own_silent_head_and_completes() {
    fresh_observation(true);
}
