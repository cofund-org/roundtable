//! Actual production Runtime/SharedLink formation against a truthful local
//! WebSocket fixture. No transport injection, public relay, or user key exists.
use super::test_support::{account, chain, key, layout, setup, socket_fixture_link, Bus};
use super::*;
use crate::socket::seams::{Deadline, LinkStep, RelayLink};
use std::{
    net::TcpListener,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio_tungstenite::tungstenite::{self, Message};
struct SocketRelay {
    url: String,
    stop: Arc<AtomicBool>,
    connections: Arc<AtomicUsize>,
    worker: Option<std::thread::JoinHandle<()>>,
}
impl SocketRelay {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("ws://{}/", listener.local_addr().unwrap());
        let bus = Arc::new(Mutex::new(Bus::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let connections = Arc::new(AtomicUsize::new(0));
        let count = connections.clone();
        let worker = std::thread::spawn(move || {
            let mut clients = Vec::new();
            while !stopped.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        stream.set_nonblocking(false).unwrap();
                        stream
                            .set_read_timeout(Some(Duration::from_secs(5)))
                            .unwrap();
                        let stopped = stopped.clone();
                        let bus = bus.clone();
                        count.fetch_add(1, Ordering::AcqRel);
                        clients.push(std::thread::spawn(move || {
                            let mut socket = match tungstenite::accept(stream) {
                                Ok(socket) => socket,
                                Err(_) => return,
                            };
                            socket
                                .get_mut()
                                .set_read_timeout(Some(Duration::from_millis(5)))
                                .unwrap();
                            socket
                                .get_mut()
                                .set_write_timeout(Some(Duration::from_secs(2)))
                                .unwrap();
                            let mut relay = socket_fixture_link(bus);
                            while !stopped.load(Ordering::Acquire) {
                                match socket.read() {
                                    Ok(Message::Text(text)) => {
                                        relay
                                            .send(
                                                text.as_bytes(),
                                                Deadline::after(Duration::from_secs(1)),
                                            )
                                            .unwrap();
                                    }
                                    Ok(Message::Close(_)) => break,
                                    Ok(Message::Ping(_)) => {
                                        if socket.flush().is_err() {
                                            break;
                                        }
                                    }
                                    Ok(_) => {}
                                    Err(tungstenite::Error::Io(error))
                                        if matches!(
                                            error.kind(),
                                            std::io::ErrorKind::WouldBlock
                                                | std::io::ErrorKind::TimedOut
                                        ) => {}
                                    Err(_) => break,
                                }
                                for _ in 0..16 {
                                    match relay
                                        .step(Deadline::after(Duration::from_secs(1)))
                                        .unwrap()
                                    {
                                        LinkStep::Message(bytes) => {
                                            if socket
                                                .send(Message::Text(
                                                    String::from_utf8(bytes).unwrap().into(),
                                                ))
                                                .is_err()
                                            {
                                                return;
                                            }
                                        }
                                        LinkStep::Quiet => break,
                                        _ => unreachable!(),
                                    }
                                }
                            }
                            let _ = socket.close(None);
                        }));
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2))
                    }
                    Err(error) => panic!("{error}"),
                }
            }
            for client in clients {
                let _ = client.join();
            }
        });
        Self {
            url,
            stop,
            connections,
            worker: Some(worker),
        }
    }
}
impl Drop for SocketRelay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
fn poll_until(
    participants: &mut [Participant],
    phase: &str,
    predicate: impl Fn(&[Participant], u64) -> bool,
) {
    let until = Instant::now() + Duration::from_secs(70);
    loop {
        let at = now();
        for p in participants.iter_mut() {
            p.poll(at).unwrap();
        }
        if predicate(participants, at) {
            return;
        }
        assert!(
            Instant::now() < until,
            "{phase}: {:?}",
            participants
                .iter()
                .map(|p| p.review(at))
                .collect::<Vec<_>>()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}
fn form(choice: Choice, label: &str) {
    let relay = SocketRelay::start();
    let start = now();
    let mut spec = setup();
    spec.choice = choice;
    spec.formation_routes = vec![relay.url.clone()];
    spec.wallet_routes = vec![relay.url.clone()];
    let a = layout(&format!("socket-{label}-founder"));
    let b = layout(&format!("socket-{label}-joiner"));
    let founder = Participant::found(&a, spec, key(101), account(102), start).unwrap();
    let joiner = Participant::join(
        &b,
        founder.invitation(1).unwrap(),
        key(103),
        Some(account(104)),
        chain(),
        start,
    )
    .unwrap();
    let mut participants = vec![founder, joiner];
    let authority = crate::socket::hub::Authority::adopted();
    for (_seat, p) in participants.iter_mut().enumerate() {
        p.set_transport_authority(authority.clone());
        if choice == Choice::FrostTally {
            p.enable_frost(key(110 + _seat as u8), start).unwrap();
        }
    }
    poll_until(&mut participants, "explicit review", |ps, at| {
        ps.iter().all(|p| p.review(at).unwrap().admitted)
    });
    let candidate = participants[0]
        .review(now())
        .unwrap()
        .candidate
        .unwrap()
        .id();
    for p in &mut participants {
        let review = p.review(now()).unwrap();
        assert!(!review.decided);
        assert_eq!(review.candidate.unwrap().id(), candidate);
        p.approve(candidate, now()).unwrap();
    }
    poll_until(&mut participants, "formed", |ps, at| {
        ps.iter()
            .all(|p| p.review(at).unwrap().outcome == Outcome::Formed(candidate))
    });
    for p in &mut participants {
        if choice == Choice::FrostTally {
            let raw = p.export_frost_recovery(now()).unwrap();
            p.verify_frost_recovery(&raw, now()).unwrap();
            continue;
        }
        p.save_recovery(now()).unwrap();
    }
    poll_until(&mut participants, "exact receipt quiet detach", |ps, _| {
        ps.iter()
            .all(|p| p.quiet_until.is_some() && p.transport.is_none())
    });
    assert_eq!(
        relay.connections.load(Ordering::Acquire),
        1,
        "all formation lanes must share the one endpoint"
    );
    for p in &participants {
        assert!(p.ledger.negotiation_receipt_delivery().unwrap().is_some());
    }
    authority.revoke();
    drop(participants);
}
#[test]
fn production_socket_forms_p2wsh_with_explicit_consent_and_receipt_quiet_detach() {
    form(Choice::P2wshHd, "p2wsh");
}
#[test]
fn production_socket_forms_musig2_with_explicit_consent_and_receipt_quiet_detach() {
    form(Choice::Musig2Tally, "musig2");
}
#[test]
fn production_socket_forms_frost_with_explicit_consent_and_receipt_quiet_detach() {
    form(Choice::FrostTally, "frost");
}
