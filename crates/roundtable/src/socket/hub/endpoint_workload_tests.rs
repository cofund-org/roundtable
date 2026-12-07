//! Actual socket qualification of the process endpoint ceiling and rotation.
use super::*;
use crate::socket::{
    grammar::{self, RelayMessage},
    seams::RequestPurpose,
};
use std::{
    collections::BTreeSet,
    net::TcpListener,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio_tungstenite::tungstenite::{self, Message};

struct Relay {
    url: String,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl Relay {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let thread = std::thread::spawn(move || {
            let stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) => panic!("{e}"),
                };
                if stopped.load(Ordering::Acquire) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(5));
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            let Ok(mut socket) = tungstenite::accept(stream) else {
                return;
            };
            socket
                .get_mut()
                .set_read_timeout(Some(Duration::from_millis(100)))
                .unwrap();
            while !stopped.load(Ordering::Acquire) {
                match socket.read() {
                    Ok(Message::Text(raw)) => {
                        let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
                        if value[0] == "REQ" {
                            let _ = socket.send(Message::Text(
                                format!("[\"EOSE\",{},[\"finish\"]]", value[1]).into(),
                            ));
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
            thread: Some(thread),
        }
    }
}
impl Drop for Relay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            thread.join().unwrap();
        }
    }
}
#[test]
fn seventeenth_endpoint_makes_progress_without_exceeding_sixteen_client_sockets() {
    let hub = SharedRelayHub::isolated().unwrap();
    let relays = (0..17).map(|_| Relay::start()).collect::<Vec<_>>();
    let authority = Authority::adopted();
    let ports = relays
        .iter()
        .map(|r| hub.attach(&r.url, authority.clone()).unwrap())
        .collect::<Vec<_>>();
    let until = crate::elapsed::Deadline::after(Duration::from_secs(90)).unwrap();
    let tickets = ports
        .iter()
        .enumerate()
        .map(|(i, p)| {
            p.control_request(
                &grammar::build_req(
                    grammar::SubscriptionId::from_random([i as u8 + 1; 16]),
                    "{\"limit\":1}",
                ),
                until,
                RequestPurpose::Finite,
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let mut complete = BTreeSet::new();
    let mut peak = 0;
    while complete.len() < 17 {
        peak = peak.max(hub.physical_connections());
        assert!(peak <= 16);
        for (i, port) in ports.iter().enumerate() {
            if let Ok(messages) = port.drain(8) {
                for envelope in messages {
                    if matches!(
                        grammar::parse(envelope.as_bytes()),
                        Ok(RelayMessage::Eose(_))
                    ) {
                        envelope.into_credit().committed();
                        complete.insert(i);
                    }
                }
            }
        }
        assert!(
            until.remaining().is_ok(),
            "only {} of 17 endpoints made useful progress",
            complete.len()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(peak, 16);
    eprintln!("endpoint workload:17 useful owners; client socket peak={peak}; production residency quantum retained");
    authority.revoke();
    hub.revoke();
    drop(tickets);
    drop(ports);
    let retired = Instant::now() + Duration::from_secs(3);
    while hub.physical_connections() > 0 {
        assert!(Instant::now() < retired);
        std::thread::sleep(Duration::from_millis(5));
    }
}
