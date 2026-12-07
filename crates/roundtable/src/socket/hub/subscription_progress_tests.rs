//! A queued read must not destroy another read when admission has spare capacity.
use super::*;
use crate::socket::{
    grammar::{self, RelayMessage, SubscriptionId},
    seams::RequestPurpose,
};
use std::{
    collections::BTreeMap,
    net::TcpListener,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio_tungstenite::tungstenite::{self, Message};

struct DelayedPages {
    url: String,
    stopped: Arc<AtomicBool>,
    early_close: Arc<AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
}
impl DelayedPages {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let stopped = Arc::new(AtomicBool::new(false));
        let stop = stopped.clone();
        let early_close = Arc::new(AtomicBool::new(false));
        let closed = early_close.clone();
        let worker = std::thread::spawn(move || {
            let stream = loop {
                if stop.load(Ordering::Acquire) {
                    return;
                }
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(error) => panic!("{error}"),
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
            let mut socket = tungstenite::accept(stream).unwrap();
            socket
                .get_mut()
                .set_read_timeout(Some(Duration::from_millis(20)))
                .unwrap();
            let mut replies: BTreeMap<String, Instant> = BTreeMap::new();
            let mut requests = 0;
            while !stop.load(Ordering::Acquire) {
                let due = replies
                    .iter()
                    .filter(|(_, at)| Instant::now() >= **at)
                    .map(|(id, _)| id.clone())
                    .collect::<Vec<String>>();
                for id in due {
                    replies.remove(&id);
                    if socket
                        .send(Message::Text(format!("[\"EOSE\",\"{id}\"]").into()))
                        .is_err()
                    {
                        return;
                    }
                }
                match socket.read() {
                    Ok(Message::Text(raw)) => {
                        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
                        let id = v[1].as_str().unwrap().to_owned();
                        match v[0].as_str().unwrap() {
                            "REQ" => {
                                requests += 1;
                                replies.insert(
                                    id,
                                    Instant::now()
                                        + if requests <= 2 {
                                            Duration::from_secs(4)
                                        } else {
                                            Duration::ZERO
                                        },
                                );
                            }
                            "CLOSE" => {
                                if replies.remove(&id).is_some() {
                                    closed.store(true, Ordering::Release);
                                }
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
            stopped,
            early_close,
            worker: Some(worker),
        }
    }
}
impl Drop for DelayedPages {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            worker.join().unwrap();
        }
    }
}
#[test]
fn queued_read_preserves_slow_finite_pages_when_capacity_is_available() {
    let server = DelayedPages::start();
    let hub = SharedRelayHub::isolated().unwrap();
    let ports = (0..3)
        .map(|_| hub.attach(&server.url, Authority::adopted()).unwrap())
        .collect::<Vec<_>>();
    let ids = [211, 212, 213].map(|b| SubscriptionId::from_random([b; 16]));
    let until = crate::elapsed::Deadline::after(Duration::from_secs(12)).unwrap();
    let request = |i: usize| {
        ports[i]
            .control_request(
                &grammar::build_req(ids[i], "{\"limit\":1}"),
                until,
                RequestPurpose::Finite,
            )
            .unwrap()
    };
    let first = [request(0), request(1)];
    let mut flushed = [false; 2];
    while !flushed.iter().all(|x| *x) {
        for (i, ticket) in first.iter().enumerate() {
            if !flushed[i] {
                flushed[i] = ticket.try_complete().unwrap().is_some();
            }
        }
        assert!(until.remaining().is_ok(), "initial requests did not flush");
        std::thread::sleep(Duration::from_millis(5));
    }
    // Both reads are older than the preemption quantum; the third needs only
    // one of the fourteen spare subscription slots and a tiny page reservation.
    std::thread::sleep(Duration::from_millis(1200));
    let third = request(2);
    let mut completed = [false; 3];
    while !completed.iter().all(|x| *x) {
        assert!(
            !server.early_close.load(Ordering::Acquire),
            "history was closed before its EOSE despite spare capacity"
        );
        for (i, port) in ports.iter().enumerate() {
            assert_eq!(
                port.retired_subscription(),
                None,
                "a queued read preempted an unrelated unfinished page"
            );
            for envelope in port.drain(8).unwrap() {
                assert!(
                    matches!(grammar::parse(envelope.as_bytes()), Ok(RelayMessage::Eose(end)) if end.subscription == ids[i])
                );
                assert!(!completed[i], "duplicate completion");
                completed[i] = true;
                envelope.into_credit().committed();
            }
        }
        assert!(until.remaining().is_ok(), "finite read failed to finish");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(third.try_complete().unwrap().is_some());
    hub.revoke();
}

#[test]
fn real_page_memory_pressure_still_retires_an_unprotected_page() {
    let server = DelayedPages::start();
    let hub = SharedRelayHub::isolated().unwrap();
    let ports = (0..3)
        .map(|_| hub.attach(&server.url, Authority::adopted()).unwrap())
        .collect::<Vec<_>>();
    let ids = [221, 222, 223].map(|b| SubscriptionId::from_random([b; 16]));
    let until = crate::elapsed::Deadline::after(Duration::from_secs(12)).unwrap();
    let page = policy::page_bytes(policy::PAGE_EVENTS).unwrap();
    assert!(page * 2 <= policy::PAGE_POOL_BYTES && page * 3 > policy::PAGE_POOL_BYTES);
    let request = |i: usize| {
        ports[i]
            .control_request(
                &grammar::build_req(ids[i], &format!("{{\"limit\":{}}}", policy::PAGE_EVENTS)),
                until,
                RequestPurpose::Finite,
            )
            .unwrap()
    };
    let first = [request(0), request(1)];
    let mut flushed = [false; 2];
    while !flushed.iter().all(|x| *x) {
        for (i, ticket) in first.iter().enumerate() {
            if !flushed[i] {
                flushed[i] = ticket.try_complete().unwrap().is_some();
            }
        }
        assert!(until.remaining().is_ok());
        std::thread::sleep(Duration::from_millis(5));
    }
    std::thread::sleep(Duration::from_millis(1200));
    let third = request(2);
    let mut retired = false;
    let mut completed = false;
    while !retired || !completed {
        for (i, port) in ports.iter().enumerate() {
            if let Some(id) = port.retired_subscription() {
                assert!(i < 2 && id == ids[i]);
                retired = true;
            }
            for envelope in port.drain(8).unwrap() {
                assert!(
                    matches!(grammar::parse(envelope.as_bytes()), Ok(RelayMessage::Eose(end)) if end.subscription == ids[i])
                );
                completed |= i == 2;
                envelope.into_credit().committed();
            }
        }
        assert!(hub.retained_bytes() <= policy::PROCESS_BYTES);
        assert!(
            until.remaining().is_ok(),
            "actual memory pressure starved the queued page"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(server.early_close.load(Ordering::Acquire));
    assert!(third.try_complete().unwrap().is_some());
    hub.revoke();
}
