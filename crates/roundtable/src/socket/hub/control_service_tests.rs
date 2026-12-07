//! Qualify control service on every retained physical endpoint concurrently.
use super::*;
use std::{
    net::TcpListener,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio_tungstenite::tungstenite::{self, Message};

#[test]
fn sixteen_retained_endpoints_service_every_ping_within_five_seconds() {
    let hub = SharedRelayHub::isolated().unwrap();
    let start = Arc::new(AtomicBool::new(false));
    let finished = Arc::new(AtomicUsize::new(0));
    let mut peers = Vec::new();
    let mut ports = Vec::new();
    for endpoint in 0..16u8 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let ready = start.clone();
        let finished = finished.clone();
        peers.push(std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut socket = tungstenite::accept(stream).unwrap();
            let until = Instant::now() + Duration::from_secs(10);
            while !ready.load(Ordering::Acquire) {
                assert!(Instant::now() < until, "all endpoints must connect");
                std::thread::sleep(Duration::from_millis(5));
            }
            let mut worst = Duration::ZERO;
            for round in 0..8u8 {
                let payload = vec![endpoint, round, 0x91, 0x27];
                let sent = Instant::now();
                socket.send(Message::Ping(payload.clone().into())).unwrap();
                loop {
                    assert!(sent.elapsed() < Duration::from_secs(5));
                    match socket.read().unwrap() {
                        Message::Pong(value) if value.as_ref() == payload.as_slice() => break,
                        Message::Ping(_) => socket.flush().unwrap(),
                        value => panic!("unexpected control response: {value:?}"),
                    }
                }
                worst = worst.max(sent.elapsed());
                std::thread::sleep(Duration::from_millis(300));
            }
            finished.fetch_add(1, Ordering::AcqRel);
            // Keep the fixture connection open until the client retires it.
            loop {
                match socket.read() {
                    Ok(Message::Close(_)) | Err(_) => break,
                    Ok(Message::Ping(_)) => {
                        let _ = socket.flush();
                    }
                    _ => {}
                }
            }
            worst
        }));
        ports.push(hub.attach(&url, Authority::adopted()).unwrap());
    }
    let until = Instant::now() + Duration::from_secs(10);
    while ports.iter().any(|port| port.connection_id().is_none()) {
        assert!(Instant::now() < until);
        assert!(hub.physical_connections() <= 16);
        std::thread::sleep(Duration::from_millis(5));
    }
    start.store(true, Ordering::Release);
    // Native consumers remain parked throughout all 128 challenges. The
    // asynchronous driver must keep control traffic moving independently.
    let until = Instant::now() + Duration::from_secs(45);
    while finished.load(Ordering::Acquire) != 16 {
        assert!(
            Instant::now() < until,
            "all 128 control replies must arrive"
        );
        assert_eq!(hub.physical_connections(), 16);
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(hub.physical_connections(), 16);
    hub.revoke();
    let mut worst = Duration::ZERO;
    for peer in peers {
        worst = worst.max(peer.join().unwrap());
    }
    assert!(worst < Duration::from_secs(5));
    eprintln!("16 retained endpoints, 128 matching Pongs; maximum service latency {worst:?}");
    drop(ports);
    let until = Instant::now() + Duration::from_secs(3);
    while hub.physical_connections() != 0 {
        assert!(
            Instant::now() < until,
            "all client-owned sockets must retire"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn unsolicited_pong_flood_uses_the_control_budget() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let peer = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut socket = tungstenite::accept(stream).unwrap();
        for _ in 0..64 {
            if socket.send(Message::Pong(vec![0; 125].into())).is_err() {
                return;
            }
        }
        loop {
            match socket.read() {
                Err(_) | Ok(Message::Close(_)) => break,
                Ok(Message::Ping(_)) => {
                    let _ = socket.flush();
                }
                _ => {}
            }
        }
    });
    let hub = SharedRelayHub::isolated().unwrap();
    let port = hub.attach(&url, Authority::adopted()).unwrap();
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        match port.drain(1) {
            Err(HubError::Capacity) => break,
            Err(error) => panic!("wrong terminal reason: {error:?}"),
            Ok(messages) => assert!(messages.is_empty()),
        }
        assert!(
            Instant::now() < until,
            "control flood must terminate its scope"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    peer.join().unwrap();
    hub.revoke();
}

#[test]
fn wrong_pongs_do_not_renew_the_original_heartbeat_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let peer = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(70)))
            .unwrap();
        let mut socket = tungstenite::accept(stream).unwrap();
        let connected = Instant::now();
        let Message::Ping(payload) = socket.read().unwrap() else {
            panic!("idle transport must eventually send a heartbeat");
        };
        assert!(connected.elapsed() >= Duration::from_secs(59));
        let mut wrong = payload.to_vec();
        wrong.push(1);
        // Replace the codec's queued automatic Pong before flushing, so this
        // fixture never accidentally sends the matching reply.
        socket.write(Message::Pong(wrong.clone().into())).unwrap();
        socket.flush().unwrap();
        socket
            .get_mut()
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let sent = Instant::now();
        let mut next_wrong = sent + Duration::from_secs(1);
        loop {
            if Instant::now() >= next_wrong {
                if socket.send(Message::Pong(wrong.clone().into())).is_err() {
                    break;
                }
                next_wrong += Duration::from_secs(1);
            }
            match socket.read() {
                Ok(Message::Close(_)) => break,
                Err(tungstenite::Error::Io(error))
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                Err(_) => break,
                Ok(message) => panic!("unexpected heartbeat renewal: {message:?}"),
            }
            assert!(
                sent.elapsed() < Duration::from_secs(17),
                "wrong replies must not renew the deadline"
            );
        }
        assert!(sent.elapsed() >= Duration::from_secs(14));
        sent.elapsed()
    });
    let hub = SharedRelayHub::isolated().unwrap();
    let port = hub.attach(&url, Authority::adopted()).unwrap();
    let elapsed = peer.join().unwrap();
    let until = Instant::now() + Duration::from_secs(2);
    loop {
        match port.drain(1) {
            Err(HubError::Timeout) => break,
            Err(error) => panic!("wrong terminal reason: {error:?}"),
            Ok(messages) => assert!(messages.is_empty()),
        }
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(5));
    }
    eprintln!("wrong Pongs did not renew heartbeat; connection ended after {elapsed:?}");
    hub.revoke();
}
