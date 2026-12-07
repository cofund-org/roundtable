use super::*;
use crate::socket::{
    grammar::{self, SubscriptionId},
    seams::RequestPurpose,
};
use serde_json::{json, Value};
use std::{
    net::{TcpListener, TcpStream},
    sync::{mpsc, Arc},
    time::{Duration, Instant},
};
use tokio_tungstenite::tungstenite::{self, Message, WebSocket};
fn fixture(
    action: impl FnOnce(WebSocket<TcpStream>) + Send + 'static,
) -> (String, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let thread = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(4)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(4)))
            .unwrap();
        action(tungstenite::accept(stream).unwrap());
    });
    (url, thread)
}
fn read(socket: &mut WebSocket<TcpStream>) -> Value {
    match socket.read().unwrap() {
        Message::Text(text) => serde_json::from_str(&text).unwrap(),
        other => panic!("unexpected {other:?}"),
    }
}
fn send(socket: &mut WebSocket<TcpStream>, value: Value) {
    socket.send(Message::text(value.to_string())).unwrap();
}
fn hub() -> Arc<SharedRelayHub> {
    SharedRelayHub::application_fixture(Duration::from_millis(80), Duration::from_millis(700))
        .unwrap()
}
fn wait(mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(4);
    while !condition() {
        assert!(Instant::now() < deadline, "fixture progress deadline");
        std::thread::sleep(Duration::from_millis(2));
    }
}
fn probe(request: &Value) -> &str {
    assert_eq!(request[0], "REQ");
    assert_eq!(request[2]["limit"], 1);
    assert_eq!(request[2]["ids"].as_array().unwrap().len(), 1);
    let event = request[2]["ids"][0].as_str().unwrap();
    assert_eq!(event.len(), 64);
    assert!(event.bytes().all(|b| b.is_ascii_hexdigit()));
    request[1].as_str().unwrap()
}

#[test]
fn application_keepalive_k01_eose_close_repeated_cycles_do_not_enter_history() {
    let (done, received) = mpsc::sync_channel(1);
    let (release, released) = mpsc::sync_channel(1);
    let (url, server) = fixture(move |mut socket| {
        let mut ids = std::collections::BTreeSet::new();
        let mut events = std::collections::BTreeSet::new();
        for _ in 0..3 {
            let request = read(&mut socket);
            let id = probe(&request);
            assert!(ids.insert(id.to_owned()));
            assert!(events.insert(request[2]["ids"][0].to_string()));
            send(&mut socket, json!(["EVENT", id, {}]));
            send(&mut socket, json!(["EOSE", id]));
            assert_eq!(read(&mut socket), json!(["CLOSE", id]));
        }
        done.send(()).unwrap();
        released.recv_timeout(Duration::from_secs(4)).unwrap();
    });
    let hub = hub();
    let port = hub.attach(&url, Authority::adopted()).unwrap();
    received.recv_timeout(Duration::from_secs(4)).unwrap();
    assert!(port.drain(8).unwrap().is_empty());
    wait(|| hub.retained_bytes() == policy::CONNECTION_BYTES);
    assert_eq!(
        port.liveness().unwrap().probe,
        ProbeStatus::MatchedApplication
    );
    assert_eq!(hub.keepalive_profile(), KeepaliveProfile::ApplicationProbe);
    hub.revoke();
    release.send(()).unwrap();
    server.join().unwrap();
}
#[test]
fn application_keepalive_k07_requests_held_for_an_owner_that_stopped_reading_do_not_starve_it() {
    held_request_beside_probe(None);
}
#[test]
fn application_keepalive_k07_a_held_request_does_not_make_the_probe_yield_its_only_slot() {
    held_request_beside_probe(Some(1));
}
/// An owner that stopped reading keeps its new request held until it drains
/// again. Such a request cannot use the wire, so it must neither hold back the
/// probe nor make a running probe give up a scarce slot: otherwise a connection
/// whose owners are idle is never checked.
fn held_request_beside_probe(subscription_limit: Option<usize>) {
    let (seen, observed) = mpsc::sync_channel(1);
    let (url, server) = fixture(move |mut socket| {
        let mut probes = 0;
        loop {
            let request = read(&mut socket);
            match request[0].as_str() {
                Some("REQ") if request[2].get("ids").is_some() => {
                    let id = probe(&request).to_owned();
                    probes += 1;
                    send(&mut socket, json!(["EOSE", id]));
                }
                Some("REQ") => {
                    let id = request[1].as_str().unwrap().to_owned();
                    seen.send((probes, id.clone())).unwrap();
                    send(&mut socket, json!(["EOSE", id]));
                    return;
                }
                Some("CLOSE") => {}
                _ => panic!("unexpected {request}"),
            }
        }
    });
    let hub = hub();
    let port = hub.attach(&url, Authority::adopted()).unwrap();
    hub.set_subscription_limit(&url, subscription_limit)
        .unwrap();
    port.test_stop_reading();
    let id = SubscriptionId::from_random([98; 16]);
    let ticket = port
        .control_request(
            &grammar::build_req(id, "{\"limit\":1}"),
            crate::elapsed::Deadline::after(Duration::from_secs(4)).unwrap(),
            RequestPurpose::Finite,
        )
        .unwrap();
    wait(|| port.liveness().unwrap().probe == ProbeStatus::MatchedApplication);
    assert!(
        observed.try_recv().is_err(),
        "the held request went out before its owner read again"
    );
    assert!(port.drain(8).unwrap().is_empty());
    let (probes, sent) = observed.recv_timeout(Duration::from_secs(4)).unwrap();
    assert!(probes >= 1);
    assert_eq!(sent, id.as_str());
    server.join().unwrap();
    drop(ticket);
    hub.revoke();
}
#[test]
fn application_keepalive_k02_refusal_is_not_match_and_still_closes() {
    let (done, received) = mpsc::sync_channel(1);
    let (release, released) = mpsc::sync_channel(1);
    let (url, server) = fixture(move |mut socket| {
        let request = read(&mut socket);
        let id = probe(&request);
        send(&mut socket, json!(["CLOSED", id, "restricted: no"]));
        assert_eq!(read(&mut socket), json!(["CLOSE", id]));
        done.send(()).unwrap();
        released.recv_timeout(Duration::from_secs(4)).unwrap();
    });
    let hub = hub();
    let port = hub.attach(&url, Authority::adopted()).unwrap();
    received.recv_timeout(Duration::from_secs(3)).unwrap();
    assert_eq!(port.liveness().unwrap().probe, ProbeStatus::Refused);
    assert!(port.drain(8).unwrap().is_empty());
    hub.revoke();
    release.send(()).unwrap();
    server.join().unwrap();
}
#[test]
fn application_keepalive_k03_notice_activity_never_completes_or_renews_probe() {
    let (seen, received) = mpsc::sync_channel(1);
    let (url, server) = fixture(move |mut socket| {
        let request = read(&mut socket);
        probe(&request);
        for _ in 0..6 {
            if socket
                .send(Message::text(json!(["NOTICE", "activity"]).to_string()))
                .is_err()
            {
                return;
            }
            std::thread::sleep(Duration::from_millis(90));
        }
        let _ = seen.send(());
        while socket.read().is_ok() {}
    });
    let hub = hub();
    let port = hub.attach(&url, Authority::adopted()).unwrap();
    received.recv_timeout(Duration::from_secs(3)).unwrap();
    assert_eq!(port.liveness().unwrap().probe, ProbeStatus::Awaiting);
    assert!(port.liveness().unwrap().last_activity.is_some());
    let start = Instant::now();
    wait(|| matches!(port.drain(8), Err(HubError::Timeout)));
    assert!(start.elapsed() < Duration::from_secs(1));
    hub.revoke();
    server.join().unwrap();
}
#[test]
fn application_keepalive_k03_transport_pings_cannot_hide_application_idleness() {
    let (done, received) = mpsc::sync_channel(1);
    let (release, released) = mpsc::sync_channel(1);
    let (url, server) = fixture(move |mut socket| {
        socket
            .get_ref()
            .set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let until = Instant::now() + Duration::from_secs(1);
        let id = loop {
            assert!(
                Instant::now() < until,
                "control traffic suppressed the application probe"
            );
            socket.send(Message::Ping(vec![1].into())).unwrap();
            match socket.read() {
                Ok(Message::Text(text)) => {
                    break probe(&serde_json::from_str(&text).unwrap()).to_owned()
                }
                Ok(Message::Pong(_)) => std::thread::sleep(Duration::from_millis(20)),
                Err(tungstenite::Error::Io(e))
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                other => panic!("unexpected {other:?}"),
            }
        };
        send(&mut socket, json!(["EOSE", id]));
        socket
            .get_ref()
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        loop {
            match socket.read().unwrap() {
                Message::Pong(_) => {}
                Message::Text(text) => {
                    assert_eq!(
                        serde_json::from_str::<Value>(&text).unwrap(),
                        json!(["CLOSE", id])
                    );
                    break;
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        done.send(()).unwrap();
        released.recv_timeout(Duration::from_secs(4)).unwrap();
    });
    let hub = hub();
    let port = hub.attach(&url, Authority::adopted()).unwrap();
    received.recv_timeout(Duration::from_secs(3)).unwrap();
    assert_eq!(
        port.liveness().unwrap().probe,
        ProbeStatus::MatchedApplication
    );
    assert!(port.drain(8).unwrap().is_empty());
    hub.revoke();
    release.send(()).unwrap();
    server.join().unwrap();
}
#[test]
fn application_keepalive_k04_auth_uses_existing_owner_path_without_probe_permission() {
    let (sent, received) = mpsc::sync_channel(1);
    let (url, server) = fixture(move |mut socket| {
        let request = read(&mut socket);
        probe(&request);
        send(&mut socket, json!(["AUTH", "owned-probe-challenge"]));
        sent.send(()).unwrap();
        while socket.read().is_ok() {}
    });
    let hub = hub();
    let port = hub.attach(&url, Authority::adopted()).unwrap();
    received.recv_timeout(Duration::from_secs(3)).unwrap();
    let mut auth = false;
    wait(|| {
        for msg in port.drain(8).unwrap() {
            auth |= matches!(
                grammar::parse(msg.as_bytes()),
                Ok(grammar::RelayMessage::Auth(_))
            );
        }
        auth
    });
    assert_eq!(port.liveness().unwrap().probe, ProbeStatus::Awaiting);
    wait(|| matches!(port.drain(8), Err(HubError::Timeout)));
    hub.revoke();
    server.join().unwrap();
}
#[test]
fn application_keepalive_k05_full_slots_defer_without_preempting_read_or_dying() {
    let (ready, received) = mpsc::sync_channel(1);
    let (release, released) = mpsc::sync_channel(1);
    let (url, server) = fixture(move |mut socket| {
        let request = read(&mut socket);
        assert_eq!(request[0], "REQ");
        assert!(request[2].get("ids").is_none());
        ready.send(()).unwrap();
        released.recv_timeout(Duration::from_secs(4)).unwrap();
        send(&mut socket, json!(["EOSE", request[1]]));
        assert_eq!(read(&mut socket), json!(["CLOSE", request[1]]));
        let request = read(&mut socket);
        let id = probe(&request);
        send(&mut socket, json!(["EOSE", id]));
        assert_eq!(read(&mut socket), json!(["CLOSE", id]));
    });
    let hub = hub();
    let port = hub.attach(&url, Authority::adopted()).unwrap();
    hub.set_subscription_limit(&url, Some(1)).unwrap();
    let id = SubscriptionId::from_random([97; 16]);
    let ticket = port
        .control_request(
            &grammar::build_req(id, "{\"limit\":1}"),
            crate::elapsed::Deadline::after(Duration::from_secs(4)).unwrap(),
            RequestPurpose::Finite,
        )
        .unwrap();
    received.recv_timeout(Duration::from_secs(3)).unwrap();
    wait(|| port.liveness().unwrap().probe == ProbeStatus::DeferredCapacity);
    std::thread::sleep(Duration::from_millis(850));
    assert!(port.connection_id().is_some());
    assert_eq!(
        port.liveness().unwrap().probe,
        ProbeStatus::DeferredCapacity
    );
    assert!(port.drain(8).unwrap().is_empty());
    release.send(()).unwrap();
    server.join().unwrap();
    drop(ticket);
    hub.revoke();
}
#[test]
fn application_keepalive_k06_wrong_id_silence_and_old_cycle_do_not_complete() {
    for wrong in [false, true] {
        let (url, server) = fixture(move |mut socket| {
            let request = read(&mut socket);
            probe(&request);
            if wrong {
                for _ in 0..5 {
                    if socket
                        .send(Message::text(
                            json!(["EOSE", SubscriptionId::from_random([42; 16]).as_str()])
                                .to_string(),
                        ))
                        .is_err()
                    {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
            while socket.read().is_ok() {}
        });
        let hub = hub();
        let port = hub.attach(&url, Authority::adopted()).unwrap();
        let start = Instant::now();
        wait(|| matches!(port.drain(8), Err(HubError::Timeout)));
        assert!(start.elapsed() < Duration::from_secs(2));
        hub.revoke();
        server.join().unwrap();
    }
}
#[test]
fn application_keepalive_cancel_retires_probe_and_connection() {
    let (seen, received) = mpsc::sync_channel(1);
    let (url, server) = fixture(move |mut socket| {
        let request = read(&mut socket);
        probe(&request);
        seen.send(()).unwrap();
        loop {
            match socket.read() {
                Ok(Message::Close(_)) | Err(_) => break,
                _ => {}
            }
        }
    });
    let hub = hub();
    let authority = Authority::adopted();
    let port = hub.attach(&url, authority.clone()).unwrap();
    received.recv_timeout(Duration::from_secs(3)).unwrap();
    authority.revoke();
    hub.revoke();
    server.join().unwrap();
    wait(|| hub.physical_connections() == 0);
    drop(port);
}

#[test]
fn application_keepalive_k05_new_read_gets_slot_only_after_probe_close() {
    let (seen, received) = mpsc::sync_channel(1);
    let (url, server) = fixture(move |mut socket| {
        let first = read(&mut socket);
        let id = probe(&first);
        seen.send(()).unwrap();
        assert_eq!(read(&mut socket), json!(["CLOSE", id]));
        let next = read(&mut socket);
        assert_eq!(next[0], "REQ");
        assert!(next[2].get("ids").is_none());
        send(&mut socket, json!(["EOSE", next[1]]));
        assert_eq!(read(&mut socket), json!(["CLOSE", next[1]]));
    });
    let hub = hub();
    let port = hub.attach(&url, Authority::adopted()).unwrap();
    hub.set_subscription_limit(&url, Some(1)).unwrap();
    received.recv_timeout(Duration::from_secs(3)).unwrap();
    let id = SubscriptionId::from_random([98; 16]);
    let ticket = port
        .control(
            &grammar::build_req(id, "{\"limit\":2}"),
            crate::elapsed::Deadline::after(Duration::from_secs(3)).unwrap(),
        )
        .unwrap();
    server.join().unwrap();
    drop(ticket);
    hub.revoke();
}
#[test]
fn application_keepalive_k05_probe_yields_without_retiring_an_existing_live_read() {
    let (seen, received) = mpsc::sync_channel(1);
    let live_id = SubscriptionId::from_random([70; 16]);
    let (url, server) = fixture(move |mut socket| {
        let live = read(&mut socket);
        assert_eq!(live[0], "REQ");
        let query = read(&mut socket);
        let probe_id = probe(&query);
        seen.send(()).unwrap();
        assert_eq!(read(&mut socket), json!(["CLOSE", probe_id]));
        let new_read = read(&mut socket);
        // In particular, CLOSE for the older live read must not appear here.
        assert_eq!(new_read[0], "REQ");
        send(&mut socket, json!(["EOSE", new_read[1]]));
        assert_eq!(read(&mut socket), json!(["CLOSE", new_read[1]]));
    });
    let hub = SharedRelayHub::application_fixture(
        Duration::from_millis(1100),
        Duration::from_millis(700),
    )
    .unwrap();
    let port = hub.attach(&url, Authority::adopted()).unwrap();
    hub.set_subscription_limit(&url, Some(2)).unwrap();
    let live = port
        .control_request(
            &grammar::build_req(live_id, "{\"limit\":1}"),
            crate::elapsed::Deadline::after(Duration::from_secs(3)).unwrap(),
            RequestPurpose::Live,
        )
        .unwrap();
    received.recv_timeout(Duration::from_secs(3)).unwrap();
    let next = port
        .control_request(
            &grammar::build_req(SubscriptionId::from_random([71; 16]), "{\"limit\":1}"),
            crate::elapsed::Deadline::after(Duration::from_secs(3)).unwrap(),
            RequestPurpose::Finite,
        )
        .unwrap();
    server.join().unwrap();
    assert_eq!(port.retired_subscription(), None);
    drop((live, next));
    hub.revoke();
}
#[test]
fn application_keepalive_k06_prior_cycle_eose_cannot_complete_the_next() {
    let (url, server) = fixture(move |mut socket| {
        let first = read(&mut socket);
        let first_id = probe(&first);
        send(&mut socket, json!(["EOSE", first_id]));
        assert_eq!(read(&mut socket), json!(["CLOSE", first_id]));
        let next = read(&mut socket);
        let next_id = probe(&next);
        assert_ne!(first_id, next_id);
        for _ in 0..5 {
            if socket
                .send(Message::text(json!(["EOSE", first_id]).to_string()))
                .is_err()
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(90));
        }
        while socket.read().is_ok() {}
    });
    let hub = hub();
    let port = hub.attach(&url, Authority::adopted()).unwrap();
    wait(|| matches!(port.drain(8), Err(HubError::Timeout)));
    assert_ne!(
        port.liveness().unwrap().probe,
        ProbeStatus::MatchedApplication
    );
    hub.revoke();
    server.join().unwrap();
}

/// Explicit, read-only public profile test with production 60s/15s timers.
#[cfg(feature = "network-qualification")]
#[test]
fn application_keepalive_public_production_timers() {
    let relay =
        std::env::var("MDK_QUALIFICATION_NOSTR_RELAY").expect("explicit public relay required");
    assert!(relay.starts_with("wss://"));
    let hub = SharedRelayHub::isolated_with_keepalive(KeepaliveProfile::ApplicationProbe).unwrap();
    let port = hub.attach(&relay, Authority::adopted()).unwrap();
    let until = Instant::now() + Duration::from_secs(85);
    loop {
        let status = port.liveness().unwrap();
        if status.probe == ProbeStatus::MatchedApplication {
            break;
        }
        assert!(
            !matches!(status.probe, ProbeStatus::Refused | ProbeStatus::Retired),
            "public probe failed: {status:?}"
        );
        assert!(
            port.drain(8).unwrap().is_empty(),
            "public probe must not enter table history"
        );
        assert!(
            Instant::now() < until,
            "public application probe did not complete: {status:?}, activity age {:?}",
            status.last_activity.map(|time| time.elapsed())
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    // A matching response alone does not release the occupied probe slot.
    let cleanup = Instant::now() + Duration::from_secs(5);
    while hub.retained_bytes() != policy::CONNECTION_BYTES {
        assert!(Instant::now() < cleanup, "public CLOSE did not flush");
        std::thread::sleep(Duration::from_millis(10));
    }
    eprintln!("public application REQ/EOSE/CLOSE passed with production timers, no wallet/key/authentication or publication");
    hub.revoke();
    drop(port);
}
