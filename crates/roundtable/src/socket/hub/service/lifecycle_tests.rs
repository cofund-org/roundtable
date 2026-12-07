//! Real actor/loopback retry schedules. Observations never modify actor policy.
use super::*;
use std::{
    io::{Read, Write},
    net::TcpListener,
};

struct FailingRelay {
    url: String,
    attempts: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    release: Arc<AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
}
impl FailingRelay {
    fn start() -> Self {
        Self::holding(None)
    }
    fn holding(hold_attempt: Option<usize>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let attempts = Arc::new(AtomicUsize::new(0));
        let seen = attempts.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let release = Arc::new(AtomicBool::new(false));
        let released = release.clone();
        let worker = std::thread::spawn(move || {
            while !stopped.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        // macOS can inherit O_NONBLOCK from the listener. The
                        // accepted socket has its own bounded blocking reads.
                        stream.set_nonblocking(false).unwrap();
                        stream
                            .set_read_timeout(Some(Duration::from_secs(2)))
                            .unwrap();
                        stream
                            .set_write_timeout(Some(Duration::from_secs(2)))
                            .unwrap();
                        let mut bytes = [0; 4096];
                        if stream.read(&mut bytes).is_ok() {
                            let attempt = seen.fetch_add(1, Ordering::AcqRel) + 1;
                            while hold_attempt == Some(attempt)
                                && !released.load(Ordering::Acquire)
                                && !stopped.load(Ordering::Acquire)
                            {
                                std::thread::sleep(Duration::from_millis(2));
                            }
                            let _ = stream.write_all(b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2))
                    }
                    Err(error) => panic!("{error}"),
                }
            }
        });
        Self {
            url,
            attempts,
            stop,
            release,
            worker: Some(worker),
        }
    }
}
impl Drop for FailingRelay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.worker.take().unwrap().join().unwrap();
    }
}
fn await_retry(endpoint: &Endpoint, failures: u32) -> Instant {
    let bound = Instant::now() + Duration::from_secs(6);
    loop {
        if let Some((count, until)) = *endpoint.retry_observation.lock().unwrap() {
            if count == failures {
                return until;
            }
            assert!(count < failures, "unexpected extra attempt: {count}");
        }
        assert!(
            Instant::now() < bound,
            "actor did not enter retry {failures}"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
}
fn attach(hub: &Arc<SharedRelayHub>, url: &str, owner: &Authority) -> ScopePort {
    let until = Instant::now() + Duration::from_secs(2);
    loop {
        match hub.attach(url, owner.clone()) {
            Ok(port) => return port,
            Err(HubError::Deferred) if Instant::now() < until => std::thread::yield_now(),
            Err(error) => panic!("attach: {error:?}"),
        }
    }
}

#[test]
fn recovery_wake_keeps_nostr_retry_across_owner_gaps_and_duplicate_hints() {
    let server = FailingRelay::start();
    let hub = SharedRelayHub::isolated().unwrap();
    let owner = Authority::adopted_until(Some(
        crate::elapsed::Deadline::after(Duration::from_secs(20)).unwrap(),
    ));
    let first = attach(&hub, &server.url, &owner);
    let endpoint = hub.endpoints.lock().unwrap()[&EndpointKey::parse(&server.url).unwrap()].clone();
    let original = await_retry(&endpoint, 1);
    assert!(
        !first.is_current(),
        "failed transport retained a positive route"
    );
    drop(first);
    let replacement = attach(&hub, &server.url, &owner);
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(
        server.attempts.load(Ordering::Acquire),
        1,
        "replacement owner discarded the original scheduled retry"
    );
    assert_eq!(
        endpoint.retry_observation.lock().unwrap().unwrap(),
        (1, original)
    );
    // An early retry still needs the shared dial capacity. A disappearing
    // scope while it waits cannot consume a second credit or reset the timer.
    let held_dials = hub
        .runtime
        .block_on(hub.dials.clone().acquire_many_owned(policy::DIALS as u32))
        .unwrap();
    hub.invalidate_network();
    assert!(!replacement.is_current());
    drop(replacement);
    let waiting = attach(&hub, &server.url, &owner);
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(server.attempts.load(Ordering::Acquire), 1);
    assert_eq!(
        endpoint.retry_observation.lock().unwrap().unwrap(),
        (1, original)
    );
    drop(waiting);
    drop(held_dials);
    let second = attach(&hub, &server.url, &owner);
    let second_until = await_retry(&endpoint, 2);
    assert!(
        Instant::now() < original,
        "recovery waited for the scheduled retry"
    );
    assert_eq!(server.attempts.load(Ordering::Acquire), 2);
    drop(second);
    for _ in 0..100 {
        hub.invalidate_network();
    }
    let third = attach(&hub, &server.url, &owner);
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(
        server.attempts.load(Ordering::Acquire),
        2,
        "duplicate hints bypassed the next backoff after an early failure"
    );
    assert_eq!(
        endpoint.retry_observation.lock().unwrap().unwrap(),
        (2, second_until)
    );
    let third_until = await_retry(&endpoint, 3);
    assert!(
        Instant::now() >= second_until,
        "normal retry ran before its original bound"
    );
    drop(third);
    hub.invalidate_network();
    let fourth = attach(&hub, &server.url, &owner);
    await_retry(&endpoint, 4);
    assert!(
        Instant::now() < third_until,
        "normal retry did not replenish the single recovery credit"
    );
    assert_eq!(server.attempts.load(Ordering::Acquire), 4);
    owner.revoke();
    hub.invalidate_network();
    assert!(matches!(
        hub.attach(&server.url, owner),
        Err(HubError::Revoked)
    ));
    drop(fourth);
    hub.revoke();
}

#[test]
fn recovery_wake_interrupted_dial_keeps_the_prior_retry_deadline() {
    interrupted_dial(true);
}

#[test]
fn recovery_wake_owner_canceled_dial_keeps_the_prior_retry_deadline() {
    interrupted_dial(false);
}

fn interrupted_dial(change_network: bool) {
    let server = FailingRelay::holding(Some(2));
    let hub = SharedRelayHub::isolated().unwrap();
    let owner = Authority::adopted_until(Some(
        crate::elapsed::Deadline::after(Duration::from_secs(10)).unwrap(),
    ));
    let first = attach(&hub, &server.url, &owner);
    let endpoint = hub.endpoints.lock().unwrap()[&EndpointKey::parse(&server.url).unwrap()].clone();
    let original = await_retry(&endpoint, 1);
    assert_eq!(server.attempts.load(Ordering::Acquire), 1);
    drop(first);
    hub.invalidate_network();
    let early = attach(&hub, &server.url, &owner);
    while server.attempts.load(Ordering::Acquire) < 2 {
        assert!(
            Instant::now() < original,
            "early dial did not reach the relay"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    // The second attempt is still in the real HTTP upgrade. Retire its path,
    // then attach a fresh scope under the original execution authority.
    if change_network {
        for _ in 0..100 {
            hub.invalidate_network();
        }
        assert!(!early.is_current());
    }
    drop(early);
    if !change_network {
        // Let while_demanded cancel the actual upgrade before a fresh scope
        // attaches. This route has no network-epoch change to hide behind.
        while endpoint.retry_observation.lock().unwrap().is_none() {
            assert!(Instant::now() < original, "canceled dial did not retire");
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    let next = attach(&hub, &server.url, &owner);
    server.release.store(true, Ordering::Release);
    std::thread::sleep(Duration::from_millis(100));
    assert!(
        Instant::now() < original,
        "fixture missed the retained retry window"
    );
    assert_eq!(
        server.attempts.load(Ordering::Acquire),
        2,
        "interrupting the early dial discarded the retained retry deadline"
    );
    assert_eq!(
        endpoint.retry_observation.lock().unwrap().unwrap(),
        (1, original)
    );
    owner.revoke();
    assert!(!next.is_current());
    hub.revoke();
}

// A permit can become ready in the same poll that retires its last owner.
// Model that exact order instead of depending on thread scheduling luck.
fn completed_wait_revalidation(stop_endpoint: bool) {
    let server = FailingRelay::holding(Some(1));
    let hub = SharedRelayHub::isolated().unwrap();
    let owner = Authority::adopted();
    let port = attach(&hub, &server.url, &owner);
    let endpoint = hub.endpoints.lock().unwrap()[&EndpointKey::parse(&server.url).unwrap()].clone();
    let until = Instant::now() + Duration::from_secs(2);
    while server.attempts.load(Ordering::Acquire) != 1 {
        assert!(Instant::now() < until, "initial held dial did not start");
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(port.is_current());
    let polled = AtomicBool::new(false);
    let completion = async {
        let permit = hub.dials.clone().acquire_owned().await.unwrap();
        if stop_endpoint {
            endpoint.stopping.store(true, Ordering::Release);
        } else {
            port.revoke();
        }
        polled.store(true, Ordering::Release);
        permit
    };
    let result = hub.runtime.block_on(while_demanded(&endpoint, completion));
    assert!(
        polled.load(Ordering::Acquire),
        "must test completion, not initial refusal"
    );
    assert!(
        result.is_none(),
        "a completed wait returned admission after its owner ended"
    );
    drop(port);
    hub.revoke();
}

#[test]
fn completed_wait_rechecks_owner_before_dial_admission() {
    completed_wait_revalidation(false);
}

#[test]
fn completed_wait_rechecks_endpoint_stop_before_dial_admission() {
    completed_wait_revalidation(true);
}
