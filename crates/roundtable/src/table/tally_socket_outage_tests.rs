//! Physical required-relay loss, with the healthy path as a paired control.
//! This is the native Nostr checkpoint barrier, not a full application/WSS test.
use super::*;
use crate::socket::hub::{link::SharedLink, SharedRelayHub};

fn recovered_then_disconnect<L: RelayLink>(
    fixture: &Fixture,
    links: Vec<L>,
    owner: Authority,
    lost: &mut Relay,
    outage: bool,
) {
    let root = Root::new();
    let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    let mut writer = Writer::new([90; 32], owner.clone()).unwrap();
    let mut entropy = Random(40);
    let mut exchange = writer
        .begin(
            fixture.config(Mode::ExistingResources),
            &ledger,
            links,
            &mut entropy,
        )
        .unwrap();
    let original_deadline = exchange.expires;
    let original_attempt = exchange.attempt();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        match exchange
            .step(&mut ledger, &fixture.publisher, now, &mut entropy)
            .unwrap()
        {
            Progress::Recovered => break,
            Progress::Waiting => {}
            Progress::Confirmed => panic!("recovery alone cannot confirm a new checkpoint"),
        }
        assert!(Instant::now() < until, "healthy recovery timed out");
        std::thread::sleep(Duration::from_millis(5));
    }
    let old_remote = lost.state.lock().unwrap().clone().unwrap();
    if outage {
        // Close the actual server socket after both required routes supplied
        // history, before the new checkpoint can be acknowledged/read back.
        // Keep the owner, policy, original deadline and other relay unchanged.
        lost.shutdown();
    }
    let mut state = successor(&fixture.state, 1);
    state.runtime = exchange.runtime();
    state.attempt = original_attempt;
    let publication = exchange.publish(&mut ledger, fixture.original(&state, 20));
    let mut confirmed = false;
    let mut refusal = publication.err();
    while refusal.is_none() && !confirmed {
        match exchange.step(&mut ledger, &fixture.publisher, now, &mut entropy) {
            Ok(Progress::Confirmed) => confirmed = true,
            Ok(_) => {}
            Err(error) => refusal = Some(error),
        }
        assert_eq!(exchange.expires, original_deadline);
        assert_eq!(exchange.attempt(), original_attempt);
        assert!(
            Instant::now() < until,
            "disconnected route must refuse within the original operation"
        );
        if refusal.is_none() && !confirmed {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    assert!(owner.is_current(), "test did not simulate owner closure");
    assert_eq!(confirmed, !outage);
    if outage {
        assert!(refusal.is_some());
        assert_eq!(lost.state.lock().unwrap().as_ref(), Some(&old_remote));
        assert!(
            exchange.finish(&mut ledger).is_err(),
            "an old recovery cannot replace fresh confirmation"
        );
        assert!(ledger
            .tally_checkpoint_slot(fixture.scope())
            .unwrap()
            .confirmed
            .is_none());
    } else {
        let confirmation = exchange.finish(&mut ledger).unwrap();
        assert_eq!(confirmation.check(&ledger).unwrap().sequence, 2);
    }
    owner.revoke();
}

#[test]
fn tally_actual_socket_required_relay_loss_refuses_fresh_confirmation() {
    {
        for outage in [false, true] {
            let mut relays = [Relay::start(false), Relay::start(false)];
            relays.sort_by(|a, b| a.url.cmp(&b.url));
            let mut fixture = Fixture::new();
            fixture.policy.relays = relays.iter().map(|relay| relay.url.clone()).collect();
            fixture.state.policy = fixture.policy.id().unwrap();
            for relay in &relays {
                *relay.state.lock().unwrap() = Some(
                    serde_json::from_slice(fixture.original(&fixture.state, 10).event()).unwrap(),
                );
            }
            let policy = fixture.policy.id().unwrap();
            let owner = Authority::adopted();

            let hub = SharedRelayHub::isolated().unwrap();
            let links = relays
                .iter()
                .map(|relay| SharedLink::from_port(hub.attach(&relay.url, owner.clone()).unwrap()))
                .collect::<Vec<_>>();
            let until = Instant::now() + Duration::from_secs(5);
            while !links
                .iter()
                .all(|link| link.observation_authority().is_some())
            {
                assert!(Instant::now() < until);
                std::thread::sleep(Duration::from_millis(5));
            }
            recovered_then_disconnect(
                &fixture,
                links
                    .into_iter()
                    .map(crate::table::runtime::RuntimeLink::new)
                    .collect(),
                owner,
                &mut relays[1],
                outage,
            );
            hub.revoke();

            assert_eq!(
                fixture.policy.id().unwrap(),
                policy,
                "outage cannot rewrite the required relay set"
            );
        }
    }
}

/// The same relay loss after every relay has returned the reservation. The
/// attempt reads nothing more from a relay, so the loss ends nothing; the
/// host's network signal and the owner still do. Uses the shared hub, which is
/// the only transport the application attaches.
#[test]
fn tally_actual_socket_loss_after_the_barrier_keeps_a_confirmed_signing_attempt() {
    for end in ["network", "execution", "stop", "owner"] {
        let mut relays = [Relay::start(false), Relay::start(false)];
        relays.sort_by(|a, b| a.url.cmp(&b.url));
        let mut fixture = Fixture::new();
        fixture.policy.relays = relays.iter().map(|relay| relay.url.clone()).collect();
        fixture.state.policy = fixture.policy.id().unwrap();
        for relay in &relays {
            *relay.state.lock().unwrap() =
                Some(serde_json::from_slice(fixture.original(&fixture.state, 10).event()).unwrap());
        }
        // The writer's owner and the execution the host attached to the
        // connections are separate here, so each is shown to end the attempt.
        let owner = Authority::adopted();
        let execution = Authority::adopted();
        let hub = SharedRelayHub::isolated().unwrap();
        let links = relays
            .iter()
            .map(|relay| SharedLink::from_port(hub.attach(&relay.url, execution.clone()).unwrap()))
            .collect::<Vec<_>>();
        let until = Instant::now() + Duration::from_secs(10);
        while !links
            .iter()
            .all(|link| link.observation_authority().is_some())
        {
            assert!(Instant::now() < until);
            std::thread::sleep(Duration::from_millis(5));
        }
        let root = Root::new();
        let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
        let mut writer = Writer::new([90; 32], owner.clone()).unwrap();
        let mut entropy = Random(40);
        let mut exchange = writer
            .begin(
                fixture.config(Mode::ExistingResources),
                &ledger,
                links
                    .into_iter()
                    .map(crate::table::runtime::RuntimeLink::new)
                    .collect(),
                &mut entropy,
            )
            .unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        for target in [Progress::Recovered, Progress::Confirmed] {
            if target == Progress::Confirmed {
                let mut state = successor(&fixture.state, 1);
                state.runtime = exchange.runtime();
                state.attempt = exchange.attempt();
                exchange
                    .publish(&mut ledger, fixture.original(&state, 20))
                    .unwrap();
            }
            while exchange
                .step(&mut ledger, &fixture.publisher, now, &mut entropy)
                .unwrap()
                != target
            {
                assert!(Instant::now() < until, "healthy exchange timed out");
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        let original_deadline = exchange.expires;
        let confirmation = exchange.finish(&mut ledger).unwrap();
        assert_eq!(confirmation.check(&ledger).unwrap().sequence, 2);

        // Close the actual server socket and wait until the hub has seen it.
        relays[1].shutdown();
        while confirmation.exchange.routes[1].authority.is_current() {
            assert!(Instant::now() < until, "the hub did not notice the loss");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(confirmation.exchange.routes[0].authority.is_current());
        assert!(owner.is_current(), "test did not simulate owner closure");
        assert_eq!(confirmation.check(&ledger).unwrap().sequence, 2);
        assert!(confirmation.locally_live());
        assert_eq!(confirmation.with_private_entry(|| 7), Some(7));
        assert_eq!(confirmation.exchange.expires, original_deadline);

        match end {
            "network" => hub.invalidate_network(),
            "execution" => execution.revoke(),
            "stop" => hub.revoke(),
            _ => owner.revoke(),
        }
        if end != "owner" {
            assert!(owner.is_current());
        }
        assert_eq!(confirmation.check(&ledger), Err(Error::Closed), "{end}");
        assert!(!confirmation.locally_live(), "{end}");
        assert_eq!(confirmation.with_private_entry(|| 7), None, "{end}");
        owner.revoke();
        hub.revoke();
    }
}
