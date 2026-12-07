use super::*;
use crate::runtime::time::{ClockSource, UnixTime};

fn tick(clock: &mut ClockSource, ms: u64) -> Moment {
    clock
        .sample(
            UnixTime::from_seconds(1_700_000_000),
            Duration::from_millis(ms),
        )
        .unwrap()
        .monotonic
}
fn hash(height: u32) -> BlockHash {
    if height == 0 {
        bitcoin::blockdata::constants::genesis_block(Network::Regtest.bitcoin()).block_hash()
    } else {
        use bitcoin::hashes::sha256;
        BlockHash::from_byte_array(sha256::Hash::hash(&height.to_be_bytes()).to_byte_array())
    }
}
fn tip(height: u32) -> Reply {
    Reply::Tip(Tip {
        height,
        hash: hash(height),
    })
}
fn acquire(start: Moment, creations: &[u32]) -> Acquisition {
    Acquisition::new(
        &Network::Regtest.negotiation_chain(),
        Network::Regtest,
        creations,
        start,
        Deadline::after(start, Duration::from_secs(10)).unwrap(),
    )
    .unwrap()
}
fn respond(a: &mut Acquisition, request: &Request, now: Moment) {
    let reply = match request.query() {
        Query::Tip => tip(100),
        Query::Headers(heights) => Reply::Headers(heights.iter().map(|h| hash(*h)).collect()),
    };
    a.accept(request.id(), reply, now, Network::Regtest)
        .unwrap();
}

#[test]
fn tally_chain_shared_yields_between_three_bounded_reads_and_preserves_original_freshness() {
    let mut clock = ClockSource::new([1; 16]).unwrap();
    let start = tick(&mut clock, 0);
    let mut a = acquire(start, &[90, 90, 101]);
    let first = a.take_request(start, Network::Regtest).unwrap().unwrap();
    assert_eq!(first.query(), &Query::Tip);
    assert!(a
        .take_request(tick(&mut clock, 500), Network::Regtest)
        .unwrap()
        .is_none());
    respond(&mut a, &first, tick(&mut clock, 1000));
    let second = a
        .take_request(tick(&mut clock, 1100), Network::Regtest)
        .unwrap()
        .unwrap();
    assert_eq!(second.query(), &Query::Headers(vec![0, 90, 100]));
    respond(&mut a, &second, tick(&mut clock, 2000));
    let last = a
        .take_request(tick(&mut clock, 2100), Network::Regtest)
        .unwrap()
        .unwrap();
    assert_ne!(first.id(), last.id());
    respond(&mut a, &last, tick(&mut clock, 2500));
    let view = a.finish(tick(&mut clock, 2501), Network::Regtest).unwrap();
    assert!(view.covers(&[90], tick(&mut clock, 2999)));
    assert!(!view.covers(&[101], tick(&mut clock, 2999)));
    assert_eq!(view.clone().tip(tick(&mut clock, 3000)), Err(Error::Stale));
}

#[test]
fn tally_chain_shared_freshness_reserve_keeps_original_deadline_and_epoch() {
    let mut clock = ClockSource::new([9; 16]).unwrap();
    let start = tick(&mut clock, 0);
    let mut acquisition = acquire(start, &[90]);
    while let Some(request) = acquisition.take_request(start, Network::Regtest).unwrap() {
        respond(&mut acquisition, &request, start);
    }
    let view = acquisition.finish(start, Network::Regtest).unwrap();
    assert!(!view.has_freshness_budget(start, Duration::MAX));
    assert!(view.has_freshness_budget(tick(&mut clock, 2899), PRIVATE_PREPARATION_RESERVE));
    assert!(!view.has_freshness_budget(tick(&mut clock, 2900), PRIVATE_PREPARATION_RESERVE));
    let near_end = tick(&mut clock, 2999);
    assert!(view.tip(near_end).is_ok());
    assert!(!view
        .clone()
        .has_freshness_budget(near_end, PRIVATE_PREPARATION_RESERVE));
    assert!(view.has_freshness_budget(near_end, Duration::ZERO));
    let expired = tick(&mut clock, 3000);
    assert!(!view.has_freshness_budget(expired, Duration::ZERO));
    assert_eq!(view.tip(expired), Err(Error::Stale));

    let mut foreign = ClockSource::new([10; 16]).unwrap();
    assert!(!view.has_freshness_budget(tick(&mut foreign, 0), Duration::ZERO));
    clock.invalidate().unwrap();
    assert!(!view.has_freshness_budget(tick(&mut clock, 0), Duration::ZERO));
}

#[test]
fn tally_chain_shared_rejects_foreign_or_duplicate_phase_replies_without_restart() {
    let mut clock = ClockSource::new([2; 16]).unwrap();
    let now = tick(&mut clock, 0);
    let mut a = acquire(now, &[]);
    let mut b = acquire(now, &[]);
    let ra = a.take_request(now, Network::Regtest).unwrap().unwrap();
    let rb = b.take_request(now, Network::Regtest).unwrap().unwrap();
    assert_ne!(ra.id(), rb.id());
    assert_eq!(
        a.accept(rb.id(), tip(100), now, Network::Regtest),
        Err(Error::Binding)
    );
    assert_eq!(
        a.accept(ra.id(), tip(100), now, Network::Regtest),
        Err(Error::Binding)
    );
    respond(&mut b, &rb, now);
    let _next = b.take_request(now, Network::Regtest).unwrap().unwrap();
    assert_eq!(
        b.accept(rb.id(), tip(100), now, Network::Regtest),
        Err(Error::Binding)
    );
    assert!(b.finish(now, Network::Regtest).is_err());
}

#[test]
fn tally_chain_shared_checks_deadlines_continuity_owner_cancel_and_network_after_wait() {
    for mode in 0..5 {
        let mut clock = ClockSource::new([3; 16]).unwrap();
        let start = tick(&mut clock, 0);
        let until = Deadline::after(
            start,
            Duration::from_millis(if mode == 4 { 500 } else { 10_000 }),
        )
        .unwrap();
        let mut a = Acquisition::new(
            &Network::Regtest.negotiation_chain(),
            Network::Regtest,
            &[],
            start,
            until,
        )
        .unwrap();
        let request = a.take_request(start, Network::Regtest).unwrap().unwrap();
        if mode == 1 {
            clock.invalidate().unwrap();
        }
        if mode == 2 {
            a.cancel();
        }
        let now = tick(&mut clock, if mode == 0 { 3000 } else { 500 });
        let network = if mode == 3 {
            Network::Signet
        } else {
            Network::Regtest
        };
        assert_eq!(
            a.accept(request.id(), tip(100), now, network),
            Err(if mode == 3 {
                Error::WrongNetwork
            } else {
                Error::Stale
            })
        );
        assert!(a.take_request(now, Network::Regtest).is_err());
    }
}

#[test]
fn tally_chain_shared_refuses_malformed_batches_and_incoherent_final_tip() {
    for mode in 0..6 {
        let mut clock = ClockSource::new([4; 16]).unwrap();
        let now = tick(&mut clock, 0);
        let mut a = acquire(now, &[90]);
        let first = a.take_request(now, Network::Regtest).unwrap().unwrap();
        respond(&mut a, &first, now);
        let headers = a.take_request(now, Network::Regtest).unwrap().unwrap();
        let mut hashes = vec![hash(0), hash(90), hash(100)];
        match mode {
            0 => {
                hashes.pop();
            }
            1 => hashes.push(hash(99)),
            2 => hashes[1] = BlockHash::all_zeros(),
            3 => hashes[0] = hash(1),
            4 => hashes[2] = hash(99),
            _ => {}
        }
        let result = a.accept(headers.id(), Reply::Headers(hashes), now, Network::Regtest);
        if mode < 3 {
            assert_eq!(result, Err(Error::Binding));
            continue;
        }
        result.unwrap();
        let last = a.take_request(now, Network::Regtest).unwrap().unwrap();
        let final_tip = if mode == 5 { tip(101) } else { tip(100) };
        assert_eq!(
            a.accept(last.id(), final_tip, now, Network::Regtest),
            Err(if mode == 3 {
                Error::WrongNetwork
            } else {
                Error::Changed
            })
        );
    }
}

#[test]
fn tally_chain_shared_bounds_work_before_issuing_requests_and_has_no_partial_view() {
    let mut clock = ClockSource::new([5; 16]).unwrap();
    let now = tick(&mut clock, 0);
    let end = Deadline::after(now, MAX_AGE).unwrap();
    assert!(matches!(
        Acquisition::new(
            &Network::Regtest.negotiation_chain(),
            Network::Regtest,
            &[1; MAX_CREATIONS + 1],
            now,
            end
        ),
        Err(Error::Bounds)
    ));
    let a = acquire(now, &[]);
    assert_eq!(
        a.finish(now, Network::Regtest).unwrap_err(),
        Error::Unavailable
    );
    let mut a = acquire(now, &[]);
    let first = a.take_request(now, Network::Regtest).unwrap().unwrap();
    assert_eq!(
        a.accept(first.id(), Reply::Headers(vec![]), now, Network::Regtest),
        Err(Error::Binding)
    );
}

#[test]
fn tally_chain_shared_maximum_creation_set_uses_bounded_distinct_header_batches() {
    let mut clock = ClockSource::new([6; 16]).unwrap();
    let now = tick(&mut clock, 0);
    let creations = (1..=MAX_CREATIONS as u32).collect::<Vec<_>>();
    let mut a = acquire(now, &creations);
    let mut ids = Vec::new();
    let mut queried = Vec::new();
    let mut sizes = Vec::new();
    for _ in 0..MAX_REQUESTS {
        let request = a.take_request(now, Network::Regtest).unwrap().unwrap();
        assert!(!ids.contains(request.id()));
        ids.push(request.id().clone());
        let reply = match request.query() {
            Query::Tip => tip(200),
            Query::Headers(heights) => {
                assert!(heights.len() <= MAX_HEADERS_PER_REQUEST);
                sizes.push(heights.len());
                queried.extend(heights.iter().copied());
                Reply::Headers(heights.iter().map(|h| hash(*h)).collect())
            }
        };
        a.accept(request.id(), reply, now, Network::Regtest)
            .unwrap();
    }
    assert_eq!(sizes, vec![64, 64, 26]);
    assert_eq!(
        queried,
        std::iter::once(0)
            .chain(creations.iter().copied())
            .chain(std::iter::once(200))
            .collect::<Vec<_>>()
    );
    assert!(a.take_request(now, Network::Regtest).unwrap().is_none());
    assert!(a
        .finish(now, Network::Regtest)
        .unwrap()
        .covers(&creations, now));
}

#[test]
fn tally_chain_shared_a_prior_header_batch_cannot_complete_the_next_batch() {
    let mut clock = ClockSource::new([7; 16]).unwrap();
    let now = tick(&mut clock, 0);
    let mut a = acquire(now, &(1..=130).collect::<Vec<_>>());
    let tip_request = a.take_request(now, Network::Regtest).unwrap().unwrap();
    a.accept(tip_request.id(), tip(200), now, Network::Regtest)
        .unwrap();
    let first = a.take_request(now, Network::Regtest).unwrap().unwrap();
    respond(&mut a, &first, now);
    let second = a.take_request(now, Network::Regtest).unwrap().unwrap();
    assert_ne!(first.id(), second.id());
    let Query::Headers(heights) = second.query() else {
        panic!("expected second header batch");
    };
    assert_eq!(
        a.accept(
            first.id(),
            Reply::Headers(heights.iter().map(|h| hash(*h)).collect()),
            now,
            Network::Regtest
        ),
        Err(Error::Binding)
    );
    assert!(a.finish(now, Network::Regtest).is_err());
}
