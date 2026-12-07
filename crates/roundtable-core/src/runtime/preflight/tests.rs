use super::*;
use crate::runtime::time::{ClockSource, Moment, UnixTime};
fn sample(clock: &mut ClockSource, ms: u64) -> Moment {
    clock
        .sample(UnixTime::from_seconds(1), Duration::from_millis(ms))
        .unwrap()
        .monotonic
}
fn current(clock: &mut ClockSource, ms: u64) -> Current {
    Current {
        owner: OwnerGeneration::from_fresh_id([2; 32]).unwrap(),
        now: sample(clock, ms),
    }
}
fn fixture() -> (ClockSource, Preflight) {
    let mut clock = ClockSource::new([1; 16]).unwrap();
    let start = current(&mut clock, 0);
    let preflight = Preflight::new(
        start.owner,
        Deadline::after(start.now, Duration::from_secs(120)).unwrap(),
        Deadline::after(start.now, Duration::from_secs(10)).unwrap(),
    );
    (clock, preflight)
}
#[test]
fn pending_polls_and_backoff_keep_one_original_attempt_and_deadline() {
    let (mut clock, mut preflight) = fixture();
    assert_eq!(preflight.poll(current(&mut clock, 0)), Poll::Ready(Ok(1)));
    for _ in 0..100 {
        assert_eq!(preflight.poll(current(&mut clock, 0)), Poll::Pending);
    }
    assert!(preflight.observe(Some(current(&mut clock, 0)), true));
    for _ in 0..100 {
        assert_eq!(preflight.poll(current(&mut clock, 19)), Poll::Pending);
    }
    assert_eq!(preflight.poll(current(&mut clock, 20)), Poll::Ready(Ok(2)));
    assert!(preflight.observe(Some(current(&mut clock, 20)), true));
    assert_eq!(preflight.poll(current(&mut clock, 59)), Poll::Pending);
    assert_eq!(preflight.poll(current(&mut clock, 60)), Poll::Ready(Ok(3)));
    assert!(preflight.observe(Some(current(&mut clock, 9999)), true));
    assert_eq!(
        preflight.poll(current(&mut clock, 10000)),
        Poll::Ready(Err(Refusal::Time(TimeError::Expired)))
    );
    assert!(!preflight.observe(Some(current(&mut clock, 10000)), true));
}
#[test]
fn no_observation_or_failed_authority_can_create_a_retry() {
    for mode in 0..4 {
        let (mut clock, mut preflight) = fixture();
        if mode != 0 {
            assert_eq!(preflight.poll(current(&mut clock, 0)), Poll::Ready(Ok(1)));
        }
        let mut now = current(&mut clock, 1);
        if mode == 1 {
            now.owner = OwnerGeneration::from_fresh_id([3; 32]).unwrap();
        }
        assert!(!preflight.observe(if mode == 2 { None } else { Some(now) }, mode != 3));
        assert_eq!(
            preflight.poll(current(&mut clock, 2)),
            Poll::Ready(Err(Refusal::Consumed))
        );
    }
}
#[test]
fn original_work_bound_and_clock_cannot_be_replaced_or_extended() {
    for mode in 0..4 {
        let (mut clock, mut preflight) = fixture();
        assert_eq!(preflight.poll(current(&mut clock, 0)), Poll::Ready(Ok(1)));
        assert!(preflight.observe(Some(current(&mut clock, 0)), true));
        let now = match mode {
            0 => {
                clock.invalidate().unwrap();
                current(&mut clock, 20)
            }
            1 => {
                let mut other = ClockSource::new([9; 16]).unwrap();
                current(&mut other, 20)
            }
            2 => current(&mut clock, 120000),
            _ => {
                let mut now = current(&mut clock, 20);
                now.owner = OwnerGeneration::from_fresh_id([8; 32]).unwrap();
                now
            }
        };
        assert!(matches!(preflight.poll(now), Poll::Ready(Err(_))));
        assert!(!preflight.observe(Some(current(&mut clock, 120001)), true));
    }
}
#[test]
fn first_attempt_work_bound_is_distinct_from_retry_window_and_observation_is_single_use() {
    let (mut clock, mut preflight) = fixture();
    assert_eq!(
        preflight.poll(current(&mut clock, 10000)),
        Poll::Ready(Ok(1))
    );
    assert!(!preflight.observe(Some(current(&mut clock, 10001)), true));
    let (mut clock, mut preflight) = fixture();
    assert_eq!(preflight.poll(current(&mut clock, 0)), Poll::Ready(Ok(1)));
    assert!(preflight.observe(Some(current(&mut clock, 0)), true));
    assert!(!preflight.observe(Some(current(&mut clock, 1)), true));
    assert_eq!(
        preflight.poll(current(&mut clock, 20)),
        Poll::Ready(Err(Refusal::Consumed))
    );
}
