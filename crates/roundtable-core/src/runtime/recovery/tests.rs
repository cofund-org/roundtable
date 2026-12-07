use super::*;
use crate::runtime::stages::Delivery;
use crate::runtime::{
    identity::OwnerGeneration,
    time::{ClockSource, Deadline, Moment, TimeError, UnixTime},
};
use core::{task::Poll, time::Duration};

#[derive(Debug, Eq, PartialEq)]
enum Error {
    Refused(Refusal),
    Binding,
    Retryable,
    Terminal,
}
struct Adapter {
    owner: OwnerGeneration,
    now: Moment,
    binding: bool,
    capacity: bool,
    complete: bool,
    deliver: bool,
    fail: bool,
    next: bool,
    late: Option<Moment>,
    dispatches: usize,
    receipts: usize,
    stops: usize,
    stopped_polls: usize,
    delivery_next: Option<Box<u8>>,
    delivery_late: Option<Moment>,
    delivery_calls: usize,
}
impl Host for Adapter {
    type Work = Box<u8>;
    type Task = Box<u8>;
    type Output = Box<u8>;
    type Value = Box<u8>;
    type Error = Error;
    fn current(&mut self) -> Result<Current, Error> {
        if !self.binding {
            return Err(Error::Binding);
        }
        Ok(Current {
            owner: self.owner,
            now: self.now,
        })
    }
    fn refusal(reason: Refusal) -> Error {
        Error::Refused(reason)
    }
    fn terminal(error: Error) -> Error {
        match error {
            Error::Retryable => Error::Terminal,
            error => error,
        }
    }
    fn stop(&mut self) {
        self.stops += 1;
    }
    fn dispatch(&mut self, work: Box<u8>) -> Result<Dispatch<Box<u8>, Box<u8>>, Error> {
        if !self.capacity {
            return Ok(Dispatch::Pending(work));
        }
        self.dispatches += 1;
        Ok(Dispatch::Started(work))
    }
    fn poll_task(
        &mut self,
        task: &mut Box<u8>,
        stopped: bool,
    ) -> Poll<Result<Next<Box<u8>, Box<u8>>, Error>> {
        self.stopped_polls += usize::from(stopped);
        if !self.complete {
            return Poll::Pending;
        }
        self.receipts += 1;
        if let Some(now) = self.late.take() {
            self.now = now;
        }
        if self.fail {
            return Poll::Ready(Err(Error::Retryable));
        }
        let exact = core::mem::replace(task, Box::new(0));
        Poll::Ready(Ok(if self.next {
            Next::Work(exact)
        } else {
            Next::Output(exact)
        }))
    }
    fn can_deliver(&mut self, _: &Box<u8>) -> Poll<Result<(), Error>> {
        if self.deliver {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
    fn finish(output: Box<u8>) -> Box<u8> {
        output
    }
    fn delivery(&mut self, output: &Box<u8>) -> Poll<Result<Delivery<Box<u8>>, Error>> {
        self.delivery_calls += 1;
        if let Some(work) = self.delivery_next.take() {
            if let Some(now) = self.delivery_late.take() {
                self.now = now;
            }
            return Poll::Ready(Ok(Delivery::Continue(work)));
        }
        self.can_deliver(output)
            .map(|result| result.map(|()| Delivery::Ready))
    }
}
type TestRecovery = Recovery<Box<u8>, Box<u8>, Box<u8>, Error>;
fn fixture() -> (ClockSource, Adapter, TestRecovery) {
    let mut clock = ClockSource::new([1; 16]).unwrap();
    let now = clock
        .sample(UnixTime::from_seconds(10), Duration::ZERO)
        .unwrap()
        .monotonic;
    let owner = OwnerGeneration::from_fresh_id([2; 32]).unwrap();
    let controller = Recovery::new(
        owner,
        Deadline::after(now, Duration::from_secs(3)).unwrap(),
        Box::new(42),
    );
    (
        clock,
        Adapter {
            owner,
            now,
            binding: true,
            capacity: true,
            complete: false,
            deliver: true,
            fail: false,
            next: false,
            late: None,
            dispatches: 0,
            receipts: 0,
            stops: 0,
            stopped_polls: 0,
            delivery_next: None,
            delivery_late: None,
            delivery_calls: 0,
        },
        controller,
    )
}
#[test]
fn capacity_and_delivery_waits_preserve_exact_owned_work_without_reinvocation() {
    let (_, mut host, mut job) = fixture();
    let pointer = &**job.queued().unwrap() as *const u8;
    host.capacity = false;
    for _ in 0..100 {
        assert!(job.poll(&mut host).is_pending());
        assert_eq!(&**job.queued().unwrap() as *const u8, pointer);
    }
    assert_eq!(host.dispatches, 0);
    host.capacity = true;
    assert!(job.poll(&mut host).is_pending());
    for _ in 0..100 {
        assert!(job.poll(&mut host).is_pending());
    }
    host.complete = true;
    assert!(job.poll(&mut host).is_pending());
    host.deliver = false;
    for _ in 0..100 {
        assert!(job.poll(&mut host).is_pending());
    }
    host.deliver = true;
    let Poll::Ready(Ok(output)) = job.poll(&mut host) else {
        panic!("not delivered")
    };
    assert_eq!(&*output as *const u8, pointer);
    assert_eq!((host.dispatches, host.receipts), (1, 1));
    assert_eq!(
        job.poll(&mut host),
        Poll::Ready(Err(Error::Refused(Refusal::Consumed)))
    );
}
#[test]
fn queued_owner_clock_deadline_and_binding_refusals_are_irreversible() {
    for mode in 0..4 {
        let (mut clock, mut host, mut job) = fixture();
        match mode {
            0 => host.owner = OwnerGeneration::from_fresh_id([3; 32]).unwrap(),
            1 => {
                host.now = clock
                    .sample(UnixTime::from_seconds(13), Duration::from_secs(3))
                    .unwrap()
                    .monotonic
            }
            2 => {
                clock.invalidate().unwrap();
                host.now = clock
                    .sample(UnixTime::from_seconds(10), Duration::ZERO)
                    .unwrap()
                    .monotonic;
            }
            _ => host.binding = false,
        }
        assert!(matches!(job.poll(&mut host), Poll::Ready(Err(_))));
        assert_eq!((host.dispatches, host.stops), (0, 1));
        host.binding = true;
        assert_eq!(
            job.poll(&mut host),
            Poll::Ready(Err(Error::Refused(Refusal::Consumed)))
        );
    }
}
#[test]
fn revoked_running_task_drains_receipt_but_cannot_dispatch_its_next_work() {
    let (_, mut host, mut job) = fixture();
    assert!(job.poll(&mut host).is_pending());
    host.binding = false;
    for _ in 0..100 {
        assert!(job.poll(&mut host).is_pending());
    }
    assert_eq!(host.stops, 1);
    assert_eq!(job.stage(), Stage::Running);
    host.binding = true;
    host.complete = true;
    host.next = true;
    assert_eq!(job.poll(&mut host), Poll::Ready(Err(Error::Binding)));
    assert_eq!(
        (host.dispatches, host.receipts, host.stopped_polls),
        (1, 1, 101)
    );
    assert_eq!(job.stage(), Stage::Done);
}
#[test]
fn completion_time_is_checked_before_next_dispatch_or_result_delivery() {
    for next in [false, true] {
        let (mut clock, mut host, mut job) = fixture();
        assert!(job.poll(&mut host).is_pending());
        host.late = Some(
            clock
                .sample(UnixTime::from_seconds(13), Duration::from_secs(3))
                .unwrap()
                .monotonic,
        );
        host.complete = true;
        host.next = next;
        assert_eq!(
            job.poll(&mut host),
            Poll::Ready(Err(Error::Refused(Refusal::Time(TimeError::Expired))))
        );
        assert_eq!((host.dispatches, host.receipts, host.stops), (1, 1, 1));
    }
}
#[test]
fn busy_delivery_does_not_renew_its_original_deadline() {
    let (mut clock, mut host, mut job) = fixture();
    assert!(job.poll(&mut host).is_pending());
    host.complete = true;
    assert!(job.poll(&mut host).is_pending());
    host.deliver = false;
    assert!(job.poll(&mut host).is_pending());
    host.now = clock
        .sample(UnixTime::from_seconds(13), Duration::from_secs(3))
        .unwrap()
        .monotonic;
    assert_eq!(
        job.poll(&mut host),
        Poll::Ready(Err(Error::Refused(Refusal::Time(TimeError::Expired))))
    );
    assert_eq!(host.receipts, 1);
}
#[test]
fn consumed_adapter_failure_cannot_become_a_retryable_stage() {
    let (_, mut host, mut job) = fixture();
    assert!(job.poll(&mut host).is_pending());
    host.complete = true;
    host.fail = true;
    host.delivery_next = Some(Box::new(99));
    assert_eq!(job.poll(&mut host), Poll::Ready(Err(Error::Terminal)));
    host.fail = false;
    assert_eq!(
        job.poll(&mut host),
        Poll::Ready(Err(Error::Refused(Refusal::Consumed)))
    );
    assert_eq!((host.dispatches, host.receipts), (1, 1));
    assert_eq!(host.delivery_calls, 0, "errors never offer a continuation");
}

#[test]
fn successful_delivery_continuation_moves_exact_new_work_and_discards_old_output() {
    let (_, mut host, mut job) = fixture();
    host.complete = true;
    assert!(job.poll(&mut host).is_pending());
    assert!(job.poll(&mut host).is_pending());
    let next = Box::new(99);
    let pointer = &*next as *const u8;
    host.delivery_next = Some(next);
    assert!(job.poll(&mut host).is_pending());
    assert_eq!(job.stage(), Stage::Queued);
    assert_eq!(&**job.queued().unwrap() as *const u8, pointer);
    assert_eq!(
        host.dispatches, 1,
        "continuation dispatch requires another bounded poll"
    );
    assert!(job.poll(&mut host).is_pending());
    assert!(job.poll(&mut host).is_pending());
    let Poll::Ready(Ok(output)) = job.poll(&mut host) else {
        panic!("not delivered")
    };
    assert_eq!(*output, 99, "old result must never escape");
    assert_eq!(&*output as *const u8, pointer);
    assert_eq!((host.dispatches, host.receipts), (2, 2));
    assert_eq!(
        job.poll(&mut host),
        Poll::Ready(Err(Error::Refused(Refusal::Consumed)))
    );
}

#[test]
fn delivery_continuation_rechecks_original_owner_clock_binding_and_deadline() {
    for mode in 0..5 {
        let (mut clock, mut host, mut job) = fixture();
        host.complete = true;
        assert!(job.poll(&mut host).is_pending());
        assert!(job.poll(&mut host).is_pending());
        host.delivery_next = Some(Box::new(99));
        if mode == 0 {
            host.delivery_late = Some(
                clock
                    .sample(UnixTime::from_seconds(13), Duration::from_secs(3))
                    .unwrap()
                    .monotonic,
            );
        } else {
            assert!(job.poll(&mut host).is_pending());
            match mode {
                1 => host.owner = OwnerGeneration::from_fresh_id([3; 32]).unwrap(),
                2 => host.binding = false,
                3 => {
                    host.now = clock
                        .sample(UnixTime::from_seconds(13), Duration::from_secs(3))
                        .unwrap()
                        .monotonic;
                }
                4 => {
                    clock.invalidate().unwrap();
                    host.now = clock
                        .sample(UnixTime::from_seconds(10), Duration::ZERO)
                        .unwrap()
                        .monotonic;
                }
                _ => unreachable!(),
            }
        }
        assert!(matches!(job.poll(&mut host), Poll::Ready(Err(_))));
        assert_eq!((host.dispatches, host.receipts, host.stops), (1, 1, 1));
        assert_eq!(job.stage(), Stage::Done);
    }
}

#[test]
fn a_drained_child_error_does_not_replace_the_original_stop_cause() {
    let (_, mut host, mut job) = fixture();
    assert!(job.poll(&mut host).is_pending());
    host.binding = false;
    assert!(job.poll(&mut host).is_pending());
    host.binding = true;
    host.complete = true;
    host.fail = true;
    assert_eq!(job.poll(&mut host), Poll::Ready(Err(Error::Binding)));
    assert_eq!((host.receipts, host.stops), (1, 1));
    assert_eq!(job.stage(), Stage::Done);
}
#[test]
fn positive_completion_advances_one_owned_stage_per_poll() {
    let (_, mut host, mut job) = fixture();
    host.complete = true;
    host.next = true;
    assert!(job.poll(&mut host).is_pending());
    assert!(job.poll(&mut host).is_pending());
    assert_eq!(job.stage(), Stage::Queued);
    assert_eq!((host.dispatches, host.receipts), (1, 1));
    host.next = false;
    assert!(job.poll(&mut host).is_pending());
    assert!(job.poll(&mut host).is_pending());
    assert_eq!(job.poll(&mut host), Poll::Ready(Ok(Box::new(42))));
    assert_eq!((host.dispatches, host.receipts), (2, 2));
}

#[test]
fn absent_deadline_does_not_remove_original_owner_or_binding_checks() {
    for changed_owner in [false, true] {
        let (mut clock, mut host, _) = fixture();
        let mut job = Recovery::without_deadline(host.owner, Box::new(42));
        assert!(job.poll(&mut host).is_pending());
        host.now = clock
            .sample(UnixTime::from_seconds(100), Duration::from_secs(100))
            .unwrap()
            .monotonic;
        // No deadline was requested; a later time alone does not cancel it.
        assert!(job.poll(&mut host).is_pending());
        if changed_owner {
            host.owner = OwnerGeneration::from_fresh_id([3; 32]).unwrap();
        } else {
            host.binding = false;
        }
        assert!(job.poll(&mut host).is_pending());
        host.complete = true;
        assert!(matches!(job.poll(&mut host), Poll::Ready(Err(_))));
        assert_eq!((host.dispatches, host.receipts), (1, 1));
        assert_eq!(host.stops, 1);
        assert_eq!(job.stage(), Stage::Done);
    }
}
