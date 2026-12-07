//! Retained scheduling for retries before a command has begun. This is not an
//! execution permit: the host still owns the fresh reservation and must prove
//! NotStarted from an authenticated record before requesting a retry.
use super::{
    identity::OwnerGeneration,
    stages::{Current, Refusal},
    time::{Deadline, TimeError},
};
use core::{task::Poll, time::Duration};

enum State {
    Ready,
    Running,
    Waiting(Deadline),
    Done,
}
pub struct Preflight {
    owner: OwnerGeneration,
    work: Deadline,
    retry: Deadline,
    attempts: u32,
    state: State,
}
impl Preflight {
    pub fn new(owner: OwnerGeneration, work: Deadline, retry: Deadline) -> Self {
        Self {
            owner,
            work,
            retry,
            attempts: 0,
            state: State::Ready,
        }
    }
    fn check(&self, current: &Current, retry: bool) -> Result<(), Refusal> {
        if current.owner != self.owner {
            return Err(Refusal::Owner);
        }
        self.work.check(current.now).map_err(Refusal::Time)?;
        if retry {
            self.retry.check(current.now).map_err(Refusal::Time)?;
        }
        Ok(())
    }
    /// Issues each attempt once. Ordinary pending polls cannot restart it.
    /// The first attempt uses the original work bound, not the retry bound.
    pub fn poll(&mut self, current: Current) -> Poll<Result<u32, Refusal>> {
        if matches!(self.state, State::Done) {
            return Poll::Ready(Err(Refusal::Consumed));
        }
        if let Err(error) = self.check(&current, self.attempts > 0) {
            self.state = State::Done;
            return Poll::Ready(Err(error));
        }
        match self.state {
            State::Running => return Poll::Pending,
            State::Waiting(wake) => match wake.check(current.now) {
                Ok(()) => return Poll::Pending,
                Err(TimeError::Expired) => (),
                Err(error) => {
                    self.state = State::Done;
                    return Poll::Ready(Err(Refusal::Time(error)));
                }
            },
            State::Ready => (),
            State::Done => unreachable!(),
        }
        let Some(attempt) = self.attempts.checked_add(1) else {
            self.state = State::Done;
            return Poll::Ready(Err(Refusal::Consumed));
        };
        self.attempts = attempt;
        self.state = State::Running;
        Poll::Ready(Ok(attempt))
    }
    /// Call once after the actual attempt and its saved invocation observation.
    /// Completion may still be retained if this returns false. No retry budget
    /// or clock is minted here; failed current authority is a terminal refusal.
    pub fn observe(&mut self, current: Option<Current>, retryable_not_started: bool) -> bool {
        let running = matches!(self.state, State::Running);
        self.state = State::Done;
        if !running || !retryable_not_started {
            return false;
        }
        let Some(current) = current else {
            return false;
        };
        if self.check(&current, true).is_err() {
            return false;
        }
        let delay = Duration::from_millis((20 * u64::from(self.attempts)).min(200));
        let Ok(wake) = Deadline::after(current.now, delay) else {
            return false;
        };
        self.state = State::Waiting(wake);
        true
    }
}

#[cfg(test)]
mod tests;
