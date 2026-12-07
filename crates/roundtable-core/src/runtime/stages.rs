//! A retained sequence of bounded host stages. Work, tasks and results are moved
//! once; actual history/request binding and effect receipts remain host-owned.
//!
//! This engine mints no authority and retries no effect. A host may deliver an
//! existing move-only capability only while its original owner/deadline remain
//! current. Stopped/abandoned completion cannot reconstruct that capability.
//! Hosts implement nonblocking dispatch/poll/delivery and retain invoked cleanup
//! independently of a dropped sequence (native worker or browser store lane).
use super::{
    identity::OwnerGeneration,
    time::{Deadline, Moment, TimeError},
};
use core::task::Poll;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    Owner,
    Time(TimeError),
    Consumed,
}
pub struct Current {
    pub owner: OwnerGeneration,
    pub now: Moment,
}
pub enum Dispatch<W, T> {
    /// Return exactly the work that could not yet acquire adapter capacity.
    Pending(W),
    Started(T),
}
pub enum Next<W, O> {
    Work(W),
    Output(O),
}
pub enum Delivery<W> {
    Ready,
    /// A successful output needs another host-defined stage. The old output is
    /// discarded, and the original owner/deadline still bound the new work.
    /// This is never called for an error or an ambiguously completed task.
    Continue(W),
}
pub type TaskPoll<W, O, E> = Poll<Result<Next<W, O>, E>>;

/// Native and future browser adapters supply these bounded operations. Polling
/// a stopped task must drain/record invoked completion but start no new effect.
/// Receipts are accounted by the adapter before it returns `Ready` here.
pub trait Host {
    type Work;
    type Task;
    type Output;
    type Value;
    type Error;

    /// Check the actual caller/history binding and sample the original clock.
    fn current(&mut self) -> Result<Current, Self::Error>;
    fn refusal(reason: Refusal) -> Self::Error;
    /// A consumed-stage error cannot become a signal to rebuild this sequence.
    fn terminal(error: Self::Error) -> Self::Error;
    /// Irreversibly stop future admission on the original adapter/worker.
    fn stop(&mut self);
    fn dispatch(
        &mut self,
        work: Self::Work,
    ) -> Result<Dispatch<Self::Work, Self::Task>, Self::Error>;
    fn poll_task(
        &mut self,
        task: &mut Self::Task,
        stopped: bool,
    ) -> TaskPoll<Self::Work, Self::Output, Self::Error>;
    /// A busy result gate retains the exact output, not a reconstructed review.
    fn can_deliver(&mut self, output: &Self::Output) -> Poll<Result<(), Self::Error>>;
    fn delivery(
        &mut self,
        output: &Self::Output,
    ) -> Poll<Result<Delivery<Self::Work>, Self::Error>> {
        self.can_deliver(output)
            .map(|result| result.map(|()| Delivery::Ready))
    }
    fn finish(output: Self::Output) -> Self::Value;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stage {
    Queued,
    Running,
    Delivering,
    Done,
}
enum State<W, T, O> {
    Queued(W),
    Running(T),
    Delivering(O),
    Done,
}
pub struct Sequence<W, T, O, E> {
    owner: OwnerGeneration,
    deadline: Option<Deadline>,
    state: State<W, T, O>,
    stopped: Option<E>,
}
impl<W, T, O, E> Sequence<W, T, O, E> {
    pub fn new(owner: OwnerGeneration, deadline: Deadline, work: W) -> Self {
        Self {
            owner,
            deadline: Some(deadline),
            state: State::Queued(work),
            stopped: None,
        }
    }
    /// Preserve a caller that supplied no elapsed-time deadline. Ownership and
    /// host revocation checks still apply at every admission and delivery.
    pub fn without_deadline(owner: OwnerGeneration, work: W) -> Self {
        Self {
            owner,
            deadline: None,
            state: State::Queued(work),
            stopped: None,
        }
    }
    pub fn stage(&self) -> Stage {
        match self.state {
            State::Queued(_) => Stage::Queued,
            State::Running(_) => Stage::Running,
            State::Delivering(_) => Stage::Delivering,
            State::Done => Stage::Done,
        }
    }
    /// Read-only diagnostics; neither work nor a result can be taken or reset.
    pub fn queued(&self) -> Option<&W> {
        match &self.state {
            State::Queued(work) => Some(work),
            _ => None,
        }
    }
    fn check<H>(&mut self, host: &mut H)
    where
        H: Host<Work = W, Task = T, Output = O, Error = E>,
    {
        if self.stopped.is_some() {
            return;
        }
        let result = host.current().and_then(|current| {
            if current.owner != self.owner {
                return Err(H::refusal(Refusal::Owner));
            }
            self.deadline.map_or(Ok(()), |deadline| {
                deadline
                    .check(current.now)
                    .map_err(|error| H::refusal(Refusal::Time(error)))
            })
        });
        if let Err(error) = result {
            self.stopped = Some(H::terminal(error));
            host.stop();
        }
    }
    pub fn poll<H>(&mut self, host: &mut H) -> Poll<Result<H::Value, E>>
    where
        H: Host<Work = W, Task = T, Output = O, Error = E>,
    {
        if matches!(self.state, State::Done) {
            return Poll::Ready(Err(H::refusal(Refusal::Consumed)));
        }
        self.check(host);
        match core::mem::replace(&mut self.state, State::Done) {
            State::Queued(work) => {
                if let Some(error) = self.stopped.take() {
                    return Poll::Ready(Err(error));
                }
                match host.dispatch(work) {
                    Ok(Dispatch::Pending(work)) => self.state = State::Queued(work),
                    Ok(Dispatch::Started(task)) => self.state = State::Running(task),
                    Err(error) => return Poll::Ready(Err(H::terminal(error))),
                }
                Poll::Pending
            }
            State::Running(mut task) => match host.poll_task(&mut task, self.stopped.is_some()) {
                Poll::Pending => {
                    self.state = State::Running(task);
                    Poll::Pending
                }
                Poll::Ready(Err(error)) => Poll::Ready(Err(self
                    .stopped
                    .take()
                    .unwrap_or_else(|| H::terminal(error)))),
                Poll::Ready(Ok(next)) => {
                    // The adapter has already drained and accounted completion.
                    // Even a positive result cannot renew this controller.
                    self.check(host);
                    if let Some(error) = self.stopped.take() {
                        return Poll::Ready(Err(error));
                    }
                    self.state = match next {
                        Next::Work(work) => State::Queued(work),
                        Next::Output(output) => State::Delivering(output),
                    };
                    Poll::Pending
                }
            },
            State::Delivering(output) => {
                if let Some(error) = self.stopped.take() {
                    return Poll::Ready(Err(error));
                }
                match host.delivery(&output) {
                    Poll::Pending => {
                        self.state = State::Delivering(output);
                        Poll::Pending
                    }
                    Poll::Ready(Err(error)) => Poll::Ready(Err(H::terminal(error))),
                    Poll::Ready(Ok(delivery)) => {
                        self.check(host);
                        if let Some(error) = self.stopped.take() {
                            return Poll::Ready(Err(error));
                        }
                        match delivery {
                            Delivery::Ready => Poll::Ready(Ok(H::finish(output))),
                            Delivery::Continue(work) => {
                                self.state = State::Queued(work);
                                Poll::Pending
                            }
                        }
                    }
                }
            }
            State::Done => unreachable!("checked terminal state before polling"),
        }
    }
}
