//! Accounting for one creation or recovery installation, never a signing or custody permit.
//!
//! Hosts retain the exact archive, custody, target reservation and native lease.
//! The first durable attempt changes the outcome even if its reply is lost.
//! Stop prevents further invocation but cannot erase an in-flight completion.
use super::identity::OperationId;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Step {
    Validate,
    SaveRecipe,
    RestoreParticipant,
    PublishContext,
    OpenMember,
    OpenSession,
}
impl Step {
    fn next(self) -> Option<Self> {
        Some(match self {
            Self::Validate => Self::SaveRecipe,
            Self::SaveRecipe => Self::RestoreParticipant,
            Self::RestoreParticipant => Self::PublishContext,
            Self::PublishContext => Self::OpenMember,
            Self::OpenMember => Self::OpenSession,
            Self::OpenSession => return None,
        })
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    NotStarted,
    MayHaveStarted,
    /// Installation completed; does not authorize delivery to a canceled caller.
    Completed,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Stopped,
    Order,
    Receipt,
}

/// Move-only receipt obligation. It cannot be serialized or reconstructed.
pub struct Invocation {
    operation: OperationId,
    step: Step,
}

/// Volatile accounting. Cold recovery uses the host's authenticated recipe and
/// catalogue reservation, never a restored copy of this state or its receipt.
pub struct Progress {
    creation: bool,
    operation: OperationId,
    next: Option<Step>,
    running: Option<Step>,
    outcome: Outcome,
    stopped: bool,
}
impl Progress {
    pub fn new(operation: OperationId, resuming: bool) -> Self {
        Self {
            creation: false,
            operation,
            next: Some(Step::Validate),
            running: None,
            // An authenticated restart recipe already identifies prior work.
            outcome: if resuming {
                Outcome::MayHaveStarted
            } else {
                Outcome::NotStarted
            },
            stopped: false,
        }
    }
    /// Creation persists its immutable context before opening the native
    /// participant/member. The latter is one retained child sequence; no
    /// recovery recipe or restored copy of this accounting grants authority.
    pub fn creation(operation: OperationId) -> Self {
        Self {
            creation: true,
            ..Self::new(operation, false)
        }
    }
    pub fn outcome(&self) -> Outcome {
        self.outcome
    }
    pub fn stop(&mut self) {
        self.stopped = true;
    }
    /// Call only at actual host invocation, after reserving completion capacity
    /// and checking the original execution owner/deadline and target lease.
    pub fn invoke(&mut self, step: Step) -> Result<Invocation, Error> {
        if self.stopped {
            return Err(Error::Stopped);
        }
        if self.running.is_some() || self.next != Some(step) {
            return Err(Error::Order);
        }
        self.running = Some(step);
        if step != Step::Validate {
            self.outcome = Outcome::MayHaveStarted;
        }
        Ok(Invocation {
            operation: self.operation,
            step,
        })
    }
    /// Account even after cancellation. A failed or mismatched completion can
    /// never authorize retrying a step or continuing this installation.
    pub fn complete(&mut self, receipt: Invocation, success: bool) -> Result<(), Error> {
        if receipt.operation != self.operation || self.running != Some(receipt.step) {
            self.stopped = true;
            return Err(Error::Receipt);
        }
        self.running = None;
        self.next = if !success {
            None
        } else if self.creation {
            match receipt.step {
                Step::Validate => Some(Step::PublishContext),
                Step::PublishContext => Some(Step::OpenSession),
                _ => None,
            }
        } else {
            receipt.step.next()
        };
        if !success {
            self.stopped = true;
        }
        if success && receipt.step == Step::OpenSession {
            self.outcome = Outcome::Completed;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
