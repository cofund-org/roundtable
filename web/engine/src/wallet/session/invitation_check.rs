//! Ephemeral review episodes. A display deadline grants no execution authority.
use super::{BrowserTableInvitationStatus as Status, *};
use roundtable::clock::Instant;
use std::time::Duration;

pub(super) const CHECK_BUDGET: Duration = Duration::from_secs(10);
pub(super) const CHECK_TURN: Duration = Duration::from_millis(75);

pub use roundtable::app::invitation::InvitationCheckReason as BrowserTableInvitationCheckReason;

use BrowserTableInvitationCheckReason as Reason;

pub use roundtable::app::invitation::InvitationCheckMetadata as BrowserTableInvitationCheckMetadata;

pub(super) trait CheckClock: Send + Sync {
    fn now(&self) -> Instant;
}
pub(super) struct MonotonicClock;
impl CheckClock for MonotonicClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

pub(super) struct CheckEpisode {
    id: Option<u64>,
    requested_at: Option<u64>,
    deadline: Option<Instant>,
    status: Status,
    reason: Reason,
    last_completed_at: Option<u64>,
}
impl Default for CheckEpisode {
    fn default() -> Self {
        Self {
            id: None,
            requested_at: None,
            deadline: None,
            status: Status::NotStarted,
            reason: Reason::None,
            last_completed_at: None,
        }
    }
}
impl CheckEpisode {
    pub(super) fn start(
        &mut self,
        id: u64,
        requested_at: u64,
        remaining: u64,
        now: Instant,
    ) -> Result<bool, BrowserError> {
        if id == 0 || requested_at == 0 {
            return Err(invalid("invalid invitation check identity"));
        }
        if self.reason == Reason::ReopenRequired {
            return Err(invalid("invitation check requires reopening"));
        }
        self.expire(now);
        // A repeated callback cannot revive a finished attempt or extend its budget.
        if self.id.is_some_and(|old| id <= old) || self.status == Status::Checking {
            return Ok(false);
        }
        self.id = Some(id);
        self.requested_at = Some(requested_at);
        self.deadline = Some(now + Duration::from_millis(remaining).min(CHECK_BUDGET));
        self.status = Status::Checking;
        self.reason = Reason::HistoryPending;
        self.expire(now);
        Ok(true)
    }
    fn expire(&mut self, now: Instant) {
        if self.status == Status::Checking && self.deadline.is_some_and(|at| now >= at) {
            self.status = Status::Incomplete;
            self.reason = Reason::Deadline;
        }
    }
    pub(super) fn project(
        &mut self,
        now: Instant,
    ) -> (Status, BrowserTableInvitationCheckMetadata) {
        self.expire(now);
        (
            self.status,
            BrowserTableInvitationCheckMetadata {
                episode_id: self.id,
                requested_at_seconds: self.requested_at,
                remaining_millis: if self.status == Status::Checking {
                    self.deadline
                        .map_or(0, |at| at.saturating_duration_since(now).as_millis() as u64)
                } else {
                    0
                },
                last_completed_at_seconds: self.last_completed_at,
                reason: self.reason,
            },
        )
    }
    pub(super) fn target(&self) -> Option<(u64, u64)> {
        self.id.zip(self.requested_at)
    }
    pub(super) fn can_observe(&self) -> bool {
        !matches!(
            self.status,
            Status::NotStarted | Status::Paused | Status::Failed
        )
    }
    pub(super) fn turn_budget(&mut self, now: Instant) -> Duration {
        self.expire(now);
        if self.status == Status::Checking {
            CHECK_TURN.min(self.deadline.unwrap().saturating_duration_since(now))
        } else {
            // The interactive deadline does not discard continuing evidence work.
            CHECK_TURN
        }
    }
    pub(super) fn progress(
        &mut self,
        id: u64,
        complete: bool,
        unavailable: bool,
        wall: u64,
        now: Instant,
    ) {
        self.expire(now);
        if self.id != Some(id)
            || matches!(
                self.status,
                Status::Paused | Status::Failed | Status::NoRejectionObserved
            )
        {
            return;
        }
        if complete {
            self.status = Status::NoRejectionObserved;
            self.reason = Reason::None;
            self.last_completed_at = Some(wall);
        } else if unavailable {
            self.status = Status::Unavailable;
            self.reason = Reason::NetworkUnavailable;
        } else if self.status == Status::Unavailable {
            // Connectivity returning is not another interactive attempt.
            self.status = Status::Incomplete;
            self.reason = Reason::HistoryPending;
        }
    }
    pub(super) fn pause(&mut self) {
        if self.id.is_none() || self.reason == Reason::ReopenRequired {
            return;
        }
        self.status = Status::Paused;
        self.reason = Reason::ExecutionPaused;
    }
    pub(super) fn fail(&mut self, id: u64, reason: Reason) {
        if self.id == Some(id) {
            self.status = if reason == Reason::LocalLimited {
                Status::Incomplete
            } else {
                Status::Failed
            };
            self.reason = reason;
        }
    }
}
