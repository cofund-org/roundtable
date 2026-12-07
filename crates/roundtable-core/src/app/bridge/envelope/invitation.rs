//! Invitation requests retain their original review/journal/installation owners.
//! Resource labels only refer to host-captured capabilities; they cannot create them.
use super::{Error, Label};
use crate::app::{bridge::Unsigned64, invitation as values};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum InvitationAction {
    ReviewSnapshot,
    StartCheck {
        episode_id: Unsigned64,
        requested_at_seconds: Unsigned64,
        remaining_millis: Unsigned64,
    },
    Observe,
    Reconcile,
    Accept {
        #[serde(deserialize_with = "super::required_option")]
        name: Option<String>,
    },

    Reject,
    PersistObservation,
    PendingAcceptance,
    CompleteAcceptance {
        decision_id: Label,
    },
    Notifications,
    DriveNotifications,
    RetryNotifications {
        context_fingerprint: String,
    },
    ResumeNotifications,
    RegisterSession,
    ReconcileSession,
    PauseNotifications,
    Retire,
}
impl InvitationAction {
    /// Request-only native work can run before foreground adoption. Lifetime
    /// does not mean side-effect free: refresh/registration/cleanup may write.
    pub fn passive(&self) -> bool {
        matches!(
            self,
            Self::ReviewSnapshot
                | Self::StartCheck { .. }
                | Self::PendingAcceptance
                | Self::Notifications
                | Self::RegisterSession
                | Self::ReconcileSession
                | Self::PauseNotifications
        )
    }
    pub fn needs_resources(&self) -> bool {
        !matches!(
            self,
            Self::PendingAcceptance
                | Self::Notifications
                | Self::DriveNotifications
                | Self::RetryNotifications { .. }
                | Self::ResumeNotifications
                | Self::PauseNotifications
        )
    }
    pub(super) fn validate(&self, resources: &Option<Label>) -> Result<(), Error> {
        if self.needs_resources() != resources.is_some() {
            return Err(Error::Identity);
        }
        Ok(())
    }
    pub(super) fn matches(&self, result: &InvitationResult) -> bool {
        match (self, result) {
            (
                Self::ReviewSnapshot
                | Self::StartCheck { .. }
                | Self::Observe
                | Self::Reconcile
                | Self::Accept { .. }
                | Self::Reject
                | Self::PersistObservation,
                InvitationResult::Snapshot(_),
            ) => true,
            (Self::PendingAcceptance, InvitationResult::Pending { .. }) => true,
            (
                Self::CompleteAcceptance { decision_id },
                InvitationResult::Installed {
                    decision_id: returned,
                },
            ) => decision_id == returned,
            (
                Self::Notifications
                | Self::DriveNotifications
                | Self::RetryNotifications { .. }
                | Self::ResumeNotifications,
                InvitationResult::Notifications(_),
            ) => true,
            (
                Self::RegisterSession | Self::ReconcileSession | Self::PauseNotifications,
                InvitationResult::Ownership(values::InvitationOwnershipResult::Complete),
            ) => true,

            (
                Self::Retire,
                InvitationResult::Ownership(values::InvitationOwnershipResult::Retired { .. }),
            ) => true,
            _ => false,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum InvitationResult {
    Snapshot(Box<values::InvitationSnapshot>),
    Pending {
        #[serde(deserialize_with = "super::required_option")]
        pending: Option<values::PendingAcceptanceDetails>,
    },
    Notifications(Box<values::NotificationSnapshot>),
    Ownership(values::InvitationOwnershipResult),
    /// Correlated observation only. The original installed session stays in
    /// the host; no label here grants lookup, reopen or installation permission.
    Installed {
        decision_id: Label,
    },
}

#[cfg(test)]
mod tests;
