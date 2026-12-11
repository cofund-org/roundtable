//! Exact FFI adapters for public records whose network uses the native reference enum.
//! No normalization, parsing, owner lookup or capability creation occurs here.
use super::*;
use roundtable::app::invitation as shared;
impl From<BrowserNetwork> for shared::ReferenceNetwork {
    fn from(value: BrowserNetwork) -> Self {
        match value {
            BrowserNetwork::Regtest => Self::Regtest,
            BrowserNetwork::Signet => Self::Signet,
            BrowserNetwork::Mutinynet => Self::Mutinynet,
            BrowserNetwork::Shrincsnet => Self::Shrincsnet,
        }
    }
}
impl From<shared::ReferenceNetwork> for BrowserNetwork {
    fn from(value: shared::ReferenceNetwork) -> Self {
        match value {
            shared::ReferenceNetwork::Regtest => Self::Regtest,
            shared::ReferenceNetwork::Signet => Self::Signet,
            shared::ReferenceNetwork::Mutinynet => Self::Mutinynet,
            shared::ReferenceNetwork::Shrincsnet => Self::Shrincsnet,
        }
    }
}
impl From<BrowserTableInvitationSnapshot> for shared::InvitationSnapshot {
    fn from(value: BrowserTableInvitationSnapshot) -> Self {
        let BrowserTableInvitationSnapshot {
            review_id,
            attachment_digest,
            table_fingerprint,
            table_name,
            founder_name,
            initial_member_name,
            network,
            seat_number,
            threshold,
            participant_count,
            wallet_kind,
            formation_relay_urls,
            wallet_relay_urls,
            founder_public,
            local_decision,
            status,
            check,
            canceled_seat,
            cancellation_id,
            durable,
            delivery,
        } = value;
        Self {
            review_id,
            attachment_digest,
            table_fingerprint,
            table_name,
            founder_name,
            initial_member_name,
            network: network.into(),
            seat_number,
            threshold,
            participant_count,
            wallet_kind,
            formation_relay_urls,
            wallet_relay_urls,
            founder_public,
            local_decision,
            status,
            check,
            canceled_seat,
            cancellation_id,
            durable,
            delivery,
        }
    }
}
impl From<shared::InvitationSnapshot> for BrowserTableInvitationSnapshot {
    fn from(value: shared::InvitationSnapshot) -> Self {
        let shared::InvitationSnapshot {
            review_id,
            attachment_digest,
            table_fingerprint,
            table_name,
            founder_name,
            initial_member_name,
            network,
            seat_number,
            threshold,
            participant_count,
            wallet_kind,
            formation_relay_urls,
            wallet_relay_urls,
            founder_public,
            local_decision,
            status,
            check,
            canceled_seat,
            cancellation_id,
            durable,
            delivery,
        } = value;
        Self {
            review_id,
            attachment_digest,
            table_fingerprint,
            table_name,
            founder_name,
            initial_member_name,
            network: network.into(),
            seat_number,
            threshold,
            participant_count,
            wallet_kind,
            formation_relay_urls,
            wallet_relay_urls,
            founder_public,
            local_decision,
            status,
            check,
            canceled_seat,
            cancellation_id,
            durable,
            delivery,
        }
    }
}
impl From<BrowserTableNotificationRecord> for shared::NotificationRecord {
    fn from(value: BrowserTableNotificationRecord) -> Self {
        let BrowserTableNotificationRecord {
            decision_id,
            table_fingerprint,
            table_name,
            threshold,
            participant_count,
            initial_member_name,
            network,
            local_decision,
            cancellation_id,
            canceled_seat,
            relay_count,
            acknowledged_mask,
            acknowledged_relay_count,
            pending,
            runnable,
            retry_at,
            generation,
            event_id,
            delivery,
            service_eligible,
            service_deadline_unix,
            relay_active,
            next_wake_unix,
            retry_available,
        } = value;
        Self {
            decision_id,
            table_fingerprint,
            table_name,
            threshold,
            participant_count,
            initial_member_name,
            network: network.into(),
            local_decision,
            cancellation_id,
            canceled_seat,
            relay_count,
            acknowledged_mask,
            acknowledged_relay_count,
            pending,
            runnable,
            retry_at,
            generation,
            event_id,
            delivery,
            service_eligible,
            service_deadline_unix,
            relay_active,
            next_wake_unix,
            retry_available,
        }
    }
}
impl From<shared::NotificationRecord> for BrowserTableNotificationRecord {
    fn from(value: shared::NotificationRecord) -> Self {
        let shared::NotificationRecord {
            decision_id,
            table_fingerprint,
            table_name,
            threshold,
            participant_count,
            initial_member_name,
            network,
            local_decision,
            cancellation_id,
            canceled_seat,
            relay_count,
            acknowledged_mask,
            acknowledged_relay_count,
            pending,
            runnable,
            retry_at,
            generation,
            event_id,
            delivery,
            service_eligible,
            service_deadline_unix,
            relay_active,
            next_wake_unix,
            retry_available,
        } = value;
        Self {
            decision_id,
            table_fingerprint,
            table_name,
            threshold,
            participant_count,
            initial_member_name,
            network: network.into(),
            local_decision,
            cancellation_id,
            canceled_seat,
            relay_count,
            acknowledged_mask,
            acknowledged_relay_count,
            pending,
            runnable,
            retry_at,
            generation,
            event_id,
            delivery,
            service_eligible,
            service_deadline_unix,
            relay_active,
            next_wake_unix,
            retry_available,
        }
    }
}
impl From<BrowserTableNotificationSnapshot> for shared::NotificationSnapshot {
    fn from(value: BrowserTableNotificationSnapshot) -> Self {
        let BrowserTableNotificationSnapshot {
            pending_count,
            runnable,
            retry_at,
            records,
            retained_recovery_execution,
        } = value;
        Self {
            pending_count,
            runnable,
            retry_at,
            records: records.into_iter().map(Into::into).collect(),
            retained_recovery_execution,
        }
    }
}
impl From<shared::NotificationSnapshot> for BrowserTableNotificationSnapshot {
    fn from(value: shared::NotificationSnapshot) -> Self {
        let shared::NotificationSnapshot {
            pending_count,
            runnable,
            retry_at,
            records,
            retained_recovery_execution,
        } = value;
        Self {
            pending_count,
            runnable,
            retry_at,
            records: records.into_iter().map(Into::into).collect(),
            retained_recovery_execution,
        }
    }
}
impl From<BrowserTablePendingAcceptance> for shared::PendingAcceptance {
    fn from(value: BrowserTablePendingAcceptance) -> Self {
        let BrowserTablePendingAcceptance {
            decision_id,
            table_fingerprint,
            network,
            seat_number,
            table_name,
            threshold,
            participant_count,
            initial_member_name,
            wallet_kind,
        } = value;
        Self {
            decision_id,
            table_fingerprint,
            network: network.into(),
            seat_number,
            table_name,
            threshold,
            participant_count,
            initial_member_name,
            wallet_kind,
        }
    }
}
impl From<shared::PendingAcceptance> for BrowserTablePendingAcceptance {
    fn from(value: shared::PendingAcceptance) -> Self {
        let shared::PendingAcceptance {
            decision_id,
            table_fingerprint,
            network,
            seat_number,
            table_name,
            threshold,
            participant_count,
            initial_member_name,
            wallet_kind,
        } = value;
        Self {
            decision_id,
            table_fingerprint,
            network: network.into(),
            seat_number,
            table_name,
            threshold,
            participant_count,
            initial_member_name,
            wallet_kind,
        }
    }
}
impl From<BrowserTablePendingAcceptanceDetails> for shared::PendingAcceptanceDetails {
    fn from(value: BrowserTablePendingAcceptanceDetails) -> Self {
        let BrowserTablePendingAcceptanceDetails { pending } = value;
        Self {
            pending: pending.into(),
        }
    }
}
impl From<shared::PendingAcceptanceDetails> for BrowserTablePendingAcceptanceDetails {
    fn from(value: shared::PendingAcceptanceDetails) -> Self {
        let shared::PendingAcceptanceDetails { pending } = value;
        Self {
            pending: pending.into(),
        }
    }
}
