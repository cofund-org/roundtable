//! One public status conversion for every application host. No effects or authority.
use crate::app::observations as o;

impl super::repair::TallyRepairStatus {
    /// Detached shared observation; never a completed-history or signing permit.
    pub fn into_observation(self) -> o::TallyRepairStatus {
        let r = self;
        use crate::table::member::TallyRepairState as R;
        o::TallyRepairStatus {
            state: match r.state {
                R::NotRequested => o::TallyRepairState::NotRequested,
                R::Queued => o::TallyRepairState::Queued,
                R::Reading => o::TallyRepairState::Reading,
                R::Finished => o::TallyRepairState::Finished,
                R::Incomplete => o::TallyRepairState::Incomplete,
            },
            evidence: r.evidence,
        }
    }
}

fn tally_work_projection(s: crate::table::member::TallyWorkState) -> o::TallyWorkState {
    use crate::table::member::TallyWorkState as S;
    match s {
        S::Unbound => o::TallyWorkState::Unbound,
        S::Pending => o::TallyWorkState::Pending,
        S::Unknown => o::TallyWorkState::Unknown,
        S::Blocked => o::TallyWorkState::Blocked,
        S::ContributionsComplete => o::TallyWorkState::ContributionsComplete,
    }
}

impl super::status::TallyPaymentStatus {
    /// Convert already assessed public facts for native and portable application hosts.
    /// The host supplies its projection revision and freshness independently.
    pub fn into_observation(self) -> o::TallyStatus {
        let p = self;
        use crate::table::member::{TallyProposalReadiness as R, TallyReason as C};
        o::TallyStatus {
            revision: 0,
            projection_pending: false,
            draft: p.draft.map(|r| match r {
                R::Ready => o::TallyReadiness::Ready,
                R::Checking => o::TallyReadiness::Checking,
                R::InsufficientSupply => o::TallyReadiness::InsufficientSupply,
                R::EvidenceUnavailable => o::TallyReadiness::EvidenceUnavailable,
                R::ChainUnavailable => o::TallyReadiness::ChainUnavailable,
                R::StorageUnavailable => o::TallyReadiness::StorageUnavailable,
                R::CapacityUnavailable => o::TallyReadiness::CapacityUnavailable,
                R::RecoveryRequired => o::TallyReadiness::RecoveryRequired,

            }),
            work: tally_work_projection(p.work),
            approved: p.approved,
            prepared: p.prepared,
            signature_saved: p.signature_saved,
            signature_queued: p.signature_queued,
            signature_accepted: p.signature_accepted,
            completion_known: p.completion_known,
            inputs: p.inputs,
            threshold: p.threshold,
            display_manifest: p
                .display_manifest
                .map(|id| crate::socket::event::lower_hex(&id)),
            display_group: p.display_group,
            signatures: p.signatures,
            can_approve: p.can_approve,
            can_check_saved_signatures: p.can_check_saved_signatures,
            can_review_replacement: false,
            repair: p.repair.into_observation(),
            sessions: p
                .sessions
                .into_iter()
                .map(|s| o::TallySession {
                    manifest: crate::socket::event::lower_hex(&s.manifest),
                    proposer: s.proposer,
                    state: tally_work_projection(s.state),
                    groups: s
                        .groups
                        .into_iter()
                        .map(|g| o::TallyGroup {
                            members: g.members,
                            verified: g.verified,
                            blocked: g.blocked,
                            unknown: g.unknown,
                        })
                        .collect(),
                    authors: s
                        .authors
                        .into_iter()
                        .map(|a| o::TallyAuthor {
                            owner: a.owner,
                            unavailable: a.unavailable,
                            unknown: a.unknown,
                            reasons: a
                                .reasons
                                .into_iter()
                                .map(|r| match r {
                                    C::EvidenceMissing => o::TallyReason::EvidenceMissing,
                                    C::UnattributedUse => o::TallyReason::UnattributedUse,
                                    C::ChainUnavailable => o::TallyReason::ChainUnavailable,
                                    C::StorageUnavailable => o::TallyReason::StorageUnavailable,
                                    C::Retired => o::TallyReason::Retired,
                                    C::Expired => o::TallyReason::Expired,
                                    C::CreationBlockChanged => o::TallyReason::CreationBlockChanged,
                                    C::OtherAssignment => o::TallyReason::OtherAssignment,
                                    C::HistoryConflict => o::TallyReason::HistoryConflict,
                                    C::ContinuityLost => o::TallyReason::ContinuityLost,
                                    C::PolicyChanged => o::TallyReason::PolicyChanged,
                                })
                                .collect(),
                        })
                        .collect(),
                })
                .collect(),
        }
    }
}
