use super::*;

#[test]
fn stale_advice_preserves_every_independent_protocol_fact() {
    let drafts = [
        None,
        Some(TallyReadiness::Ready),
        Some(TallyReadiness::Checking),
        Some(TallyReadiness::InsufficientSupply),
        Some(TallyReadiness::EvidenceUnavailable),
        Some(TallyReadiness::ChainUnavailable),
        Some(TallyReadiness::StorageUnavailable),
        Some(TallyReadiness::CapacityUnavailable),
        Some(TallyReadiness::RecoveryRequired),
        Some(TallyReadiness::PolicyChanging),
    ];
    for draft in drafts {
        for flags in 0..64 {
            let original = TallyStatus {
                revision: u64::MAX,
                projection_pending: false,
                draft,
                work: TallyWorkState::Blocked,
                approved: flags & 1 != 0,
                prepared: flags & 2 != 0,
                signature_saved: flags & 4 != 0,
                signature_queued: flags & 8 != 0,
                signature_accepted: flags & 16 != 0,
                completion_known: flags & 32 != 0,
                inputs: u32::MAX,
                threshold: 5,
                display_manifest: Some("12".repeat(32)),
                display_group: Some(9),
                signatures: 4,
                can_approve: true,
                can_check_saved_signatures: true,
                can_review_replacement: true,
                repair: TallyRepairStatus {
                    state: TallyRepairState::Incomplete,
                    evidence: 7,
                },
                sessions: vec![TallySession {
                    manifest: "34".repeat(32),
                    proposer: 3,
                    state: TallyWorkState::Unknown,
                    groups: vec![TallyGroup {
                        members: 3,
                        verified: 1,
                        blocked: 1,
                        unknown: 1,
                    }],
                    authors: vec![TallyAuthor {
                        owner: 3,
                        unavailable: true,
                        unknown: true,
                        reasons: vec![TallyReason::ContinuityLost, TallyReason::OtherAssignment],
                    }],
                }],
            };
            let mut expired = original.clone();
            expired.expire();
            assert!(
                expired.projection_pending
                    && !expired.can_approve
                    && !expired.can_review_replacement
            );
            assert_eq!(
                expired.draft,
                if draft == Some(TallyReadiness::Ready) {
                    Some(TallyReadiness::Checking)
                } else {
                    draft
                }
            );
            let once = expired.clone();
            expired.expire();
            assert_eq!(expired, once);
            // Only advice is withdrawn; no receipt, failure, repair, or identity is erased.
            expired.projection_pending = original.projection_pending;
            expired.can_approve = original.can_approve;
            expired.can_review_replacement = original.can_review_replacement;
            expired.draft = original.draft;
            assert_eq!(expired, original);
        }
    }
}

fn sample(can_approve: bool, draft: Option<TallyReadiness>) -> TallyStatus {
    TallyStatus {
        revision: 7,
        projection_pending: false,
        draft,
        work: if draft.is_some() {
            TallyWorkState::Unbound
        } else {
            TallyWorkState::Pending
        },
        approved: false,
        prepared: false,
        signature_saved: false,
        signature_queued: false,
        signature_accepted: false,
        completion_known: false,
        inputs: 1,
        threshold: 2,
        display_manifest: None,
        display_group: None,
        signatures: 1,
        can_approve,
        can_check_saved_signatures: false,
        can_review_replacement: true,
        repair: TallyRepairStatus {
            state: TallyRepairState::NotRequested,
            evidence: 0,
        },
        sessions: vec![],
    }
}

#[test]
fn a_reading_that_ran_out_leaves_an_offered_approval_standing() {
    for draft in [Some(TallyReadiness::Ready), None] {
        let offered = sample(true, draft);
        let mut lapsed = offered.clone();
        lapsed.lapse();
        // No longer current, and no replacement advice; the offer and what it was
        // assessed as are kept.
        assert!(lapsed.projection_pending && lapsed.can_approve && !lapsed.can_review_replacement);
        assert_eq!(lapsed.draft, draft);
        let once = lapsed.clone();
        lapsed.lapse();
        assert_eq!(lapsed, once);
        lapsed.projection_pending = false;
        lapsed.can_review_replacement = true;
        assert_eq!(lapsed, offered);
    }
    // Nothing is offered that was not.
    let mut withheld = sample(false, Some(TallyReadiness::InsufficientSupply));
    withheld.lapse();
    assert!(withheld.projection_pending && !withheld.can_approve);
    // A real reason after a lapse still withdraws the offer.
    let mut lapsed = sample(true, Some(TallyReadiness::Ready));
    lapsed.lapse();
    lapsed.expire();
    assert!(lapsed.projection_pending && !lapsed.can_approve);
    assert_eq!(lapsed.draft, Some(TallyReadiness::Checking));
}

#[test]
fn an_assessment_refused_only_for_a_reading_stands_on_the_last_offer() {
    let mut last = sample(true, Some(TallyReadiness::Ready));
    last.lapse();
    let mut next = sample(false, Some(TallyReadiness::Ready));
    next.stand_on(&last);
    assert!(next.can_approve && next.projection_pending);
    for readiness in [
        TallyReadiness::Checking,
        TallyReadiness::InsufficientSupply,
        TallyReadiness::EvidenceUnavailable,
        TallyReadiness::RecoveryRequired,
        TallyReadiness::StorageUnavailable,
        TallyReadiness::CapacityUnavailable,
        TallyReadiness::PolicyChanging,
    ] {
        let mut checking = sample(false, Some(readiness));
        checking.stand_on(&last);
        assert!(!checking.can_approve);
        assert_eq!(checking.draft, Some(readiness));
    }
    let mut between_chain_readings = sample(false, Some(TallyReadiness::ChainUnavailable));
    between_chain_readings.stand_on(&last);
    assert!(between_chain_readings.can_approve && between_chain_readings.projection_pending);
    assert_eq!(between_chain_readings.draft, Some(TallyReadiness::Ready));
    let mut bound = sample(false, None);
    bound.stand_on(&last);
    assert!(!bound.can_approve);
    // Where the last sample offered nothing, there is nothing to stand on.
    let mut next = sample(false, Some(TallyReadiness::ChainUnavailable));
    next.expire();
    next.stand_on(&sample(false, Some(TallyReadiness::Checking)));
    assert!(!next.can_approve && next.projection_pending);
}

fn attempt(
    manifest: &str,
    state: TallyWorkState,
    author: TallyAuthor,
    verified: u32,
) -> TallySession {
    TallySession {
        manifest: manifest.into(),
        proposer: 0,
        state,
        groups: vec![TallyGroup {
            members: 0b11,
            verified,
            blocked: 0,
            unknown: 0,
        }],
        authors: vec![author],
    }
}
fn author(unknown: bool, reasons: Vec<TallyReason>) -> TallyAuthor {
    TallyAuthor {
        owner: 1,
        unavailable: false,
        unknown,
        reasons,
    }
}

#[test]
fn a_sample_between_readings_keeps_the_last_readings_verdict() {
    // Approved and waiting for a signature, as the last reading found it.
    let mut last = sample(false, None);
    last.approved = true;
    last.sessions = vec![attempt(
        "aa",
        TallyWorkState::Pending,
        author(false, vec![]),
        0b01,
    )];
    last.display_manifest = Some("aa".into());
    last.display_group = Some(0b11);
    // Between readings the same attempt cannot be judged: unknown, for want of a reading.
    let between = |reasons: Vec<TallyReason>| {
        let mut next = last.clone();
        next.work = TallyWorkState::Unknown;
        next.sessions = vec![attempt(
            "aa",
            TallyWorkState::Unknown,
            author(true, reasons),
            0b01,
        )];
        next
    };
    let mut next = between(vec![TallyReason::ChainUnavailable]);
    assert!(next.hold_chain_verdict(&last));
    let mut expected = last.clone();
    expected.projection_pending = true;
    assert_eq!(next, expected);
    // A reason other than the reading is this sample's own and is shown.
    for reasons in [
        vec![TallyReason::EvidenceMissing],
        vec![TallyReason::ChainUnavailable, TallyReason::Retired],
        vec![],
    ] {
        let mut next = between(reasons);
        let before = next.clone();
        assert!(!next.hold_chain_verdict(&last));
        assert_eq!(next, before);
    }
    // So is a new attempt.
    let mut next = between(vec![TallyReason::ChainUnavailable]);
    next.sessions[0].manifest = "bb".into();
    assert!(!next.hold_chain_verdict(&last));
    assert_eq!(next.work, TallyWorkState::Unknown);
    // This device's own saved steps are this sample's, whatever is held.
    let mut next = between(vec![TallyReason::ChainUnavailable]);
    next.signature_saved = true;
    assert!(next.hold_chain_verdict(&last));
    assert!(next.signature_saved && next.work == TallyWorkState::Pending);

    // A draft waiting for the chain keeps the draft verdict of the last reading.
    let ready = sample(true, Some(TallyReadiness::Ready));
    let mut waiting = sample(false, Some(TallyReadiness::ChainUnavailable));
    assert!(waiting.hold_chain_verdict(&ready));
    assert_eq!(waiting.draft, Some(TallyReadiness::Ready));
    assert!(waiting.projection_pending && !waiting.can_approve);
    // Nothing to hold when the last reading said no more, or the draft is gone (approved).
    let mut waiting = sample(false, Some(TallyReadiness::ChainUnavailable));
    assert!(!waiting.hold_chain_verdict(&sample(false, Some(TallyReadiness::ChainUnavailable))));
    let mut approved = sample(false, None);
    assert!(!approved.hold_chain_verdict(&ready));
    assert_eq!(approved.draft, None);
}
