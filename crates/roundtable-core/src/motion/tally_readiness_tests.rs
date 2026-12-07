use super::*;

fn owner(seat: u8, resources: &[Resource]) -> Author {
    Author::from_resources(seat, resources)
}
fn eligible(seat: u8) -> Author {
    owner(seat, &[Resource::Eligible])
}
fn unavailable(seat: u8) -> Author {
    owner(seat, &[Resource::Unavailable(Reason::Retired)])
}

#[test]
fn tally_readiness_refill_preserves_named_work() {
    let base = reduce(3, 3, 0, &[7], &[], &[eligible(1), eligible(2)]).unwrap();
    let refilled = reduce(
        3,
        3,
        0,
        &[7],
        &[],
        &[
            owner(1, &[Resource::Eligible, Resource::Eligible]),
            eligible(2),
        ],
    )
    .unwrap();
    assert_eq!(base, refilled);
    assert_eq!(base.state, State::Pending);
    assert_eq!(base.signatures(), 1);
}

#[test]
fn tally_readiness_retirement_blocks_only_missing_work_and_late_proof_restores_route() {
    let authors = [unavailable(1), eligible(2)];
    let blocked = reduce(3, 3, 0, &[7], &[], &authors).unwrap();
    assert_eq!(blocked.state, State::Blocked);
    assert!(!blocked.useful_for(2));
    let late = reduce(3, 3, 0, &[7], &[(7, 1)], &authors).unwrap();
    assert_eq!(late.state, State::Pending);
    assert_eq!(late.signatures(), 2);
    assert!(late.useful_for(2));
    assert!(!late.useful_for(1));
    assert!(
        late.authors[0].unavailable,
        "a signature does not unretire its nonce"
    );
}

#[test]
fn tally_readiness_reserved_or_unknown_burns_are_never_signatures() {
    let reserved = reduce(
        3,
        3,
        0,
        &[7],
        &[],
        &[owner(1, &[Resource::ReservedHere]), eligible(2)],
    )
    .unwrap();
    assert_eq!(reserved.state, State::Pending);
    assert_eq!(reserved.signatures(), 1);
    let unknown = reduce(
        3,
        3,
        0,
        &[7],
        &[],
        &[
            owner(1, &[Resource::Unknown(Reason::UnattributedUse)]),
            eligible(2),
        ],
    )
    .unwrap();
    assert_eq!(unknown.state, State::Unknown);
    assert_eq!(unknown.signatures(), 1);
    assert!(
        unknown.useful_for(2),
        "unknown peer history is not an extra live-peer barrier"
    );
}

#[test]
fn tally_readiness_frost_ignores_a_nonselected_owners_retirement() {
    let result = reduce(
        5,
        3,
        0,
        &[25],
        &[],
        &[unavailable(1), unavailable(2), eligible(3), eligible(4)],
    )
    .unwrap();
    assert_eq!(result.state, State::Pending);
    assert!(result.useful_for(3));
    assert!(!result.useful_for(1));
}

#[test]
fn tally_readiness_whole_author_vector_propagates_across_groups() {
    // Bob needs resources for ABC and ABD in one immutable local action.
    let bob = owner(
        1,
        &[Resource::Eligible, Resource::Unavailable(Reason::Expired)],
    );
    let result = reduce(5, 3, 0, &[7, 11], &[], &[bob, eligible(2), eligible(3)]).unwrap();
    assert_eq!(result.state, State::Blocked);
    assert!(result.groups.iter().all(|g| g.blocked == 2));
    let another = reduce(
        5,
        3,
        0,
        &[7, 11, 25],
        &[],
        &[unavailable(1), eligible(2), eligible(3), eligible(4)],
    )
    .unwrap();
    assert_eq!(another.state, State::Pending);
    assert!(another.useful_for(3));
    assert!(
        !another.useful_for(2),
        "C's only group still depends on the blocked Bob vector"
    );
}

#[test]
fn tally_readiness_public_group_subset_survives_blocked_private_vector() {
    let result = reduce(
        5,
        3,
        0,
        &[7, 11],
        &[(7, 1)],
        &[unavailable(1), eligible(2), eligible(3)],
    )
    .unwrap();
    assert_eq!(result.state, State::Pending);
    assert_eq!(result.groups[0].blocked, 0);
    assert_eq!(result.groups[1].blocked, 2);
    assert!(result.useful_for(2));
    assert!(!result.useful_for(3));
    assert!(!result.useful_for(1));
}

#[test]
fn tally_readiness_does_not_union_signatures_across_groups() {
    let result = reduce(
        5,
        3,
        0,
        &[7, 25],
        &[(7, 1), (25, 3)],
        &[eligible(1), eligible(2), eligible(3), eligible(4)],
    )
    .unwrap();
    assert_eq!(
        result.signatures(),
        2,
        "three distinct members across two groups is not a threshold"
    );
    assert_eq!(result.state, State::Pending);
}

#[test]
fn tally_readiness_complete_public_work_survives_all_resource_failures() {
    let result = reduce(
        3,
        3,
        0,
        &[7],
        &[(7, 1), (7, 2)],
        &[unavailable(0), unavailable(1), unavailable(2)],
    )
    .unwrap();
    assert_eq!(result.state, State::ContributionsComplete);
    assert_eq!(result.signatures(), 3);
    assert!((0..3).all(|s| !result.useful_for(s)));
}

#[test]
fn tally_readiness_missing_data_is_unknown_and_duplicate_owner_input_refuses() {
    assert_eq!(
        reduce(3, 3, 0, &[7], &[], &[]).unwrap().state,
        State::Unknown
    );
    assert_eq!(owner(1, &[]).reasons, vec![Reason::EvidenceMissing]);
    assert_eq!(
        reduce(3, 3, 0, &[7], &[], &[eligible(1), unavailable(1)]),
        Err(Error::Binding)
    );
    assert_eq!(reduce(3, 3, 0, &[7], &[(7, 20)], &[]), Err(Error::Binding));
    assert_eq!(reduce(3, 3, 0, &[7], &[(11, 1)], &[]), Err(Error::Binding));
    assert_eq!(reduce(5, 3, 0, &[7], &[(7, 4)], &[]), Err(Error::Binding));
}

#[test]
fn tally_readiness_reasons_are_order_independent_and_no_failure_becomes_signature() {
    let reasons = [
        Reason::EvidenceMissing,
        Reason::UnattributedUse,
        Reason::ChainUnavailable,
        Reason::StorageUnavailable,
        Reason::Retired,
        Reason::Expired,
        Reason::CreationBlockChanged,
        Reason::OtherAssignment,
        Reason::HistoryConflict,
        Reason::ContinuityLost,
        Reason::PolicyChanged,
    ];
    for reason in reasons {
        let resources = [
            Resource::Eligible,
            Resource::Unavailable(reason),
            Resource::Unknown(Reason::EvidenceMissing),
        ];
        let mut reversed = resources;
        reversed.reverse();
        assert_eq!(owner(1, &resources), owner(1, &reversed));
        let result = reduce(3, 3, 0, &[7], &[], &[owner(1, &resources), eligible(2)]).unwrap();
        assert_eq!(result.state, State::Blocked);
        assert_eq!(result.signatures(), 1);
    }
}

#[test]
fn tally_readiness_two_routes_exhaustive_public_evidence_and_retirement() {
    // Every subset of four retired authors and every independently received
    // group contribution: a completed route always wins, and blockers cannot
    // erase a verified cell or be bypassed by unioning the other group's cells.
    for retired in 0u32..16 {
        let owners = (1..5)
            .map(|s| {
                if retired & (1 << (s - 1)) != 0 {
                    unavailable(s)
                } else {
                    eligible(s)
                }
            })
            .collect::<Vec<_>>();
        for received in 0u32..16 {
            let cells = [(7, 1), (7, 2), (25, 3), (25, 4)]
                .into_iter()
                .enumerate()
                .filter_map(|(i, c)| (received & (1 << i) != 0).then_some(c))
                .collect::<Vec<_>>();
            let a_complete = received & 3 == 3;
            let b_complete = received & 12 == 12;
            let a_possible = (retired & 3) & !(received & 3) == 0;
            let b_possible = (retired & 12) & !(received & 12) == 0;
            let result = reduce(5, 3, 0, &[7, 25], &cells, &owners).unwrap();
            let expected = if a_complete || b_complete {
                State::ContributionsComplete
            } else if a_possible || b_possible {
                State::Pending
            } else {
                State::Blocked
            };
            assert_eq!(
                result.state, expected,
                "retired={retired} received={received}"
            );
        }
    }
}

#[test]
fn tally_readiness_duplicate_evidence_is_idempotent_and_invalid_shapes_refuse() {
    let authors = [eligible(1), eligible(2)];
    assert_eq!(
        reduce(3, 3, 0, &[7], &[(7, 1)], &authors),
        reduce(3, 3, 0, &[7], &[(7, 1), (7, 1)], &authors)
    );
    assert_eq!(reduce(21, 3, 0, &[7], &[], &[]), Err(Error::Bounds));
    assert_eq!(reduce(3, 3, 3, &[7], &[], &[]), Err(Error::Bounds));
    assert_eq!(reduce(3, 3, 0, &[], &[], &[]), Err(Error::Bounds));
    assert_eq!(reduce(3, 3, 0, &[7, 7], &[], &[]), Err(Error::Binding));
    assert_eq!(reduce(3, 3, 0, &[15], &[], &[]), Err(Error::Binding));
}
