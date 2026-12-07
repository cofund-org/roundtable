use super::*;
const STEPS: [Step; 6] = [
    Step::Validate,
    Step::SaveRecipe,
    Step::RestoreParticipant,
    Step::PublishContext,
    Step::OpenMember,
    Step::OpenSession,
];
fn progress(id: u8) -> Progress {
    Progress::new(OperationId::from_id([id; 32]).unwrap(), false)
}

#[test]
fn each_interruption_preserves_the_correct_outcome_and_late_completion() {
    for (index, step) in STEPS.into_iter().enumerate() {
        let mut p = progress(1);
        for earlier in &STEPS[..index] {
            let receipt = p.invoke(*earlier).unwrap();
            p.complete(receipt, true).unwrap();
        }
        let receipt = p.invoke(step).unwrap();
        assert_eq!(
            p.outcome(),
            if index == 0 {
                Outcome::NotStarted
            } else {
                Outcome::MayHaveStarted
            }
        );
        p.stop();
        assert!(matches!(p.invoke(step), Err(Error::Stopped)));
        p.complete(receipt, true).unwrap();
        assert_eq!(
            p.outcome(),
            match index {
                0 => Outcome::NotStarted,
                5 => Outcome::Completed,
                _ => Outcome::MayHaveStarted,
            }
        );
        assert!(matches!(
            p.invoke(step.next().unwrap_or(step)),
            Err(Error::Stopped)
        ));
    }
}
#[test]
fn failures_never_allow_retry_or_a_success_claim() {
    for (index, step) in STEPS.into_iter().enumerate() {
        let mut p = progress(1);
        for earlier in &STEPS[..index] {
            let receipt = p.invoke(*earlier).unwrap();
            p.complete(receipt, true).unwrap();
        }
        let receipt = p.invoke(step).unwrap();
        p.complete(receipt, false).unwrap();
        assert!(matches!(p.invoke(step), Err(Error::Stopped)));
        assert_ne!(p.outcome(), Outcome::Completed);
    }
}
#[test]
fn cannot_skip_double_invoke_or_splice_another_installations_receipt() {
    let mut p = progress(1);
    let mut other = progress(2);
    assert!(matches!(p.invoke(Step::OpenSession), Err(Error::Order)));
    let receipt = p.invoke(Step::Validate).unwrap();
    assert!(matches!(p.invoke(Step::Validate), Err(Error::Order)));
    let foreign = other.invoke(Step::Validate).unwrap();
    assert_eq!(p.complete(foreign, true), Err(Error::Receipt));
    p.complete(receipt, true).unwrap();
    assert!(matches!(p.invoke(Step::SaveRecipe), Err(Error::Stopped)));
}
#[test]
fn recovered_installation_is_never_not_started_even_before_validation() {
    let mut p = Progress::new(OperationId::from_id([1; 32]).unwrap(), true);
    assert_eq!(p.outcome(), Outcome::MayHaveStarted);
    let receipt = p.invoke(Step::Validate).unwrap();
    p.complete(receipt, false).unwrap();
    assert_eq!(p.outcome(), Outcome::MayHaveStarted);
}
#[test]
fn completed_installation_is_terminal() {
    let mut p = progress(1);
    for step in STEPS {
        let receipt = p.invoke(step).unwrap();
        p.complete(receipt, true).unwrap();
    }
    assert_eq!(p.outcome(), Outcome::Completed);
    assert!(matches!(p.invoke(Step::Validate), Err(Error::Order)));
    p.stop();
    assert_eq!(p.outcome(), Outcome::Completed);
}

#[test]
fn creation_retains_original_context_invocation_and_late_completion() {
    let steps = [Step::Validate, Step::PublishContext, Step::OpenSession];
    for stop_at in 0..steps.len() {
        let mut p = Progress::creation(OperationId::from_id([3; 32]).unwrap());
        assert!(matches!(p.invoke(Step::SaveRecipe), Err(Error::Order)));
        for step in &steps[..stop_at] {
            let receipt = p.invoke(*step).unwrap();
            p.complete(receipt, true).unwrap();
        }
        let receipt = p.invoke(steps[stop_at]).unwrap();
        p.stop();
        assert!(matches!(p.invoke(steps[stop_at]), Err(Error::Stopped)));
        p.complete(receipt, true).unwrap();
        assert_eq!(
            p.outcome(),
            match stop_at {
                0 => Outcome::NotStarted,
                1 => Outcome::MayHaveStarted,
                _ => Outcome::Completed,
            }
        );
        assert!(matches!(p.invoke(Step::Validate), Err(Error::Stopped)));
    }
}

#[test]
fn creation_cannot_skip_context_or_replay_a_failed_publication() {
    let mut p = Progress::creation(OperationId::from_id([4; 32]).unwrap());
    let receipt = p.invoke(Step::Validate).unwrap();
    p.complete(receipt, true).unwrap();
    assert!(matches!(p.invoke(Step::OpenSession), Err(Error::Order)));
    let receipt = p.invoke(Step::PublishContext).unwrap();
    p.complete(receipt, false).unwrap();
    assert_eq!(p.outcome(), Outcome::MayHaveStarted);
    assert!(matches!(
        p.invoke(Step::PublishContext),
        Err(Error::Stopped)
    ));
}
