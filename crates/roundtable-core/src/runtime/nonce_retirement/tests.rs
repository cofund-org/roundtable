use super::*;
fn window(retired: bool) -> Window {
    let mut descriptor = crate::motion::nonce_window::fixture();
    descriptor.installation = nonce_window::installation([9; 32], [7; 32]);
    Window {
        descriptor,
        claims: vec![],
        skipped: 0,
        retired: retired.then_some(Reason::MarkerMissing),
    }
}
fn removal(retired: bool) -> Retirement {
    let w = window(retired);
    Retirement::remove([9; 32], &w, &w.descriptor.scope).unwrap()
}
fn response(job: &mut Retirement, action: Action, value: Value) -> bool {
    let request = job.request().unwrap();
    assert_eq!(*request.action(), action);
    assert!(
        matches!(job.request(), Err(Error::State)),
        "cannot invoke the same phase twice"
    );
    job.apply(request.complete(value)).unwrap()
}
#[test]
fn nonce_retirement_removal_waits_for_park_and_durable_tombstone() {
    for marker in [None, Some(0), Some(7), Some(RETIRED), Some(u64::MAX)] {
        let mut job = removal(false);
        let id = window(false).descriptor.id();
        let key = window_key([9; 32], id);
        let retired = Record::Retired {
            window: id,
            reason: Reason::Local,
        };
        assert!(!response(
            &mut job,
            Action::Installation([9; 32]),
            Value::Binding([7; 32])
        ));
        assert!(!response(
            &mut job,
            Action::Preflight(retired.clone()),
            Value::Done
        ));
        assert!(!response(
            &mut job,
            Action::Read(key),
            Value::Counter(marker)
        ));
        if marker.is_some_and(|value| value < RETIRED) {
            assert!(!response(&mut job, Action::Park(key), Value::Done));
        }
        assert!(!response(&mut job, Action::Append(retired), Value::Done));
        assert!(!response(&mut job, Action::Remove(key), Value::Done));
        assert!(response(
            &mut job,
            Action::Append(Record::Cleaned { window: id }),
            Value::Done
        ));
        assert!(matches!(job.request(), Err(Error::State)));
    }
}
#[test]
fn nonce_retirement_recovery_parks_again_without_replaying_tombstone() {
    let mut job = removal(true);
    let id = window(true).descriptor.id();
    let key = window_key([9; 32], id);
    assert!(!response(
        &mut job,
        Action::Installation([9; 32]),
        Value::Binding([7; 32])
    ));
    assert!(!response(
        &mut job,
        Action::Read(key),
        Value::Counter(Some(3))
    ));
    assert!(!response(&mut job, Action::Park(key), Value::Done));
    assert!(!response(&mut job, Action::Remove(key), Value::Done));
    assert!(response(
        &mut job,
        Action::Append(Record::Cleaned { window: id }),
        Value::Done
    ));
}
#[test]
fn nonce_retirement_active_recovery_only_parks_existing_markers() {
    for value in [
        None,
        Some(0),
        Some(u32::MAX as u64),
        Some(RETIRED),
        Some(u64::MAX),
    ] {
        let id = window(false).descriptor.id();
        let key = window_key([9; 32], id);
        let mut job = Retirement::park([9; 32], id).unwrap();
        let raises = value.is_some_and(|v| v < RETIRED);
        assert_eq!(
            response(&mut job, Action::Read(key), Value::Counter(value)),
            !raises
        );
        if raises {
            assert!(response(&mut job, Action::Park(key), Value::Done));
        }
        assert!(
            matches!(job.request(), Err(Error::State)),
            "no removal, journal cleanup or reset after parking"
        );
    }
}
#[test]
fn nonce_retirement_rejects_foreign_same_bytes_at_each_phase() {
    let mut original = removal(false);
    let mut foreign = removal(false);
    loop {
        let request = original.request().unwrap();
        let other = foreign.request().unwrap();
        assert_eq!(request.action(), other.action());
        let value = match other.action() {
            Action::Installation(_) => Value::Binding([7; 32]),
            Action::Read(_) => Value::Counter(Some(0)),
            _ => Value::Done,
        };
        assert_eq!(original.apply(other.complete(value)), Err(Error::Reply));
        let value = match request.action() {
            Action::Installation(_) => Value::Binding([7; 32]),
            Action::Read(_) => Value::Counter(Some(0)),
            _ => Value::Done,
        };
        if original.apply(request.complete(value)).unwrap() {
            break;
        }
        // A discarded foreign request never makes that operation reusable.
        assert!(matches!(foreign.request(), Err(Error::State)));
        // Independently reach the original's current phase with a new operation.
        foreign = removal(false);
        while foreign.stage != original.stage {
            let request = foreign.request().unwrap();
            let value = match request.action() {
                Action::Installation(_) => Value::Binding([7; 32]),
                Action::Read(_) => Value::Counter(Some(0)),
                _ => Value::Done,
            };
            foreign.apply(request.complete(value)).unwrap();
        }
    }
}
#[test]
fn nonce_retirement_wrong_installation_or_malformed_reply_is_terminal() {
    for value in [
        Value::Binding([8; 32]),
        Value::Binding([0; 32]),
        Value::Done,
        Value::Counter(None),
    ] {
        let mut job = removal(false);
        let request = job.request().unwrap();
        assert!(job.apply(request.complete(value)).is_err());
        assert!(matches!(job.request(), Err(Error::State)));
    }
    let w = window(false);
    let mut scope = w.descriptor.scope.clone();
    scope.wallet = [8; 32];
    assert!(matches!(
        Retirement::remove([9; 32], &w, &scope),
        Err(Error::WrongScope)
    ));
}
