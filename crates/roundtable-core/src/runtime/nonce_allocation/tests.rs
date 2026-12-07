use super::*;
fn fresh(index: &Index) -> Allocation {
    let d = crate::motion::nonce_window::fixture();
    Allocation::new([9; 32], index, d.scope, d.salt, d.count).unwrap()
}
fn respond(job: &mut Allocation, expected: Action, value: Value) -> Option<Descriptor> {
    let request = job.request().unwrap();
    assert_eq!(*request.action(), expected);
    assert!(
        matches!(job.request(), Err(Error::State)),
        "cannot issue the effect twice"
    );
    job.apply(request.complete(value)).unwrap()
}
fn installation(job: &mut Allocation) {
    assert!(respond(job, Action::Installation([9; 32]), Value::Binding([7; 32])).is_none());
}
#[test]
fn nonce_allocation_orders_preflight_consume_record_and_final_marker() {
    let mut job = fresh(&Index::default());
    installation(&mut job);
    let key = allocation_key([9; 32]);
    assert!(respond(&mut job, Action::ReadAllocation(key), Value::Counter(None)).is_none());
    assert!(respond(&mut job, Action::InitializeAllocation(key), Value::Done).is_none());
    assert!(respond(
        &mut job,
        Action::Append(Record::AllocationInitialized),
        Value::Done
    )
    .is_none());
    assert!(respond(
        &mut job,
        Action::ReadAllocation(key),
        Value::Counter(Some(0))
    )
    .is_none());
    let mut d = crate::motion::nonce_window::fixture();
    d.installation = nonce_window::installation([9; 32], [7; 32]);
    d.generation = 1;
    assert!(respond(
        &mut job,
        Action::Preflight(Record::Opened(d.clone())),
        Value::Done
    )
    .is_none());
    assert!(respond(
        &mut job,
        Action::Consume {
            key,
            previous: 0,
            next: 1
        },
        Value::Done
    )
    .is_none());
    let window = window_key([9; 32], d.id());
    assert!(respond(&mut job, Action::ReadWindow(window), Value::Counter(None)).is_none());
    assert!(respond(
        &mut job,
        Action::Append(Record::Opened(d.clone())),
        Value::Done
    )
    .is_none());
    assert_eq!(
        respond(&mut job, Action::InitializeWindow(window), Value::Done),
        Some(d)
    );
    assert!(matches!(job.request(), Err(Error::State)));
}
#[test]
fn nonce_allocation_foreign_same_bytes_reply_cannot_advance_original() {
    let mut original = fresh(&Index::default());
    let mut foreign = fresh(&Index::default());
    let own = original.request().unwrap();
    let other = foreign.request().unwrap();
    assert_eq!(own.action(), other.action());
    assert_eq!(
        original.apply(other.complete(Value::Binding([7; 32]))),
        Err(Error::Reply)
    );
    assert!(original
        .apply(own.complete(Value::Binding([7; 32])))
        .unwrap()
        .is_none());
}
#[test]
fn nonce_allocation_missing_or_behind_initialized_counter_is_sticky() {
    for value in [None, Some(2)] {
        let mut index = Index::default();
        index.absorb(&Record::AllocationInitialized).unwrap();
        let mut d = crate::motion::nonce_window::fixture();
        d.installation = nonce_window::installation([9; 32], [7; 32]);
        d.generation = 3;
        index.absorb(&Record::Opened(d)).unwrap();
        let mut job = fresh(&index);
        installation(&mut job);
        let request = job.request().unwrap();
        assert_eq!(
            *request.action(),
            Action::ReadAllocation(allocation_key([9; 32]))
        );
        assert_eq!(
            job.apply(request.complete(Value::Counter(value))),
            Err(Error::State)
        );
        assert!(matches!(job.request(), Err(Error::State)));
    }
}
#[test]
fn nonce_allocation_unjournaled_marker_peak_is_preserved_and_overflow_refuses() {
    for peak in [9, u64::MAX] {
        let mut job = fresh(&Index::default());
        installation(&mut job);
        let key = allocation_key([9; 32]);
        assert!(respond(
            &mut job,
            Action::ReadAllocation(key),
            Value::Counter(Some(peak))
        )
        .is_none());
        assert!(respond(
            &mut job,
            Action::Append(Record::AllocationInitialized),
            Value::Done
        )
        .is_none());
        let request = job.request().unwrap();
        let result = job.apply(request.complete(Value::Counter(Some(peak))));
        if peak == u64::MAX {
            assert_eq!(result, Err(Error::Capacity));
        } else {
            assert!(result.unwrap().is_none());
            assert!(
                matches!(job.request().unwrap().action(), Action::Preflight(Record::Opened(d)) if d.generation == 10)
            );
        }
    }
}
#[test]
fn nonce_allocation_wrong_reply_or_zero_binding_never_yields_descriptor() {
    for value in [Value::Binding([0; 32]), Value::Done, Value::Counter(None)] {
        let mut job = fresh(&Index::default());
        let request = job.request().unwrap();
        assert_eq!(job.apply(request.complete(value)), Err(Error::State));
        assert!(matches!(job.request(), Err(Error::State)));
    }
}
#[test]
fn nonce_allocation_wrong_host_refuses_before_counter() {
    let mut index = Index::default();
    index.absorb(&Record::AllocationInitialized).unwrap();
    index
        .absorb(&Record::Opened(crate::motion::nonce_window::fixture()))
        .unwrap();
    let mut job = fresh(&index);
    let request = job.request().unwrap();
    assert_eq!(
        job.apply(request.complete(Value::Binding([7; 32]))),
        Err(Error::WrongScope)
    );
    assert!(matches!(job.request(), Err(Error::State)));
}
