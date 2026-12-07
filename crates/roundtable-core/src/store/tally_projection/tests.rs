use super::*;

#[test]
fn projection_rows_bind_absence_columns_table_scope_and_order() {
    let scope = Scope::Session {
        policy: [1; 32],
        owner: 2,
    };
    let key = RowKey {
        table: Table::SessionScope,
        id: scope.id().unwrap(),
    };
    let charge = RowKey {
        table: Table::Charge,
        id: key.id,
    };
    let mut a = Rows::new(scope).unwrap();
    a.insert(key, Some(Value::session([1; 32], 2, false).unwrap()))
        .unwrap();
    a.insert(charge, None).unwrap();
    let mut b = Rows::new(scope).unwrap();
    b.insert(charge, None).unwrap();
    b.insert(key, Some(Value::session([1; 32], 2, false).unwrap()))
        .unwrap();
    assert_eq!(a.digest(), b.digest());
    b.replace(charge, Some(Value::charge(2, 0).unwrap()))
        .unwrap();
    assert_ne!(a.digest(), b.digest());
    b = a.clone();
    b.replace(key, Some(Value::session([1; 32], 2, true).unwrap()))
        .unwrap();
    assert_ne!(a.digest(), b.digest());
    assert_eq!(a.insert(key, None), Err(Error::Binding));
    assert_eq!(
        a.replace(key, Some(Value::charge(2, 1024).unwrap())),
        Err(Error::Binding)
    );
    assert_eq!(
        a.replace(
            RowKey {
                table: Table::Charge,
                id: [7; 32]
            },
            None
        ),
        Err(Error::Binding)
    );
    let mut other = Rows::new(Scope::Session {
        policy: [2; 32],
        owner: 2,
    })
    .unwrap();
    other
        .insert(key, Some(Value::session([1; 32], 2, false).unwrap()))
        .unwrap();
    other.insert(charge, None).unwrap();
    assert_ne!(a.digest(), other.digest());
}

#[test]
fn projection_bounds_precede_growth_and_hashing() {
    let mut rows = Rows::new(Scope::Session {
        policy: [1; 32],
        owner: 1,
    })
    .unwrap();
    for n in 0..MAX_ROWS {
        rows.insert(
            RowKey {
                table: Table::Charge,
                id: [n as u8; 32],
            },
            None,
        )
        .unwrap();
    }
    assert_eq!(
        rows.insert(
            RowKey {
                table: Table::Charge,
                id: [255; 32]
            },
            None
        ),
        Err(Error::Bounds)
    );
    assert_eq!(
        Value::head([2; 32], &vec![0; crate::limits::MAX_EVENT_BYTES + 1]),
        Err(Error::Bounds)
    );
    assert_eq!(
        Value::inventory([1; 32], 1, 2, &vec![0; MAX_STATE + 1]),
        Err(Error::Bounds)
    );
    assert_eq!(
        Scope::Inventory {
            policy: [1; 32],
            owner: 2,
            proposer: 2
        }
        .validate(),
        Err(Error::Binding)
    );
}

#[test]
fn projection_plan_separates_no_change_transaction_outcome_and_exact_request() {
    let scope = Scope::Inventory {
        policy: [1; 32],
        owner: 1,
        proposer: 0,
    };
    let key = RowKey {
        table: Table::Inventory,
        id: scope.id().unwrap(),
    };
    let mut before = Rows::new(scope).unwrap();
    before.insert(key, None).unwrap();
    let duplicate = Plan::new(
        b"seal",
        &before,
        &before,
        Intake::Duplicate,
        Mutation::NoChange,
    )
    .unwrap();
    assert!(Fact::Unchanged(duplicate).validate().is_ok());
    assert_eq!(Fact::Committed(duplicate).validate(), Err(Error::Binding));
    let full = Plan::new(b"seal", &before, &before, Intake::Full, Mutation::NoChange).unwrap();
    assert_ne!(full.digest(), duplicate.digest());
    let repeated_update = Plan::new(
        b"seal",
        &before,
        &before,
        Intake::Full,
        Mutation::Transaction,
    )
    .unwrap();
    assert!(Fact::Committed(repeated_update).validate().is_ok());
    assert_ne!(full.digest(), repeated_update.digest());
    let mut after = before.clone();
    after
        .replace(
            key,
            Some(Value::inventory([1; 32], 1, 0, b"state").unwrap()),
        )
        .unwrap();
    assert_eq!(
        Plan::new(b"seal", &before, &after, Intake::Added, Mutation::NoChange),
        Err(Error::Binding)
    );
    let changed = Plan::new(
        b"seal",
        &before,
        &after,
        Intake::Added,
        Mutation::Transaction,
    )
    .unwrap();
    assert_ne!(
        changed.digest(),
        Plan::new(
            b"seal\0",
            &before,
            &after,
            Intake::Added,
            Mutation::Transaction
        )
        .unwrap()
        .digest()
    );
    after
        .insert(
            RowKey {
                table: Table::Charge,
                id: key.id,
            },
            None,
        )
        .unwrap();
    assert_eq!(
        Plan::new(
            b"seal",
            &before,
            &after,
            Intake::Added,
            Mutation::Transaction
        ),
        Err(Error::Binding)
    );
}
