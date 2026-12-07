use super::*;
use crate::store::resource_budget::{Budget, BudgetError, Owner, Priority, MIB};

#[test]
fn maximum_payment_fits_after_optional_sql_and_recovery_reserve() {
    // Existing optional traffic keeps its 56 MiB ceiling. A maximum payment
    // must fit alongside the original 8 MiB recovery margin, for every seat.
    for author in 0..20 {
        let c = Capacity {
            wallet: [1; 32],
            configuration: [2; 32],
            txid: [3; 32],
            author,
            members: 20,
            assigned: Default::default(),
            roots: Default::default(),
        };
        assert!(c.valid());
        let mut charge = initial_charge(&c);
        charge.sql_bytes += super::super::admission::LOCAL_ACTION_SQL_RESERVE;
        assert_eq!(charge.sql_bytes, 62_939_648);
        let mut budget = Budget::default();
        budget
            .admit(
                Owner::Legacy,
                Priority::Protected,
                Charge {
                    sql_bytes: 56 * MIB,
                    ..Charge::default()
                },
                20,
            )
            .unwrap();
        let before = budget.clone();
        assert_eq!(
            budget.admit(
                Owner::Peer(1),
                Priority::OptionalPeer,
                Charge {
                    sql_bytes: 1,
                    ..Charge::default()
                },
                20
            ),
            Err(BudgetError::Exhausted)
        );
        assert_eq!(budget, before);
        budget
            .admit(
                Owner::Recovered,
                Priority::Protected,
                Charge {
                    sql_bytes: 8 * MIB,
                    ..Charge::default()
                },
                20,
            )
            .unwrap();
        budget
            .admit(Owner::Local, Priority::Protected, charge, 20)
            .unwrap();
        assert!(budget.sql.total <= 128 * MIB);
        // The hard limit applies even to protected work, with no partial
        // journal charge if its SQL byte cannot fit.
        budget
            .admit(
                Owner::Local,
                Priority::Protected,
                Charge {
                    sql_bytes: 128 * MIB - budget.sql.total,
                    ..Charge::default()
                },
                20,
            )
            .unwrap();
        let before = budget.clone();
        assert_eq!(
            budget.admit(
                Owner::Local,
                Priority::Protected,
                Charge {
                    journal_bytes: 1,
                    sql_bytes: 1,
                    ..Charge::default()
                },
                20
            ),
            Err(BudgetError::Exhausted)
        );
        assert_eq!(budget, before);
    }
}
