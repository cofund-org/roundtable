//! Actual maximum-profile reservations; no approval or private signing.
use super::*;

#[test]
fn tally_maximum_capacity_reserves_once_reopens_and_refuses_a_competitor() {
    let (mut members, layouts, _, psbt) = setup_profile(20, 20, true);
    let (psbt, wallet) = largest_payment(&members, &psbt);
    let m = &mut members[0];
    let review = m
        .review_payment_at(&wallet, &psbt.serialize(), "maximum capacity", NOW)
        .unwrap();
    let txid = review.txid();
    let profile = m.fixed_profile(0, 32).unwrap();
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let windows = m.ledger.nonce_windows().unwrap();
    m.ledger
        .connection()
        .execute_batch("CREATE TABLE maximum_capacity_pressure(body BLOB NOT NULL) STRICT")
        .unwrap();
    let used = m
        .ledger
        .measured_resource_usage(20)
        .unwrap()
        .accounted
        .sql
        .total;
    m.ledger
        .connection()
        .execute(
            "INSERT INTO maximum_capacity_pressure VALUES(zeroblob(?1))",
            [56 * 1024 * 1024 - used],
        )
        .unwrap();
    assert_eq!(
        m.ledger.preflight_optional_sql(1),
        Err(LedgerError::Capacity)
    );
    let journal = m.ledger.fixed_test_journal().journal_bytes();
    m.ledger.tally_proposal_capacity(&txid, &profile).unwrap();
    assert_eq!(m.ledger.fixed_test_journal().journal_bytes(), journal);
    assert!(m.ledger.fixed_capacity(&txid).unwrap().is_none());
    let capacity = m
        .ledger
        .fixed_prepare_signing_payment(txid, &profile, review.baseline_commitment, 0)
        .unwrap();
    assert_eq!(capacity.members, 20);
    assert!(capacity.assigned.is_empty());
    let usage = m.ledger.measured_resource_usage(20).unwrap();
    assert!(usage.accounted.sql.total > 64 * 1024 * 1024);
    assert!(usage.accounted.sql.total <= 128 * 1024 * 1024);
    assert!(m.ledger.exact_authorization(&txid).unwrap().is_none());
    m.ledger.checkpoint_journal_for_test().unwrap();
    restart(m, &layouts[0], "maximum-sql-capacity");
    assert_eq!(
        m.ledger.fixed_capacity(&txid).unwrap(),
        Some(capacity.clone())
    );
    let reopened = m.ledger.measured_resource_usage(20).unwrap();
    // Recovery may materialize additional SQL metadata. Charge those actual
    // rows separately; the same protected capacity must promise the same
    // remaining bytes, without granting an extra reservation on reopen.
    eprintln!("Maximum capacity reopen: actual_before={} actual_after={} accounted_before={} accounted_after={}",
        usage.measured_sql_bytes, reopened.measured_sql_bytes,
        usage.accounted.sql.total, reopened.accounted.sql.total);
    assert_eq!(
        reopened.accounted.sql.total - reopened.measured_sql_bytes,
        usage.accounted.sql.total - usage.measured_sql_bytes
    );
    assert_eq!(
        reopened.accounted.sql.peer_total,
        usage.accounted.sql.peer_total
    );
    assert!(reopened.accounted.sql.total <= 128 * 1024 * 1024);
    let before = m.ledger.fixed_test_journal().journal_bytes();
    // A hypothetical second payment needs its own whole reservation. It cannot
    // borrow the first one's promise; this preflight cannot create a payment.
    let other = Txid::from_byte_array([91; 32]);
    assert_eq!(
        m.ledger.tally_proposal_capacity(&other, &profile),
        Err(LedgerError::Capacity)
    );
    assert!(m.ledger.fixed_payment(&other).unwrap().is_none());
    assert_eq!(
        m.ledger
            .fixed_prepare_signing_payment(txid, &profile, review.baseline_commitment, 0)
            .unwrap(),
        capacity
    );
    assert_eq!(m.ledger.fixed_test_journal().journal_bytes(), before);
    assert_eq!(m.ledger.nonce_windows().unwrap(), windows);
    assert!(m.ledger.exact_authorization(&txid).unwrap().is_none());
    assert!(capture.entries().is_empty());
    cleanup(members, layouts);
}
