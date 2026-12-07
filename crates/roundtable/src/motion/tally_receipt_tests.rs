use super::*;
use rusqlite::hooks::{AuthContext, Authorization};
use std::sync::atomic::{AtomicUsize, Ordering};

// The write has already returned its original durable receipt. Remove access
// to its file and deny every SQL statement only while adopting that receipt.
// Restore both before any subsequent signing gate or public recovery read.
pub(super) fn without_store_io<T>(f: &Fixture, adopt: impl FnOnce() -> T) -> T {
    let statements = Arc::new(AtomicUsize::new(0));
    let observed = statements.clone();
    f.ledger
        .borrow()
        .connection()
        .authorizer(Some(move |_: AuthContext<'_>| {
            observed.fetch_add(1, Ordering::SeqCst);
            Authorization::Deny
        }))
        .unwrap();
    let held = f.layout.log.with_extension("receipt-only");
    std::fs::rename(&f.layout.log, &held).unwrap();
    let result = adopt();
    std::fs::rename(&held, &f.layout.log).unwrap();
    f.ledger
        .borrow()
        .connection()
        .authorizer(None::<fn(AuthContext<'_>) -> Authorization>)
        .unwrap();
    assert_eq!(
        statements.load(Ordering::SeqCst),
        0,
        "receipt adoption attempted SQL"
    );
    result
}

fn projection(f: &Fixture) -> Vec<(Vec<u8>, i64, i64, i64)> {
    let ledger = f.ledger.borrow();
    let mut query = ledger
        .connection()
        .prepare("SELECT txid, approved, fenced, attention FROM temp.journal_musig2 ORDER BY txid")
        .unwrap();
    query
        .query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
}

#[test]
fn original_private_receipts_adopt_without_sql_or_journal_reads() {
    for scheme in [Scheme::Musig2, Scheme::Frost] {
        let (n, t) = if scheme == Scheme::Musig2 {
            (2, 2)
        } else {
            (3, 2)
        };
        let f = Fixture::new(scheme, n, t, 2);
        let (_writer, mut private) = f.confirmed_private().unwrap();
        let domain = f.domain();
        let source = factory(&f.rig, 1);
        let capture = private_entry_observer::Capture::start();
        let id = f
            .checked
            .plan(1, &own_groups(&f.checked, 1))
            .unwrap()
            .id()
            .unwrap();
        let components = f
            .ledger
            .borrow()
            .fixed_act(id)
            .unwrap()
            .tally
            .unwrap()
            .components
            .len();
        let before = projection(&f);
        assert!(!before.is_empty());
        for ordinal in 0..components {
            let pending = private
                .prepare_enter(
                    &mut f.ledger.borrow_mut(),
                    &f.checked,
                    &chain_view(100, &[100]),
                )
                .unwrap();
            let written = std::thread::spawn(move || pending.write()).join().unwrap();
            let entered = without_store_io(&f, || {
                private.complete_enter(&mut f.ledger.borrow_mut(), written)
            })
            .unwrap();
            assert_eq!(capture.entries().len(), ordinal);
            assert_eq!(projection(&f), before);
            let computed = private
                .compute(
                    &f.ledger.borrow(),
                    &f.checked,
                    Signer {
                        source: &source,
                        domain: &domain,
                    },
                    &chain_view(100, &[100]),
                    entered,
                )
                .unwrap();
            let pending = private
                .prepare_save(&mut f.ledger.borrow_mut(), computed)
                .unwrap();
            let written = std::thread::spawn(move || pending.write()).join().unwrap();
            let complete = without_store_io(&f, || {
                let saved = written
                    .complete(&mut f.ledger.borrow_mut())
                    .map_err(|failure| failure.error)?;
                private.accept_saved_component(&mut f.ledger.borrow_mut(), saved)
            })
            .unwrap();
            assert_eq!(complete, ordinal + 1 == components);
            assert_eq!(projection(&f), before);
            assert_eq!(
                f.ledger
                    .borrow()
                    .fixed_act(id)
                    .unwrap()
                    .tally
                    .unwrap()
                    .saved
                    .len(),
                ordinal + 1
            );
            assert_eq!(capture.entries().len(), ordinal + 1);
        }
        assert!(tally_signing::recover_complete(
            &mut f.ledger.borrow_mut(),
            &f.checked,
            1,
            &own_groups(&f.checked, 1)
        )
        .unwrap()
        .is_some());
        assert_eq!(capture.entries().len(), components);
    }
}

#[test]
fn saved_continuation_refuses_an_intervening_durable_stop_without_store_io() {
    let f = Fixture::new(Scheme::Musig2, 2, 2, 2);
    let (_writer, mut private) = f.confirmed_private().unwrap();
    let domain = f.domain();
    let source = factory(&f.rig, 1);
    let capture = private_entry_observer::Capture::start();
    let entered = private
        .enter(
            &mut f.ledger.borrow_mut(),
            &f.checked,
            &chain_view(100, &[100]),
        )
        .unwrap();
    let computed = private
        .compute(
            &f.ledger.borrow(),
            &f.checked,
            Signer {
                source: &source,
                domain: &domain,
            },
            &chain_view(100, &[100]),
            entered,
        )
        .unwrap();
    let pending = private
        .prepare_save(&mut f.ledger.borrow_mut(), computed)
        .unwrap();
    let written = std::thread::spawn(move || pending.write()).join().unwrap();
    let saved = without_store_io(&f, || written.complete(&mut f.ledger.borrow_mut()))
        .unwrap_or_else(|failure| panic!("save failed: {:?}", failure.error));
    let txid = f.checked.manifest.proposal.txid().unwrap();
    f.ledger.borrow_mut().stop_payment_work(&txid).unwrap();
    assert!(without_store_io(&f, || private
        .accept_saved_component(&mut f.ledger.borrow_mut(), saved))
    .is_err());
    assert!(private
        .prepare_enter(
            &mut f.ledger.borrow_mut(),
            &f.checked,
            &chain_view(100, &[100])
        )
        .is_err());
    let id = f
        .checked
        .plan(1, &own_groups(&f.checked, 1))
        .unwrap()
        .id()
        .unwrap();
    assert_eq!(
        f.ledger
            .borrow()
            .fixed_act(id)
            .unwrap()
            .tally
            .unwrap()
            .saved
            .len(),
        1
    );
    assert_eq!(capture.entries().len(), 1);
}

#[test]
fn adopting_an_entry_does_not_replace_the_precompute_storage_gate() {
    let f = Fixture::new(Scheme::Musig2, 2, 2, 1);
    let (_writer, mut private) = f.confirmed_private().unwrap();
    let domain = f.domain();
    let source = factory(&f.rig, 1);
    let capture = private_entry_observer::Capture::start();
    let pending = private
        .prepare_enter(
            &mut f.ledger.borrow_mut(),
            &f.checked,
            &chain_view(100, &[100]),
        )
        .unwrap();
    let written = std::thread::spawn(move || pending.write()).join().unwrap();
    let result = without_store_io(&f, || {
        let entered = private.complete_enter(&mut f.ledger.borrow_mut(), written)?;
        // The durable receipt can be folded, but a missing journal is still
        // refused by the existing fresh read before scalar invocation.
        private.compute(
            &f.ledger.borrow(),
            &f.checked,
            Signer {
                source: &source,
                domain: &domain,
            },
            &chain_view(100, &[100]),
            entered,
        )
    });
    assert!(result.is_err());
    assert!(capture.entries().is_empty());
    assert!(private
        .prepare_enter(
            &mut f.ledger.borrow_mut(),
            &f.checked,
            &chain_view(100, &[100])
        )
        .is_err());
}
