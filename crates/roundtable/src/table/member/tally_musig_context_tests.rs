//! Repeated public derivations never replace current local coin evidence.
use super::*;
use std::cell::Cell;

struct CountedWallet {
    wallet: CrashWallet,
    reads: Cell<usize>,
}
impl WalletView for CountedWallet {
    fn resolve(&self, outpoint: &OutPoint) -> Option<ResolvedInput> {
        self.reads.set(self.reads.get() + 1);
        self.wallet.resolve(outpoint)
    }
}

#[test]
fn tally_musig_public_derivations_still_resolve_all_current_coins() {
    let (members, layouts, _, psbt) = setup_profile(20, 20, true);
    let (psbt, wallet) = largest_payment(&members, &psbt);
    let mut wallet = CountedWallet {
        wallet,
        reads: Cell::new(0),
    };
    let member = &members[1];
    let bytes = psbt.serialize();
    let before = member.ledger.fixed_test_journal().journal_bytes();
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let original = member.fixed_context(&wallet, &bytes, 0).unwrap();
    assert_eq!(wallet.reads.replace(0), 32);
    for _ in 0..3 {
        let current = member.fixed_context(&wallet, &bytes, 0).unwrap();
        assert_eq!(current.facts(), original.facts());
        assert_eq!(wallet.reads.replace(0), 32);
    }
    let last = wallet.wallet.0.pop().unwrap();
    assert!(matches!(
        member.fixed_context(&wallet, &bytes, 0),
        Err(SpendError::UnknownInput)
    ));
    assert_eq!(wallet.reads.replace(0), 32);
    wallet.wallet.0.push(last.clone());
    wallet.wallet.0[31].txout.value += Amount::from_sat(1);
    assert_ne!(
        member.fixed_context(&wallet, &bytes, 0).unwrap().facts(),
        original.facts()
    );
    wallet.wallet.0[31] = last.clone();
    wallet.wallet.0[31].derivation_index += 1;
    assert!(member.fixed_context(&wallet, &bytes, 0).is_err());
    wallet.wallet.0[31] = last;
    assert_eq!(
        member.fixed_context(&wallet, &bytes, 0).unwrap().facts(),
        original.facts()
    );
    assert_eq!(member.ledger.fixed_test_journal().journal_bytes(), before);
    assert!(capture.entries().is_empty());
    cleanup(members, layouts);
}

#[test]
#[ignore = "100 maximum public context observations; not whole-turn or G3 qualification"]
fn tally_musig_maximum_public_context_cost() {
    let (members, layouts, _, psbt) = setup_profile(20, 20, true);
    let (psbt, wallet) = largest_payment(&members, &psbt);
    let wallet = CountedWallet {
        wallet,
        reads: Cell::new(0),
    };
    let member = &members[1];
    let bytes = psbt.serialize();
    let journal = member.ledger.fixed_test_journal().journal_bytes();
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let start = Instant::now();
    let original = member.fixed_context(&wallet, &bytes, 0).unwrap();
    eprintln!(
        "MuSig public context cold: inputs=32 outputs=32 members=20 work_us={}",
        start.elapsed().as_micros()
    );
    assert_eq!(wallet.reads.replace(0), 32);
    for sample in 0..100 {
        let start = Instant::now();
        let context = member.fixed_context(&wallet, &bytes, 0).unwrap();
        let work = start.elapsed().as_micros();
        assert_eq!(context.facts(), original.facts());
        assert_eq!(wallet.reads.replace(0), 32);
        assert_eq!(member.ledger.fixed_test_journal().journal_bytes(), journal);
        assert!(capture.entries().is_empty());
        eprintln!("MuSig public context sample: sample={sample} inputs=32 outputs=32 members=20 work_us={work}");
    }
    cleanup(members, layouts);
}

fn cleanup(members: Vec<Member>, layouts: Vec<StoreLayout>) {
    drop(members);
    for layout in layouts {
        std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
    }
}
