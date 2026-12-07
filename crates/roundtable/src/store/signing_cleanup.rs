//! Original-opening proof cleanup. Protection covers whole execution IDs, and
//! every bounded native turn validates the same journal/SQL revision.
use super::*;
use roundtable_core::store::blob_cleanup::Protection;
use std::task::Poll;

pub(crate) struct SigningCleanup {
    owner: Arc<Barriers>,
    // Other orderings wait until this cleanup is dropped.
    _hold: crate::store::orderings::BarrierHold,
    read: protocol_read::Read<Protection>,
    files: Option<crate::store::signing_blobs::Cleanup>,
    _lease: Arc<crate::store::lease::Lease>,
    failed: bool,
}
impl Ledger {
    pub(crate) fn start_signing_cleanup(&self) -> Result<SigningCleanup, LedgerError> {
        let read = self.protocol_read(|ledger| {
            ledger.with_journal_index(|i| {
                let mut known = i.fixed_acts.owners();
                known.extend(i.frost_formation.owners());
                known.extend(i.nonce_domains.domains.values().map(|r| r.sealed.execution));
                known.extend(i.tally_checkpoints.references().map(|r| r.execution));
                known.extend(i.tally_supply.references().map(|r| r.execution));
                known.extend(i.admission.live_refs().iter().map(|r| r.execution));
                Ok(Protection::new(known))
            })
        })?;
        let files = if crate::os::fs::exists(&self.signing_path).map_err(|_| LedgerError::Io)? {
            Some(self.signing_blobs(false)?.start_cleanup()?)
        } else {
            None
        };
        Ok(SigningCleanup {
            _hold: self.barriers.hold(),
            owner: self.barriers.clone(),
            read,
            files,
            _lease: self.store.lease.clone(),
            failed: false,
        })
    }
}
impl SigningCleanup {
    pub(crate) fn step(&mut self, ledger: &Ledger) -> Result<Poll<()>, LedgerError> {
        if !Arc::ptr_eq(&self.owner, &ledger.barriers) {
            return Err(LedgerError::StaleProposal);
        }
        if self.failed {
            return Err(LedgerError::ReopenRequired);
        }
        let result = self
            .read
            .current(ledger)
            .and_then(|protection| match &mut self.files {
                Some(files) => files.step(protection),
                None => Ok(Poll::Ready(())),
            });
        if result.is_err() {
            self.failed = true;
            ledger.require_reopen();
            return Err(LedgerError::ReopenRequired);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::signing_blobs::Kind;
    struct Fixed;
    impl Entropy for Fixed {
        fn fill(&mut self, out: &mut [u8]) -> Option<()> {
            out.fill(81);
            Some(())
        }
    }
    fn setup() -> (std::path::PathBuf, StoreLayout, Ledger) {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cleanup-owner-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        crate::os::fs::create_dir(&path).unwrap();
        let layout = StoreLayout::beside(&path, "member");
        let ledger = Ledger::open(&layout, &mut Fixed).unwrap();
        (path, layout, ledger)
    }
    fn orphan(ledger: &Ledger) -> std::path::PathBuf {
        let blobs = ledger.signing_blobs(true).unwrap();
        let (r, bytes) = blobs
            .encode([3; 32], Kind::FormationStage, b"orphan")
            .unwrap();
        blobs.install(&r, &bytes).unwrap();
        ledger
            .signing_path
            .join("objects")
            .join(crate::socket::event::lower_hex(&r.digest))
    }
    #[test]
    fn proof_cleanup_ledger_rejects_stale_revision_before_unlink_and_keeps_failure_sticky() {
        let (path, _, ledger) = setup();
        let file = orphan(&ledger);
        let mut cleanup = ledger.start_signing_cleanup().unwrap();
        ledger
            .connection()
            .execute_batch(
                "CREATE TEMP TABLE cleanup_mutation(n);INSERT INTO cleanup_mutation VALUES(1);",
            )
            .unwrap();
        assert!(matches!(
            cleanup.step(&ledger),
            Err(LedgerError::ReopenRequired)
        ));
        assert!(file.exists());
        assert!(matches!(
            ledger.ensure_usable(),
            Err(LedgerError::ReopenRequired)
        ));
        assert!(matches!(
            cleanup.step(&ledger),
            Err(LedgerError::ReopenRequired)
        ));
        drop(cleanup);
        drop(ledger);
        crate::os::fs::remove_dir_all(path).unwrap();
    }
    /// A write that started between cleanup steps made the cleanup's
    /// protection read stale, which is fatal by design, so the store then
    /// required a reopen (seen when a proposal review recorded its visit
    /// during a Tally checkpoint's cleanup). While a cleanup is alive the
    /// ledger refuses to start an ordering; the cleanup finishes, the store
    /// stays usable, and the write runs afterwards.
    #[test]
    fn proof_cleanup_holds_other_orderings_until_it_finishes() {
        use bitcoin::hashes::Hash;
        let (path, _, mut ledger) = setup();
        let file = orphan(&ledger);
        let txid = bitcoin::Txid::from_byte_array([7; 32]);
        let mut cleanup = ledger.start_signing_cleanup().unwrap();
        assert!(cleanup.step(&ledger).unwrap().is_pending());
        assert_eq!(ledger.mark_proposal_live(&txid), Err(LedgerError::Pending));
        assert!(ledger.ensure_usable().is_ok());
        while cleanup.step(&ledger).unwrap().is_pending() {}
        assert!(!file.exists());
        assert!(ledger.ensure_usable().is_ok());
        drop(cleanup);
        assert_eq!(ledger.mark_proposal_live(&txid), Ok(()));
        drop(ledger);
        crate::os::fs::remove_dir_all(path).unwrap();
    }
    #[test]
    fn proof_cleanup_ledger_rejects_other_opening_without_consuming_original_job() {
        let (path, _, ledger) = setup();
        let file = orphan(&ledger);
        let (other_path, _, other) = setup();
        let mut cleanup = ledger.start_signing_cleanup().unwrap();
        assert!(matches!(
            cleanup.step(&other),
            Err(LedgerError::StaleProposal)
        ));
        assert!(other.ensure_usable().is_ok());
        assert!(file.exists());
        while cleanup.step(&ledger).unwrap().is_pending() {}
        assert!(!file.exists());
        assert!(ledger.ensure_usable().is_ok());
        drop(cleanup);
        drop(ledger);
        drop(other);
        crate::os::fs::remove_dir_all(path).unwrap();
        crate::os::fs::remove_dir_all(other_path).unwrap();
    }
    #[test]
    fn proof_cleanup_job_retains_original_history_lease_until_explicit_release() {
        let (path, layout, ledger) = setup();
        let file = orphan(&ledger);
        let cleanup = ledger.start_signing_cleanup().unwrap();
        drop(ledger);
        assert!(Ledger::open(&layout, &mut Fixed).is_err());
        assert!(file.exists());
        drop(cleanup);
        let reopened = Ledger::open(&layout, &mut Fixed).unwrap();
        assert!(!file.exists());
        drop(reopened);
        crate::os::fs::remove_dir_all(path).unwrap();
    }
}
