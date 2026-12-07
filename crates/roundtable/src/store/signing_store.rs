//! Protected blob storage for the wallet coordinator.
use super::*;
use crate::store::signing_blobs::Blobs;

impl Ledger {
    pub(super) fn signing_blobs(&self, create: bool) -> Result<Blobs, LedgerError> {
        self.ensure_usable()?;
        #[cfg(test)]
        return Blobs::open_with_limits(
            &self.signing_path,
            self.store.install,
            create,
            self.signing_limits,
        );
        #[cfg(not(test))]
        Blobs::open(&self.signing_path, self.store.install, create)
    }
    pub(super) fn validate_signing_blobs(&self) -> Result<(), LedgerError> {
        let admissions = self.with_journal_index(|i| Ok(i.admission.live_refs()))?;
        match crate::os::fs::symlink_metadata(&self.signing_path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && admissions.is_empty() => {
                return Ok(())
            }
            Err(_) => return Err(LedgerError::Io),
            Ok(_) => {}
        }
        let blobs = self.signing_blobs(false)?;
        blobs.usage()?;
        for reference in admissions {
            blobs.read(&reference)?;
        }
        Ok(())
    }
    pub(super) fn cleanup_unprepared_signing(&mut self) -> Result<(), LedgerError> {
        // Synchronous compatibility callers drain the same bounded adapter.
        // Async completion owners retain this job and call one step per turn.
        let mut cleanup = self.start_signing_cleanup()?;
        while cleanup.step(self)?.is_pending() {}
        Ok(())
    }
}
