//! Keep frequently changing relay bookkeeping off the pages holding signed
//! formation records and the recovery archive. The transfer format stays whole.
use super::*;

pub(crate) const SNAPSHOT_LIMIT: usize = 8 * 1024 * 1024;

pub(crate) struct StoredSnapshot {
    pub evidence: Vec<u8>,
    pub schedule: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Schedule {
    clock: u64,
    publications: Vec<(u64, usize)>,
    originals: Vec<(u64, u32)>,
    receipt_next: u64,
    receipt_offset: usize,
    quota_retry: Option<u64>,
}

impl Snapshot {
    pub(super) fn stored(&self) -> Result<StoredSnapshot, Error> {
        use std::mem::take;
        let mut evidence = self.clone();
        let schedule = Schedule {
            clock: take(&mut evidence.clock),
            publications: take(&mut evidence.publications),
            originals: evidence
                .originals
                .iter_mut()
                .map(|r| (take(&mut r.next), take(&mut r.attempts)))
                .collect(),
            receipt_next: take(&mut evidence.receipt_next),
            receipt_offset: take(&mut evidence.receipt_offset),
            quota_retry: take(&mut evidence.quota_retry),
        };
        let evidence = serde_json::to_vec(&evidence).map_err(|_| Error::Storage)?;
        let schedule = serde_json::to_vec(&schedule).map_err(|_| Error::Storage)?;
        // Preserve the bound on the complete snapshot, including near-limit
        // records whose two on-disk parts have a few extra field names.
        if evidence.len() + schedule.len() > SNAPSHOT_LIMIT
            && serde_json::to_vec(self).map_err(|_| Error::Storage)?.len() > SNAPSHOT_LIMIT
        {
            return Err(Error::Bounds);
        }
        Ok(StoredSnapshot { evidence, schedule })
    }
}

impl StoredSnapshot {
    pub(crate) fn complete(&self) -> Result<Vec<u8>, Error> {
        let mut state: Snapshot =
            serde_json::from_slice(&self.evidence).map_err(|_| Error::Storage)?;
        let timing: Schedule =
            serde_json::from_slice(&self.schedule).map_err(|_| Error::Storage)?;
        if state.originals.len() != timing.originals.len() {
            return Err(Error::Storage);
        }
        for (r, (next, attempts)) in state.originals.iter_mut().zip(timing.originals) {
            r.next = next;
            r.attempts = attempts;
        }
        state.clock = timing.clock;
        state.publications = timing.publications;
        state.receipt_next = timing.receipt_next;
        state.receipt_offset = timing.receipt_offset;
        state.quota_retry = timing.quota_retry;
        let bytes = serde_json::to_vec(&state).map_err(|_| Error::Storage)?;
        if bytes.len() > SNAPSHOT_LIMIT {
            return Err(Error::Bounds);
        }
        Ok(bytes)
    }
}
