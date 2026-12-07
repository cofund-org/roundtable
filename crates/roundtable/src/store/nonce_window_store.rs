//! Protected-journal access for fixed nonce windows. Host claims are ordered by
//! the table layer; preflight runs before any irreversible marker change.
use super::*;
use crate::store::{
    nonce_windows::{Index, Record},
    proposal_journal::Record as Journal,
};

impl Ledger {
    pub(crate) fn nonce_windows(&self) -> Result<Index, LedgerError> {
        self.with_journal_index(|i| Ok(i.nonce_windows.clone()))
    }

    pub(crate) fn preflight_nonce_window(&self, record: &Record) -> Result<(), LedgerError> {
        self.reserve_journal_records(&[Journal::NonceWindow(record.clone())])
    }

    pub(crate) fn nonce_window_record(&mut self, record: Record) -> Result<(), LedgerError> {
        self.preflight_nonce_window(&record)?;
        self.append_journal_payload(
            &Journal::NonceWindow(record)
                .encode()
                .ok_or(LedgerError::Capacity)?,
        )
    }

    pub(crate) fn preflight_fixed_nonce(
        &self,
        act: [u8; 32],
        record: &Record,
    ) -> Result<(), LedgerError> {
        self.reserve_journal_records(&[Journal::FixedNonce {
            act,
            record: record.clone(),
        }])
    }

    pub(crate) fn fixed_nonce_record(
        &mut self,
        act: [u8; 32],
        record: Record,
    ) -> Result<(), LedgerError> {
        self.preflight_fixed_nonce(act, &record)?;
        self.append_journal_payload(
            &Journal::FixedNonce { act, record }
                .encode()
                .ok_or(LedgerError::Capacity)?,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::nonce_windows::{Claim, Retirement};

    #[test]
    fn fixed_window_records_fit_the_frame_and_reject_noncanonical_encodings() {
        let mut descriptor = crate::motion::nonce_window::fixture();
        descriptor.generation = u64::MAX;
        descriptor.scope.wallet = [255; 32];
        descriptor.scope.configuration = [255; 32];
        descriptor.installation = [255; 32];
        descriptor.salt = [255; 32];
        let id = descriptor.id();
        for record in [
            Record::AllocationInitialized,
            Record::Opened(descriptor),
            Record::Claimed {
                window: id,
                claim: Claim {
                    mask: u32::MAX,
                    owner: [255; 32],
                    transcript: [255; 32],
                },
            },
            Record::Skipped {
                window: id,
                mask: u32::MAX,
            },
            Record::Retired {
                window: id,
                reason: Retirement::MarkerInvalid,
            },
            Record::Cleaned { window: id },
        ] {
            let record = Journal::NonceWindow(record);
            let bytes = record.encode().unwrap();
            assert!(bytes.len() <= crate::store::log::MAX_PAYLOAD_BYTES);
            assert_eq!(Journal::decode(&bytes), Some(record));
            let mut unknown = bytes.clone();
            unknown[1] = 2;
            assert!(Journal::decode(&unknown).is_none());
            let mut trailing = bytes;
            trailing.push(b' ');
            assert!(Journal::decode(&trailing).is_none());
        }
    }
}
