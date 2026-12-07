//! Signed formation policy projected into local proposal eligibility.
use super::*;
use crate::store::proposal_journal::Record;

impl Ledger {
    /// Bind a deterministic fixture policy using the production immutable ordering.
    #[cfg(any(test, feature = "test-support"))]
    pub fn select_proposal_configuration_for_test(
        &mut self,
        configuration: [u8; 32],
    ) -> Result<(), LedgerError> {
        self.select_proposal_policy(configuration)
    }

    pub(crate) fn current_configuration_id(&self) -> Result<Option<[u8; 32]>, LedgerError> {
        self.with_journal_index(|i| Ok(i.operating_policy))
    }
    pub(super) fn ensure_admission_ready(&self, txid: &Txid) -> Result<(), LedgerError> {
        let ready = self.with_journal_index(|i| {
            Ok(i.admission
                .primary_by_txid
                .get(&txid.to_byte_array())
                .and_then(|id| i.admission.get(id))
                .is_none_or(|ticket| ticket.phase == super::admission::Phase::Applied))
        })?;
        if ready {
            Ok(())
        } else {
            Err(LedgerError::ProposalIneligible)
        }
    }
    pub(crate) fn select_proposal_policy(
        &mut self,
        configuration: [u8; 32],
    ) -> Result<(), LedgerError> {
        self.check_durable()?;
        if configuration == [0; 32] {
            return Err(LedgerError::ContextMismatch);
        }
        let current = self.with_journal_index(|i| Ok(i.operating_policy))?;
        if let Some(old) = current {
            if old != configuration {
                return Err(LedgerError::ContextMismatch);
            }
        } else {
            let record = Record::OperatingPolicy { configuration };
            self.reserve_journal_records(&[record.clone()])?;
            self.append_journal_payload(&record.encode().ok_or(LedgerError::Capacity)?)?;
        }
        self.replay_operating_policy()
    }

    pub(super) fn replay_operating_policy(&self) -> Result<(), LedgerError> {
        self.transaction(|tx| self.record_log_length(tx, self.log_length()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::{absolute, transaction, Amount, Psbt, ScriptBuf, Transaction, TxIn, TxOut};
    struct Fixed;
    impl Entropy for Fixed {
        fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
            bytes.fill(61);
            Some(())
        }
    }
    fn layout(label: &str) -> StoreLayout {
        let path = std::env::temp_dir().join(format!("mdk-policy-{label}-{}", std::process::id()));
        let _ = crate::os::fs::remove_dir_all(&path);
        crate::os::fs::create_dir(&path).unwrap();
        StoreLayout::beside(&path, "member")
    }
    fn payment(locktime: u32) -> (Header, Vec<u8>) {
        let transaction = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::from_consensus(locktime),
            input: vec![TxIn::default()],
            output: vec![TxOut {
                value: Amount::from_sat(1000),
                script_pubkey: ScriptBuf::new(),
            }],
        };
        let header = Header {
            txid: transaction.compute_txid(),
            memo: String::new(),
            proposer_slot: 0,
            replaces: None,
        };
        (
            header,
            Psbt::from_unsigned_tx(transaction).unwrap().serialize(),
        )
    }
    #[test]
    fn untimed_policy_accepts_zero_future_and_date_locks_and_survives_reopen() {
        let layout = layout("untimed");
        let mut ledger = Ledger::open(&layout, &mut Fixed).unwrap();
        ledger.select_proposal_policy([1; 32]).unwrap();
        for lock in [0, 800_000, 500_000_000] {
            let (header, bytes) = payment(lock);
            ledger.prepare_motion(&header, &bytes).unwrap();
        }
        for lock in [0, 800_000, 500_000_000] {
            let (header, _) = payment(lock);
            let state = ledger.proposal_lifecycle(&header.txid).unwrap().unwrap();
            assert!(state.permits_signing());
        }
        let junk = Header {
            txid: Txid::from_byte_array([2; 32]),
            memo: String::new(),
            proposer_slot: 0,
            replaces: None,
        };
        ledger.prepare_motion(&junk, b"unparsed").unwrap();
        assert!(!ledger
            .proposal_lifecycle(&junk.txid)
            .unwrap()
            .unwrap()
            .permits_signing());
        drop(ledger);
        let ledger = Ledger::open(&layout, &mut Fixed).unwrap();
        assert_eq!(ledger.current_configuration_id().unwrap(), Some([1; 32]));
    }

    #[test]
    fn configuration_identity_is_immutable_and_survives_reopen() {
        let layout = layout("identity");
        let mut ledger = Ledger::open(&layout, &mut Fixed).unwrap();
        ledger.select_proposal_policy([3; 32]).unwrap();
        assert_eq!(
            ledger.select_proposal_policy([4; 32]),
            Err(LedgerError::ContextMismatch)
        );
        drop(ledger);
        let ledger = Ledger::open(&layout, &mut Fixed).unwrap();
        assert_eq!(ledger.current_configuration_id().unwrap(), Some([3; 32]));
    }
}
