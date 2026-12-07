//! Local presentation preference for retained proposals.
//!
//! Dismissal never changes lifecycle, signing, publication, reservations or
//! Bitcoin activity. The saved activity revision only marks later evidence;
//! receiving new evidence never restores a proposal automatically.

use bitcoin::hashes::Hash as _;
use bitcoin::Txid;
use rusqlite::{params, OptionalExtension as _};

use super::{Ledger, LedgerError};
use crate::store::proposals::{ClosureCause, ClosureNotice, ClosureNoticeSummary};

/// Local display state for one exact retained proposal.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ProposalDismissal {
    /// Whether the person hid this proposal on this device.
    pub dismissed: bool,
    /// Whether verified payment activity advanced after it was hidden.
    pub new_activity: bool,
}

impl Ledger {
    /// Read only unacknowledged closure notices still shown by this device.
    /// The high water remains global so acknowledgement continues to name the
    /// exact durable notice stream, including rows currently hidden locally.
    pub fn proposal_display_closure_notices(&self) -> Result<ClosureNoticeSummary, LedgerError> {
        self.ensure_usable()?;
        let (total_unacknowledged, high_water): (u64, u64) = self.store.connection.query_row(
            "SELECT (SELECT COUNT(*) FROM proposal_notices n JOIN proposal_state s ON s.txid=n.txid WHERE n.sequence>(SELECT notices_ack FROM proposal_policy WHERE singleton=1) AND s.dismissed=0),COALESCE(MAX(sequence),0) FROM proposal_notices",
            [], |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let mut query = self.store.connection.prepare(
            "SELECT n.sequence,n.txid,n.cause FROM proposal_notices n JOIN proposal_state s ON s.txid=n.txid WHERE n.sequence>(SELECT notices_ack FROM proposal_policy WHERE singleton=1) AND s.dismissed=0 ORDER BY n.sequence DESC LIMIT 8",
        )?;
        let recent = query
            .query_map([], |row| {
                let id: Vec<u8> = row.get(1)?;
                let cause: u8 = row.get(2)?;
                Ok((row.get::<_, u64>(0)?, id, cause))
            })?
            .map(|row| {
                let (sequence, id, cause) = row.map_err(|_| LedgerError::Io)?;
                Ok(ClosureNotice {
                    sequence,
                    txid: Txid::from_slice(&id).map_err(|_| LedgerError::Io)?,
                    cause: match cause {
                        0 => ClosureCause::Declines,
                        _ => return Err(LedgerError::ContextMismatch),
                    },
                })
            })
            .collect::<Result<Vec<_>, LedgerError>>()?;
        Ok(ClosureNoticeSummary {
            total_unacknowledged,
            high_water,
            recent,
        })
    }

    /// Read the device-local preference without changing proposal authority.
    pub fn proposal_dismissal(&self, txid: &Txid) -> Result<ProposalDismissal, LedgerError> {
        self.ensure_usable()?;
        let (dismissed, hidden_at, current): (bool, u64, u64) = self
            .store
            .connection
            .query_row(
                "SELECT dismissed<>0,dismissed_revision,activity_revision FROM proposal_state WHERE txid=?1",
                [txid.to_byte_array().as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?
            .ok_or(LedgerError::NoSuchMotion)?;
        Ok(ProposalDismissal {
            dismissed,
            new_activity: dismissed && current > hidden_at,
        })
    }

    /// Hide this exact proposal only in local proposal presentation. An
    /// idempotent repeat preserves an already-observed new-activity marker.
    pub fn hide_proposal(&mut self, txid: &Txid) -> Result<(), LedgerError> {
        let key = txid.to_byte_array();
        self.transaction(|tx| {
            let present: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM proposal_state s JOIN motions m ON m.txid=s.txid WHERE s.txid=?1)",
                    [key.as_slice()],
                    |row| row.get(0),
                )?;
            if !present {
                return Err(LedgerError::NoSuchMotion);
            }
            tx.execute(
                "UPDATE proposal_state SET dismissed=1,dismissed_revision=activity_revision WHERE txid=?1 AND dismissed=0",
                [key.as_slice()],
            )?;
            Ok(())
        })
    }

    /// Restore this exact proposal to local proposal presentation. Protocol
    /// state and any Bitcoin activity remain as they were while hidden.
    pub fn restore_proposal(&mut self, txid: &Txid) -> Result<(), LedgerError> {
        let key = txid.to_byte_array();
        self.transaction(|tx| {
            let changed = tx
                .execute(
                    "UPDATE proposal_state SET dismissed=0,dismissed_revision=0 WHERE txid=?1 AND dismissed=1 AND EXISTS(SELECT 1 FROM motions m WHERE m.txid=proposal_state.txid)",
                    params![key.as_slice()],
                )?;
            if changed == 0 {
                let present: bool = tx
                    .query_row(
                    "SELECT EXISTS(SELECT 1 FROM proposal_state s JOIN motions m ON m.txid=s.txid WHERE s.txid=?1)",
                        [key.as_slice()],
                        |row| row.get(0),
                    )?;
                if !present {
                    return Err(LedgerError::NoSuchMotion);
                }
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::socket::seams::Entropy;
    use crate::store::proposals::{MotionFilter, MotionPageRequest};
    use crate::table::seams::StoreLayout;

    struct TestEntropy;
    impl Entropy for TestEntropy {
        fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
            bytes.fill(17);
            Some(())
        }
    }

    fn count(ledger: &Ledger, filter: MotionFilter) -> usize {
        ledger
            .motion_page_at(&MotionPageRequest {
                filter,
                ..Default::default()
            })
            .unwrap()
            .items
            .len()
    }

    #[test]
    fn hidden_proposal_remains_protocol_active_and_reopens_with_new_activity_marker() {
        let root = std::env::temp_dir().join(format!(
            "mdk-dismissal-{}-{}",
            std::process::id(),
            std::thread::current().name().unwrap_or("test")
        ));
        let _ = crate::os::fs::remove_dir_all(&root);
        crate::os::fs::create_dir_all(&root).unwrap();
        let layout = StoreLayout::beside(&root, "table");
        let mut ledger = Ledger::open(&layout, &mut TestEntropy).unwrap();
        let txid = Txid::from_byte_array([19; 32]);
        let key = txid.to_byte_array();
        assert_eq!(ledger.hide_proposal(&txid), Err(LedgerError::NoSuchMotion));
        ledger.store.connection.execute("INSERT INTO motions(txid,psbt,memo,proposer_slot,first_seen_from) VALUES(?1,X'00','',0,'peer')", [key.as_slice()]).unwrap();
        ledger
            .store
            .connection
            .execute(
                "UPDATE proposal_state SET is_transaction=1,own_cells=1 WHERE txid=?1",
                [key.as_slice()],
            )
            .unwrap();
        assert_eq!(count(&ledger, MotionFilter::Active), 1);
        assert_eq!(count(&ledger, MotionFilter::DisplayActive), 1);
        ledger
            .store
            .connection
            .execute(
                "INSERT INTO proposal_notices(sequence,txid,cause) VALUES(1,?1,0)",
                [key.as_slice()],
            )
            .unwrap();
        assert_eq!(
            ledger
                .proposal_display_closure_notices()
                .unwrap()
                .total_unacknowledged,
            1
        );
        ledger.hide_proposal(&txid).unwrap();
        assert_eq!(
            ledger.proposal_dismissal(&txid).unwrap(),
            ProposalDismissal {
                dismissed: true,
                new_activity: false
            }
        );
        assert_eq!(count(&ledger, MotionFilter::DisplayActive), 0);
        assert_eq!(count(&ledger, MotionFilter::Dismissed), 1);
        assert_eq!(count(&ledger, MotionFilter::Active), 1);
        assert_eq!(count(&ledger, MotionFilter::OverlapRisk), 1);
        assert_eq!(ledger.proposal_counts_at(0).unwrap().active, 1);
        assert_eq!(ledger.display_proposal_counts_at(0).unwrap().active, 0);
        let notices = ledger.proposal_display_closure_notices().unwrap();
        assert_eq!(notices.total_unacknowledged, 0);
        assert_eq!(notices.high_water, 1);
        ledger
            .store
            .connection
            .execute(
                "UPDATE proposal_state SET revision=revision+1 WHERE txid=?1",
                [key.as_slice()],
            )
            .unwrap();
        assert!(!ledger.proposal_dismissal(&txid).unwrap().new_activity);
        ledger
            .store
            .connection
            .execute(
                "UPDATE proposal_state SET activity_revision=activity_revision+1 WHERE txid=?1",
                [key.as_slice()],
            )
            .unwrap();
        ledger.hide_proposal(&txid).unwrap();
        assert!(ledger.proposal_dismissal(&txid).unwrap().new_activity);
        drop(ledger);
        let mut reopened = Ledger::open(&layout, &mut TestEntropy).unwrap();
        assert!(reopened.proposal_dismissal(&txid).unwrap().new_activity);
        assert_eq!(count(&reopened, MotionFilter::OverlapRisk), 1);
        reopened.restore_proposal(&txid).unwrap();
        assert_eq!(
            reopened.proposal_dismissal(&txid).unwrap(),
            ProposalDismissal::default()
        );
        assert_eq!(count(&reopened, MotionFilter::DisplayActive), 1);
        assert_eq!(
            reopened
                .proposal_display_closure_notices()
                .unwrap()
                .total_unacknowledged,
            1
        );
        drop(reopened);
        let _ = crate::os::fs::remove_dir_all(root);
    }
}
