//! One durable, last-attempt Bitcoin backend observation per payment.
//!
//! F4's protected first-attempt fact remains the sign-once/possibly-sent
//! authority. This SQL projection describes only the most recent server call;
//! losing it in a database rollback must never imply that nothing was sent.

use bitcoin::{hashes::Hash as _, Txid};
use rusqlite::{params, OptionalExtension as _, Transaction};

use crate::{motion::broadcast::Sent, table::seams::BroadcastRejectReason};

use super::{Ledger, LedgerError};

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS proposal_broadcast_state (
 txid BLOB PRIMARY KEY NOT NULL CHECK(length(txid)=32),
 ordinal INTEGER NOT NULL CHECK(ordinal>0),
 attempted_at INTEGER NOT NULL CHECK(attempted_at>=0),
 outcome INTEGER NOT NULL CHECK(outcome BETWEEN 0 AND 3),
 reason INTEGER,
 prior_possibly_sent INTEGER NOT NULL CHECK(prior_possibly_sent IN (0,1)),
 CHECK((outcome=2 AND reason BETWEEN 0 AND 3) OR (outcome<>2 AND reason IS NULL))
) STRICT;
";

/// Durable classification of the most recent Bitcoin backend attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BroadcastResultKind {
    /// F4 was committed, but the process has not durably recorded the answer.
    Pending,
    /// The backend reported acceptance of this exact transaction ID.
    Accepted,
    /// The backend refused this attempt; another backend or time may differ.
    Rejected,
    /// A timeout, transport failure, or ambiguous response may have sent it.
    Unknown,
}

impl BroadcastResultKind {
    fn code(self) -> i64 {
        match self {
            Self::Pending => 0,
            Self::Accepted => 1,
            Self::Rejected => 2,
            Self::Unknown => 3,
        }
    }

    fn decode(code: i64) -> Option<Self> {
        match code {
            0 => Some(Self::Pending),
            1 => Some(Self::Accepted),
            2 => Some(Self::Rejected),
            3 => Some(Self::Unknown),
            _ => None,
        }
    }
}

/// Last local attempt, without claiming the transaction's global chain state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BroadcastAttemptStatus {
    /// Monotone local attempt identity for rejecting a late older answer.
    pub ordinal: u64,
    /// Host time at which F4 durably armed this attempt.
    pub attempted_at: u64,
    /// What the most recent backend attempt told this device.
    pub kind: BroadcastResultKind,
    /// Fixed diagnostic category when the backend refused this attempt.
    pub reason: Option<BroadcastRejectReason>,
    /// A prior attempt was accepted, pending, or ambiguous. The latest node's
    /// refusal cannot turn that earlier attempt into proof of no broadcast.
    pub prior_possibly_sent: bool,
}

fn reason_code(reason: BroadcastRejectReason) -> i64 {
    match reason {
        BroadcastRejectReason::NonFinal => 0,
        BroadcastRejectReason::FeePolicy => 1,
        BroadcastRejectReason::InputsUnavailable => 2,
        BroadcastRejectReason::Other => 3,
    }
}

fn decode_reason(code: Option<i64>) -> Option<BroadcastRejectReason> {
    match code? {
        0 => Some(BroadcastRejectReason::NonFinal),
        1 => Some(BroadcastRejectReason::FeePolicy),
        2 => Some(BroadcastRejectReason::InputsUnavailable),
        3 => Some(BroadcastRejectReason::Other),
        _ => None,
    }
}

fn key(txid: &Txid) -> [u8; 32] {
    txid.to_byte_array()
}

/// Called inside F4's existing SQL transaction, after the one-time protected
/// attempt frame has been committed. A distinct ordinal fences delayed replies.
pub(crate) fn arm_tx(tx: &Transaction<'_>, txid: &Txid, at: u64) -> Result<u64, LedgerError> {
    let previous: Option<(i64, i64, i64, i64)> = tx
        .query_row(
            "SELECT ordinal,attempted_at,outcome,prior_possibly_sent FROM proposal_broadcast_state WHERE txid=?1",
            [key(txid).as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()?;
    let at = i64::try_from(at).map_err(|_| LedgerError::Capacity)?;
    let (ordinal, prior_possibly_sent) = if let Some((old, old_at, outcome, prior)) = previous {
        if at < old_at
            || BroadcastResultKind::decode(outcome).is_none()
            || !(0..=1).contains(&prior)
        {
            return Err(LedgerError::ContextMismatch);
        }
        (
            old.checked_add(1).ok_or(LedgerError::Capacity)?,
            prior != 0 || outcome != BroadcastResultKind::Rejected.code(),
        )
    } else {
        (1, false)
    };
    tx.execute(
        "INSERT INTO proposal_broadcast_state(txid,ordinal,attempted_at,outcome,reason,prior_possibly_sent)
         VALUES(?1,?2,?3,0,NULL,?4)
         ON CONFLICT(txid) DO UPDATE SET ordinal=excluded.ordinal,attempted_at=excluded.attempted_at,
             outcome=0,reason=NULL,prior_possibly_sent=excluded.prior_possibly_sent",
        params![key(txid).as_slice(), ordinal, at, prior_possibly_sent],
    )?;
    u64::try_from(ordinal).map_err(|_| LedgerError::Capacity)
}

fn finish_tx(
    tx: &Transaction<'_>,
    txid: &Txid,
    ordinal: u64,
    sent: Sent,
) -> Result<bool, LedgerError> {
    let ordinal = i64::try_from(ordinal).map_err(|_| LedgerError::Capacity)?;
    let (kind, reason) = match sent {
        Sent::Accepted => (BroadcastResultKind::Accepted, None),
        Sent::Rejected(reason) => (BroadcastResultKind::Rejected, Some(reason_code(reason))),
        Sent::PossiblySent => (BroadcastResultKind::Unknown, None),
    };
    let changed = tx
        .execute(
            "UPDATE proposal_broadcast_state SET outcome=?3,reason=?4
             WHERE txid=?1 AND ordinal=?2 AND outcome=0",
            params![key(txid).as_slice(), ordinal, kind.code(), reason],
        )?;
    if changed != 0 {
        return Ok(true);
    }
    let existing: Option<(i64, Option<i64>)> = tx
        .query_row(
            "SELECT outcome,reason FROM proposal_broadcast_state WHERE txid=?1 AND ordinal=?2",
            params![key(txid).as_slice(), ordinal],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    match existing {
        None => Ok(false), // Older result after a newer attempt; never overwrite it.
        Some((old_kind, old_reason)) if old_kind == kind.code() && old_reason == reason => {
            Ok(false)
        }
        Some(_) => Err(LedgerError::ContextMismatch),
    }
}

impl Ledger {
    /// Persist the exact latest server answer. A stale result is ignored; an
    /// incompatible second answer for the same attempt is a consistency error.
    pub fn record_broadcast_outcome(
        &mut self,
        txid: &Txid,
        ordinal: u64,
        sent: Sent,
    ) -> Result<bool, LedgerError> {
        self.check_durable()?;
        self.transaction(|tx| finish_tx(tx, txid, ordinal, sent))
    }

    /// Read the latest durably recorded backend result for a transaction.
    /// Absence does not prove that a protected F4 attempt was never made.
    pub fn last_broadcast_outcome(
        &self,
        txid: &Txid,
    ) -> Result<Option<BroadcastAttemptStatus>, LedgerError> {
        self.ensure_usable()?;
        let row: Option<(i64, i64, i64, Option<i64>, i64)> = self
            .store
            .connection
            .query_row(
                "SELECT ordinal,attempted_at,outcome,reason,prior_possibly_sent
                 FROM proposal_broadcast_state WHERE txid=?1",
                [key(txid).as_slice()],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()?;
        row.map(|(ordinal, at, kind, reason, prior)| {
            let kind = BroadcastResultKind::decode(kind).ok_or(LedgerError::Io)?;
            let decoded_reason = decode_reason(reason);
            if ordinal <= 0
                || at < 0
                || !(0..=1).contains(&prior)
                || (kind == BroadcastResultKind::Rejected && decoded_reason.is_none())
                || (kind != BroadcastResultKind::Rejected && reason.is_some())
            {
                return Err(LedgerError::Io);
            }
            Ok(BroadcastAttemptStatus {
                ordinal: ordinal as u64,
                attempted_at: at as u64,
                kind,
                reason: decoded_reason,
                prior_possibly_sent: prior != 0,
            })
        })
        .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::motion::header::Header;
    use crate::socket::seams::Entropy;
    use crate::store::orderings::{CommitBatch, Sighting};
    use crate::table::seams::StoreLayout;

    struct TestEntropy;
    impl Entropy for TestEntropy {
        fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
            bytes.fill(23);
            Some(())
        }
    }

    fn txid() -> Txid {
        Txid::from_slice(&[3; 32]).unwrap()
    }

    #[test]
    fn latest_result_is_fenced_by_monotone_attempt_ordinal() {
        let mut db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA).unwrap();
        let first = arm_tx(&db.transaction().unwrap(), &txid(), 100).unwrap();
        // Dropping an uncommitted transaction rolls back its row.
        assert_eq!(first, 1);
        let tx = db.transaction().unwrap();
        let first = arm_tx(&tx, &txid(), 100).unwrap();
        tx.commit().unwrap();
        let tx = db.transaction().unwrap();
        assert!(finish_tx(&tx, &txid(), first, Sent::PossiblySent).unwrap());
        tx.commit().unwrap();
        let tx = db.transaction().unwrap();
        let second = arm_tx(&tx, &txid(), 140).unwrap();
        tx.commit().unwrap();
        assert_eq!(second, 2);
        let tx = db.transaction().unwrap();
        assert!(!finish_tx(&tx, &txid(), first, Sent::Accepted).unwrap());
        assert!(finish_tx(
            &tx,
            &txid(),
            second,
            Sent::Rejected(BroadcastRejectReason::NonFinal)
        )
        .unwrap());
        tx.commit().unwrap();
        let (kind, prior): (i64, i64) = db
            .query_row(
                "SELECT outcome,prior_possibly_sent FROM proposal_broadcast_state",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!((kind, prior), (2, 1));
    }

    #[test]
    fn retries_update_pacing_without_appending_another_safety_frame() {
        let root = std::env::temp_dir().join(format!("mdk-broadcast-retry-{}", std::process::id()));
        let _ = crate::os::fs::remove_dir_all(&root);
        crate::os::fs::create_dir_all(&root).unwrap();
        let layout = StoreLayout::beside(&root, "table");
        let mut ledger = Ledger::open(&layout, &mut TestEntropy).unwrap();
        let transaction = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint::new(txid(), 0),
                ..Default::default()
            }],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(1_000),
                script_pubkey: bitcoin::ScriptBuf::new(),
            }],
        };
        let psbt = bitcoin::Psbt::from_unsigned_tx(transaction.clone())
            .unwrap()
            .serialize();
        let motion = transaction.compute_txid();
        let header = Header {
            txid: motion,
            memo: String::new(),
            proposer_slot: 0,
            replaces: None,
        };
        ledger
            .commit_inbound(CommitBatch {
                sighted: &[Sighting {
                    header: &header,
                    psbt: &psbt,
                    signing_complete: true,
                }],
                ..Default::default()
            })
            .unwrap();
        let first = ledger.f4_arm_broadcast(&motion, 100).unwrap();
        assert_eq!(first, 1);
        let length = crate::os::fs::metadata(&layout.log).unwrap().len();
        ledger
            .record_broadcast_outcome(
                &motion,
                first,
                Sent::Rejected(BroadcastRejectReason::NonFinal),
            )
            .unwrap();
        let second = ledger.f4_arm_broadcast(&motion, 140).unwrap();
        assert_eq!(second, 2);
        assert_eq!(crate::os::fs::metadata(&layout.log).unwrap().len(), length);
        assert_eq!(
            ledger
                .motion(&motion)
                .unwrap()
                .unwrap()
                .broadcast_attempted_at,
            Some(140)
        );
        assert_eq!(
            ledger
                .last_broadcast_outcome(&motion)
                .unwrap()
                .unwrap()
                .kind,
            BroadcastResultKind::Pending
        );
        drop(ledger);
        let _ = crate::os::fs::remove_dir_all(root);
    }
}
