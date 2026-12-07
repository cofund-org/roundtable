//! Bounded member-authored notes beside a payment's immutable review.
//!
//! A note is presentation data from the authenticated inner seal's author.
//! It never changes the transaction identity, consent hash, signing task, or
//! first-held review header. Relay publishers and claimed proposer slots are
//! not author evidence.

use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::XOnlyPublicKey;
use bitcoin::Txid;
use rusqlite::{params, Transaction};

use super::{Ledger, LedgerError};

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS proposal_comments (
 txid BLOB NOT NULL CHECK(length(txid)=32) REFERENCES motions(txid),
 author BLOB NOT NULL CHECK(length(author)=32),
 logical_id BLOB NOT NULL CHECK(length(logical_id)=32) REFERENCES retained_artifacts(logical_id),
 text TEXT NOT NULL CHECK(length(CAST(text AS BLOB)) BETWEEN 1 AND 256),
 PRIMARY KEY(txid,author)
) STRICT;
CREATE INDEX IF NOT EXISTS proposal_comments_by_txid ON proposal_comments(txid,author);
";

/// First nonempty note from one verified inner-seal author for an exact
/// transaction. The raw author key is mapped to a roster seat by Member/UI.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ProposalComment {
    pub txid: Txid,
    pub author: [u8; 32],
    pub logical_id: [u8; 32],
    pub text: String,
}

impl Ledger {
    /// Retain a verified author's first nonempty note in the same F2/F3 SQL
    /// transaction that retains the exact inner seal. A later seal from the
    /// same author cannot rewrite the first note or the payment review.
    pub(crate) fn retain_proposal_comment(
        &self,
        tx: &Transaction<'_>,
        txid: &Txid,
        author: XOnlyPublicKey,
        logical_id: [u8; 32],
        memo: &str,
    ) -> Result<bool, LedgerError> {
        if memo.trim().is_empty() {
            return Ok(false);
        }
        // The signed payload admits arbitrary UTF-8 text up to 256 bytes,
        // including control characters. A note must never veto a valid payment
        // merely because its text is awkward to render; Compose displays it
        // as plain text rather than interpreting markup.
        if memo.len() > 256 || logical_id == [0; 32] {
            return Err(LedgerError::ContextMismatch);
        }
        let txid_bytes = txid.to_byte_array();
        let author_bytes = author.serialize();
        // The artifact row is already authenticated by the caller and retained
        // in this F2/F3 transaction. Rechecking its exact identity prevents a
        // stale or wrong author argument from being promoted into UI text.
        let matching: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM retained_artifacts \
             WHERE logical_id=?1 AND txid=?2 AND author=?3)",
                params![
                    logical_id.as_slice(),
                    txid_bytes.as_slice(),
                    author_bytes.as_slice()
                ],
                |row| row.get(0),
            )?;
        if !matching {
            return Err(LedgerError::ContextMismatch);
        }
        let existing: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM proposal_comments WHERE txid=?1 AND author=?2)",
                params![txid_bytes.as_slice(), author_bytes.as_slice()],
                |row| row.get(0),
            )?;
        if existing {
            return Ok(false);
        }
        let count: u64 = tx
            .query_row(
                "SELECT COUNT(*) FROM proposal_comments WHERE txid=?1",
                [txid_bytes.as_slice()],
                |row| row.get(0),
            )?;
        if count >= 20 {
            return Err(LedgerError::Capacity);
        }
        let inserted = tx
            .execute(
                "INSERT INTO proposal_comments(txid,author,logical_id,text) VALUES(?1,?2,?3,?4) \
             ON CONFLICT(txid,author) DO NOTHING",
                params![
                    txid_bytes.as_slice(),
                    author_bytes.as_slice(),
                    logical_id.as_slice(),
                    memo
                ],
            )?;
        Ok(inserted == 1)
    }

    /// Read the bounded author-key ordered note list for an exact payment.
    /// This has no authority over signing or the review's immutable header.
    pub(crate) fn proposal_comments(
        &self,
        txid: &Txid,
    ) -> Result<Vec<ProposalComment>, LedgerError> {
        self.ensure_usable()?;
        let txid_bytes = txid.to_byte_array();
        let mut statement = self.store.connection.prepare(
            "SELECT author,logical_id,text FROM proposal_comments WHERE txid=?1 ORDER BY author LIMIT 21"
        )?;
        let rows = statement
            .query_map([txid_bytes.as_slice()], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?;
        let mut comments = Vec::new();
        for row in rows {
            let (author, logical_id, text) = row?;
            if comments.len() == 20 || text.trim().is_empty() || text.len() > 256 {
                return Err(LedgerError::ContextMismatch);
            }
            comments.push(ProposalComment {
                txid: *txid,
                author: author
                    .try_into()
                    .map_err(|_| LedgerError::ContextMismatch)?,
                logical_id: logical_id
                    .try_into()
                    .map_err(|_| LedgerError::ContextMismatch)?,
                text,
            });
        }
        Ok(comments)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::motion::header::Header;
    use crate::socket::seams::Entropy;
    use crate::store::orderings::RetainedArtifact;
    use crate::table::seams::StoreLayout;
    use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};

    struct FixedEntropy;
    impl Entropy for FixedEntropy {
        fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
            bytes.fill(0x37);
            Some(())
        }
    }

    #[test]
    fn first_authenticated_note_per_author_is_pinned_without_changing_review() {
        let home =
            std::env::temp_dir().join(format!("mdk-proposal-comments-{}", std::process::id()));
        let _ = crate::os::fs::remove_dir_all(&home);
        crate::os::fs::create_dir(&home).unwrap();
        let layout = StoreLayout::beside(&home, "table");
        let mut ledger = Ledger::open(&layout, &mut FixedEntropy).unwrap();
        let txid = Txid::from_byte_array([0x31; 32]);
        let header = Header {
            txid,
            memo: "Original review".into(),
            proposer_slot: 0,
            replaces: None,
        };
        ledger
            .prepare_motion(&header, b"synthetic fixture")
            .unwrap();
        let secp = Secp256k1::new();
        let first = XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(
            &secp,
            &SecretKey::from_slice(&[1; 32]).unwrap(),
        ))
        .0;
        let other = XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(
            &secp,
            &SecretKey::from_slice(&[2; 32]).unwrap(),
        ))
        .0;
        let control_author = XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(
            &secp,
            &SecretKey::from_slice(&[3; 32]).unwrap(),
        ))
        .0;
        let artifact = |id: u8, author: XOnlyPublicKey| RetainedArtifact {
            logical_id: [id; 32],
            author,
            seal_json: vec![id],
            txid,
        };
        ledger
            .transaction(|tx| {
                let original = artifact(3, first);
                ledger.retain_artifact(tx, &original, 0)?;
                assert!(ledger.retain_proposal_comment(
                    tx,
                    &txid,
                    first,
                    original.logical_id,
                    "Alice's note"
                )?);
                let edited = artifact(4, first);
                ledger.retain_artifact(tx, &edited, 0)?;
                assert!(!ledger.retain_proposal_comment(
                    tx,
                    &txid,
                    first,
                    edited.logical_id,
                    "changed words"
                )?);
                let second = artifact(5, other);
                ledger.retain_artifact(tx, &second, 0)?;
                assert!(ledger.retain_proposal_comment(
                    tx,
                    &txid,
                    other,
                    second.logical_id,
                    "Bob's note"
                )?);
                let control = artifact(7, control_author);
                ledger.retain_artifact(tx, &control, 0)?;
                assert!(ledger.retain_proposal_comment(
                    tx,
                    &txid,
                    control_author,
                    control.logical_id,
                    "C\0ontrol\u{0001}"
                )?);
                assert!(!ledger.retain_proposal_comment(
                    tx,
                    &txid,
                    other,
                    second.logical_id,
                    "  "
                )?);
                assert_eq!(
                    ledger.retain_proposal_comment(tx, &txid, other, [6; 32], "unknown"),
                    Err(LedgerError::ContextMismatch)
                );
                Ok(())
            })
            .unwrap();
        let comments = ledger.proposal_comments(&txid).unwrap();
        assert_eq!(comments.len(), 3);
        assert!(comments
            .iter()
            .any(|note| note.author == first.serialize() && note.text == "Alice's note"));
        assert!(comments
            .iter()
            .any(|note| note.author == other.serialize() && note.text == "Bob's note"));
        assert!(comments
            .iter()
            .any(|note| note.author == control_author.serialize()
                && note.text == "C\0ontrol\u{0001}"));
        assert_eq!(ledger.motion(&txid).unwrap().unwrap().header, header);
        drop(ledger);
        let reopened = Ledger::open(&layout, &mut FixedEntropy).unwrap();
        assert_eq!(reopened.proposal_comments(&txid).unwrap(), comments);
        drop(reopened);
        crate::os::fs::remove_dir_all(home).unwrap();
    }
}
