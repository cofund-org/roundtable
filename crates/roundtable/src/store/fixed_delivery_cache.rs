//! Public delivery and advisory local status caches for fixed signing.
use super::*;
use rusqlite::params;
pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS musig2_status (
 txid BLOB PRIMARY KEY CHECK(length(txid)=32), reason TEXT NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS musig2_delivery (
 event BLOB PRIMARY KEY CHECK(length(event)=32), logical BLOB NOT NULL CHECK(length(logical)=32),
 accepted INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE TABLE IF NOT EXISTS signing_message_receipts (
 logical BLOB NOT NULL CHECK(length(logical)=32),
 relay_hash BLOB NOT NULL CHECK(length(relay_hash)=32),
 acknowledged INTEGER NOT NULL CHECK(acknowledged BETWEEN 0 AND 255),
 all_accepted INTEGER NOT NULL CHECK(all_accepted IN (0,1)),
 PRIMARY KEY(logical,relay_hash)
) STRICT;
CREATE INDEX IF NOT EXISTS retained_artifacts_owner_payment ON retained_artifacts(txid,author);
";
impl Ledger {
    pub(crate) fn musig2_status(&self, txid: &Txid) -> Result<Option<String>, LedgerError> {
        self.store
            .connection
            .query_row(
                "SELECT reason FROM musig2_status WHERE txid=?1",
                [txid.to_byte_array().as_slice()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| LedgerError::Io)
    }
    pub(crate) fn musig2_set_status(
        &self,
        txid: &Txid,
        reason: Option<&str>,
    ) -> Result<(), LedgerError> {
        self.transaction(|tx|{if let Some(reason)=reason{tx.execute("INSERT INTO musig2_status(txid,reason) VALUES(?1,?2) ON CONFLICT(txid) DO UPDATE SET reason=excluded.reason WHERE reason<>excluded.reason",params![txid.to_byte_array().as_slice(),reason])?;}else{tx.execute("DELETE FROM musig2_status WHERE txid=?1",[txid.to_byte_array().as_slice()])?;}Ok(())})
    }
}
