//! The wallet freezes its local label by comparing the author and exact signed bytes.
use super::*;
use crate::table::member_name::InitialMemberName;

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS own_initial_name(
 id INTEGER PRIMARY KEY CHECK(id=1),
 author BLOB NOT NULL CHECK(length(author)=32),
 record BLOB NOT NULL CHECK(length(record)<=130)
) STRICT;
";

impl Ledger {
    /// Freeze even absence before an invitation or enrollment carrier can escape.
    pub(crate) fn freeze_initial_name(
        &self,
        author: XOnlyPublicKey,
        name: Option<&InitialMemberName>,
    ) -> Result<(), LedgerError> {
        let bytes = name.map(InitialMemberName::encode).unwrap_or_default();
        if let Some((old_author, old)) = self.own_initial_name()? {
            return if old_author == author && old == bytes {
                Ok(())
            } else {
                Err(LedgerError::ContextMismatch)
            };
        }
        self.transaction(|tx| {
            exactly_one(tx.execute(
                "INSERT INTO own_initial_name(id,author,record) VALUES(1,?1,?2)",
                rusqlite::params![author.serialize().as_slice(), bytes],
            ))
        })
    }

    pub(crate) fn own_initial_name(
        &self,
    ) -> Result<Option<(XOnlyPublicKey, Vec<u8>)>, LedgerError> {
        self.check_durable()?;
        let row: Option<(Vec<u8>, Vec<u8>)> = self
            .store
            .connection
            .query_row(
                "SELECT author,record FROM own_initial_name WHERE id=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        row.map(|(key, bytes)| {
            Ok((
                XOnlyPublicKey::from_slice(&key).map_err(|_| LedgerError::ContextMismatch)?,
                bytes,
            ))
        })
        .transpose()
    }
}
