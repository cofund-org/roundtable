//! Atomic immutable-row retention on the original wallet connection. Metadata
//! is advisory and cannot update the BDK graph, cursor, coverage or live wallet.
use super::*;
use crate::changes::retention::{Retention, MAX_HELD_ROWS, MAX_HELD_TOTAL_BYTES};

pub(crate) fn retain_evidence(
    runtime: &mut WalletRuntime,
    metadata: String,
    bytes: Vec<u8>,
) -> Result<(), BrowserError> {
    retain_inner(runtime, metadata, bytes, |_| Ok(()))
}

fn retain_inner(
    runtime: &mut WalletRuntime,
    metadata: String,
    bytes: Vec<u8>,
    extra: impl FnOnce(&crate::wallet::db::Transaction<'_>) -> Result<(), BrowserError>,
) -> Result<(), BrowserError> {
    ensure_resolved(runtime)?;
    let request = Retention::new(
        read_mutation_revision(&runtime.connection)?,
        metadata,
        bytes,
    )
    .map_err(|_| BrowserError::database("invalid immutable retention request"))?;

    let mut effect = runtime
        .store_operation
        .as_ref()
        .map(|operation| operation.retain(runtime, request.request()))
        .transpose()?;
    let transaction = runtime
        .connection
        .transaction()
        .map_err(BrowserError::database)?;

    if let Some(effect) = &mut effect {
        effect.invoke()?;
    }
    let written = (|| {
        if read_mutation_revision(&transaction)? != request.request().expected_revision() {
            return Err(conflict());
        }
        let id = request.id();
        // Check byte lengths first, so a corrupted duplicate cannot allocate
        // beyond the request's already-reserved memory budget.
        let sizes: Option<(i64,i64)> = transaction.query_row(
            "SELECT length(CAST(metadata AS BLOB)),length(transactions) FROM roundtable_scan_held WHERE id=?1",
            [id.as_slice()], |row| Ok((row.get(0)?,row.get(1)?)))
            .optional().map_err(BrowserError::database)?;
        if let Some(sizes) = sizes {
            if sizes
                != (
                    request.metadata().len() as i64,
                    request.transactions().len() as i64,
                )
            {
                return Err(corrupt());
            }
            let (metadata, bytes): (String, Vec<u8>) = transaction
                .query_row(
                    "SELECT metadata,transactions FROM roundtable_scan_held WHERE id=?1",
                    [id.as_slice()],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .map_err(BrowserError::database)?;
            if metadata != request.metadata() || bytes != request.transactions() {
                return Err(corrupt());
            }
        } else {
            let (rows,size): (i64,i64) = transaction.query_row(
                "SELECT COUNT(*),COALESCE(SUM(length(transactions)),0) FROM roundtable_scan_held", [],
                |row| Ok((row.get(0)?,row.get(1)?))).map_err(BrowserError::database)?;
            if rows >= MAX_HELD_ROWS
                || size
                    .checked_add(request.transactions().len() as i64)
                    .is_none_or(|total| total > MAX_HELD_TOTAL_BYTES)
            {
                return Err(BrowserError::Execution {
                    status: BrowserExecutionStatus::Limited,
                    details: "incomplete scan: held evidence capacity exceeded".into(),
                });
            }
            transaction
                .execute(
                    "INSERT INTO roundtable_scan_held(id,metadata,transactions) VALUES(?1,?2,?3)",
                    params![id.as_slice(), request.metadata(), request.transactions()],
                )
                .map_err(BrowserError::database)?;
        }
        extra(&transaction)
    })();
    match sql::finish(transaction, written) {
        sql::Outcome::Committed => {
            if let Some(effect) = &mut effect {
                effect.complete()?;
            }
            Ok(())
        }
        sql::Outcome::Aborted(error) => {
            if let Some(effect) = &mut effect {
                effect.aborted()?;
            }
            Err(error)
        }
        sql::Outcome::Unknown => {
            runtime.store_uncertain = true;
            Err(completion_unknown())
        }
    }
}
fn corrupt() -> BrowserError {
    BrowserError::database("held Electrum evidence failed integrity validation")
}
