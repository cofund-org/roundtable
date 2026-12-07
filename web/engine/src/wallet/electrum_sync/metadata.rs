//! Owned scan metadata instructions, serialized once before SQLite invocation.
//! The binding includes exact row bytes (including the existing cursor JSON),
//! not a JSON re-interpretation. No wire or disk encoding changes here.
use super::*;

#[derive(Default)]
pub(crate) struct Metadata {
    progress: Option<(Option<String>, Option<String>)>,
    coverage: Coverage,

    pub(super) expected_coverage: Option<RoundtableScanCoverage>,
    remove_held: Option<[u8; 32]>,
}
#[derive(Default)]
enum Coverage {
    #[default]
    Keep,

    Write(RoundtableScanCoverage),

    InvalidateBeyond([Option<u32>; 2]),
}
impl Metadata {
    pub(super) fn full(
        expected: Option<String>,
        cursor: &Cursor,
        finished: bool,
        wallet_id: [u8; 32],
    ) -> Result<Self, BrowserError> {
        #[allow(unused_mut)] // Coverage is feature-gated; cursor commits are shared.
        let mut metadata = Self::progress(expected, cursor, finished)?;

        if finished {
            metadata.coverage = Coverage::Write(RoundtableScanCoverage {
                wallet_id,
                stop_gap: cursor.stop_gap,
                wallet_mutation_revision: cursor.revision,
                tip_height: cursor.tip_height,
                tip_hash: BlockHash::from_str(&cursor.tip_hash)
                    .map_err(|error| BrowserError::internal(error.to_string()))?,
                last_active_external_index: cursor.active[0],
                last_active_internal_index: cursor.active[1],
            });
        }
        Ok(metadata)
    }
    pub(super) fn incremental(
        expected: Option<String>,
        cursor: &Cursor,
        finished: bool,
        positive_indices: [Option<u32>; 2],
    ) -> Result<Self, BrowserError> {
        #[allow(unused_mut)] // Coverage is feature-gated; cursor commits are shared.
        let mut metadata = Self::progress(expected, cursor, finished)?;

        {
            metadata.coverage = Coverage::InvalidateBeyond(positive_indices);
        }
        Ok(metadata)
    }
    pub(super) fn merge(
        expected: Option<String>,
        cursor: Option<&Cursor>,
        id: [u8; 32],
    ) -> Result<Self, BrowserError> {
        let mut metadata = match cursor {
            Some(cursor) => Self::progress(expected, cursor, false)?,
            None => Self::default(),
        };
        metadata.remove_held = Some(id);
        Ok(metadata)
    }
    fn progress(
        expected: Option<String>,
        cursor: &Cursor,
        finished: bool,
    ) -> Result<Self, BrowserError> {
        let next = if finished {
            None
        } else {
            Some(serde_json::to_string(cursor).map_err(BrowserError::database)?)
        };
        if expected.as_ref().is_some_and(|row| row.len() > 32768)
            || next.as_ref().is_some_and(|row| row.len() > 32768)
        {
            return Err(BrowserError::database("oversized Electrum scan progress"));
        }
        Ok(Self {
            progress: Some((expected, next)),
            ..Self::default()
        })
    }
    pub(crate) fn binding(&self) -> Vec<u8> {
        let mut out = b"Roundtable/WalletMetadata/v1".to_vec();
        fn bytes(out: &mut Vec<u8>, bytes: &[u8]) {
            out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
            out.extend_from_slice(bytes);
        }
        fn row(out: &mut Vec<u8>, row: &Option<String>) {
            out.push(u8::from(row.is_some()));
            if let Some(row) = row {
                bytes(out, row.as_bytes());
            }
        }

        fn index(out: &mut Vec<u8>, index: Option<u32>) {
            out.push(u8::from(index.is_some()));
            if let Some(index) = index {
                out.extend_from_slice(&index.to_be_bytes());
            }
        }

        fn coverage_row(out: &mut Vec<u8>, coverage: &RoundtableScanCoverage) {
            out.extend_from_slice(&SCAN_COVERAGE_SCHEMA_VERSION.to_be_bytes());
            out.extend_from_slice(&coverage.wallet_id);
            out.extend_from_slice(&coverage.stop_gap.to_be_bytes());
            out.extend_from_slice(&coverage.wallet_mutation_revision.to_be_bytes());
            out.extend_from_slice(&coverage.tip_height.to_be_bytes());
            bytes(out, coverage.tip_hash.to_string().as_bytes());
            index(out, coverage.last_active_external_index);
            index(out, coverage.last_active_internal_index);
        }
        out.push(u8::from(self.progress.is_some()));
        if let Some((expected, next)) = &self.progress {
            row(&mut out, expected);
            row(&mut out, next);
        }
        match &self.coverage {
            Coverage::Keep => out.push(0),

            Coverage::Write(coverage) => {
                out.push(1);
                coverage_row(&mut out, coverage);
            }

            Coverage::InvalidateBeyond(indices) => {
                out.push(2);
                for value in indices {
                    index(&mut out, *value);
                }
            }
        }
        out.push(u8::from(self.remove_held.is_some()));
        if let Some(id) = self.remove_held {
            out.extend_from_slice(&id);
        }

        if let Some(expected) = &self.expected_coverage {
            coverage_row(&mut out, expected);
        }
        out
    }
    pub(crate) fn apply(
        &self,
        sql: &crate::wallet::db::Transaction<'_>,
    ) -> Result<(), BrowserError> {
        if let Some(expected) = &self.expected_coverage {
            if !matches!(read_scan_coverage(sql)?, RoundtableScanCoverageRead::Valid(row) if row == *expected)
            {
                return Err(BrowserError::Execution {
                    status: BrowserExecutionStatus::NeedsReconcile,
                    details: "scan coverage changed before checkpoint".into(),
                });
            }
        }
        if let Some((expected, _)) = &self.progress {
            let actual: Option<String> = sql
                .query_row(
                    "SELECT cursor_json FROM roundtable_scan_progress WHERE singleton=1",
                    [],
                    |row| row.get(0),
                )
                .optional()
                .map_err(BrowserError::database)?;
            if actual != *expected {
                return Err(BrowserError::Execution {
                    status: BrowserExecutionStatus::NeedsReconcile,
                    details: "scan progress changed before metadata commit".into(),
                });
            }
        }
        match &self.coverage {
            Coverage::Keep => {}

            Coverage::Write(coverage) => {
                if self.expected_coverage.as_ref() != Some(coverage) {
                    write_scan_coverage_transaction(sql, coverage)?;
                }
            }

            Coverage::InvalidateBeyond(indices) => {
                if let RoundtableScanCoverageRead::Valid(coverage) = read_scan_coverage(sql)? {
                    if indices[0] > coverage.last_active_external_index
                        || indices[1] > coverage.last_active_internal_index
                    {
                        sql.execute(
                            "DELETE FROM roundtable_scan_coverage_v3 WHERE singleton=1",
                            [],
                        )
                        .map_err(BrowserError::database)?;
                    }
                }
            }
        }

        if let Some((_, next)) = &self.progress {
            match next {
                Some(encoded) => {
                    sql.execute("INSERT INTO roundtable_scan_progress(singleton,schema_version,cursor_json)
                    VALUES(1,1,?1) ON CONFLICT(singleton) DO UPDATE SET schema_version=1,cursor_json=excluded.cursor_json", [encoded])
                    .map_err(BrowserError::database)?;
                }
                None => {
                    sql.execute("DELETE FROM roundtable_scan_progress WHERE singleton=1", [])
                        .map_err(BrowserError::database)?;
                }
            }
        }

        if let Some(id) = self.remove_held {
            if sql
                .execute(
                    "DELETE FROM roundtable_scan_held WHERE id=?1",
                    [id.as_slice()],
                )
                .map_err(BrowserError::database)?
                != 1
            {
                return Err(BrowserError::database(
                    "held Electrum evidence failed integrity validation",
                ));
            }
        }
        Ok(())
    }
}
