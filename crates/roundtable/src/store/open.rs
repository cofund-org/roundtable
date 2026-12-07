//! Opening a table, or refusing to.
//!
//! This is what the whole rollback fence reduces to. Everything else — the
//! chained log, the lease, the durable database — exists so that this function
//! can tell one situation from another and refuse the dangerous ones.
//!
//! # The cross-binding, and why it is not an equality
//!
//! The database records `last_log_seq`: how many log entries existed when it
//! last committed. That is a **low water mark**, not a count that must match.
//!
//! A log *ahead* of it is normal. F1 appends to the log and writes nothing to
//! the database — deliberately, because two barriers there would put the
//! three-barrier budget out of reach — so between a signing intention and the
//! commit that follows it, the log legitimately runs ahead. Those surplus
//! entries are replayed, not refused.
//!
//! A log *behind* it is a rollback, and there is no benign story for it. The
//! database says it committed while N entries existed and the log has fewer, so
//! either the log was truncated or the database is a restored copy from before
//! entries the log has since forgotten. Both mean the latch this device is
//! about to consult is not the latch it made its promises with, so it refuses
//! to run at all rather than signing on a view it cannot trust.
//!
//! Requiring equality would have been the obvious design and it is wrong: it
//! turns every ordinary crash between F1 and F2 into a permanently unopenable
//! wallet.

use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rusqlite::{Connection, OptionalExtension as _};

use super::journal_checkpoint::{self, CheckpointError, GenerationMeta, Ready};
use super::lease::{Lease, LeaseError};
use super::log::{self, Entry, LogError};
use super::sqlite::{self, SqliteError};
use crate::socket::seams::Entropy;
use crate::table::seams::StoreLayout;

/// Why a table would not open.
///
/// Every variant is a refusal to proceed, never a repair. The one thing that is
/// repaired — a torn final log entry — is not a refusal and does not appear
/// here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpenRefusal {
    /// Another writer holds this table.
    AlreadyLeased,
    /// The lock file is not what a lock file must be.
    UnsuitableLock,
    /// The database has a log recorded and the log is not there.
    ///
    /// Deleting the log must not be a way to clear the latch, which is the
    /// whole attack: remove the fence, restore the database, sign again.
    LogMissing,
    /// The log belongs to another install.
    LogForeign,
    /// A complete log entry is wrong.
    LogCorrupt,
    /// The log has fewer entries than the database says it committed with.
    LogBehindDatabase {
        /// Entries the log holds.
        log: u64,
        /// Entries the database last saw.
        database: u64,
    },
    /// The database refused to open.
    Database(SqliteError),
    /// A file could not be read, written, or synced.
    Io,
}

/// An opened table. Its connection cannot be moved out and outlive the lease.
///
/// ```compile_fail
/// use crate::store::open::OpenedStore;
/// fn escape(store: OpenedStore) -> rusqlite::Connection {
///     store.connection
/// }
/// ```
pub struct OpenedStore {
    /// The database, durable and schema-checked.
    pub(super) connection: Connection,
    /// This install's identity, mixed into every log digest.
    pub(super) install: [u8; 32],
    /// Entries the log held beyond what the database had seen.
    ///
    /// Non-empty means the last run died between a signing intention and the
    /// commit that would have recorded it. The latch these describe is real and
    /// binding: it is exactly the promise a crash was not allowed to erase.
    pub(super) replayed: Vec<Entry>,
    /// Whether a torn final entry was truncated on the way in.
    pub(super) repaired_torn_tail: bool,
    /// Selected append target. Before the first checkpoint, wallets use `StoreLayout::log`; a
    /// checkpointed store uses its generation tail.
    pub(super) active_log_path: PathBuf,
    /// Absolute sequence at the selected checkpoint, or zero for v1.
    pub(super) base_sequence: u64,
    /// Canonical snapshot bytes for the protected-state decoder. Physical
    /// verification here does not grant signing authority; the ledger must
    /// validate and install the typed state before returning to callers.
    pub(super) checkpoint_bytes: Option<Vec<u8>>,
    pub(super) checkpoint_meta: Option<GenerationMeta>,
    /// SQL committed the next generation before the selector became durable.
    /// The ledger must finish selector publication before allowing appends.
    pub(super) selector_needs_publish: bool,
    /// The selector is newer than this database. The ledger must reconcile the
    /// protected projection and SQL metadata durably before allowing appends.
    pub(super) checkpoint_sql_needs_repair: bool,
    /// A crash-left, never-selected immediately following generation. The
    /// private Ledger opener must prove/discard it before any new append to
    /// this selected history; otherwise its base can become stale forever.
    pub(super) unselected_candidate: Option<u64>,
    /// Shared only with its original owner's pending durable effects. Closing
    /// the store cannot release the writer lease while such an effect remains.
    pub(super) lease: Arc<Lease>,
}

#[cfg(any(test, feature = "test-support"))]
impl OpenedStore {
    /// This install's public identity, for recovery diagnostics.
    pub fn install(&self) -> [u8; 32] {
        self.install
    }
    /// Log entries beyond the database's recorded low water mark.
    pub fn replayed(&self) -> &[Entry] {
        &self.replayed
    }
    /// Whether opening repaired a provably torn final frame.
    pub fn repaired_torn_tail(&self) -> bool {
        self.repaired_torn_tail
    }
    /// Fixture-only access; the borrowed connection cannot escape the lease.
    #[cfg(any(test, feature = "test-support"))]
    pub fn test_connection(&self) -> &Connection {
        &self.connection
    }
}

impl core::fmt::Debug for OpenedStore {
    /// Says what happened on the way in, and nothing about the table.
    ///
    /// The install identity is the key every log digest is bound to, and the
    /// replayed entries name transactions this device intends to sign. Neither
    /// belongs in a log line.
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            formatter,
            "OpenedStore {{ replayed: {}, repaired_torn_tail: {} }}",
            self.replayed.len(),
            self.repaired_torn_tail
        )
    }
}

/// Open a table, or say why not.
///
/// # Errors
///
/// Any of [`OpenRefusal`].
pub fn open(layout: &StoreLayout, entropy: &mut impl Entropy) -> Result<OpenedStore, OpenRefusal> {
    // The lease first. Everything after this reads and repairs files, and doing
    // that while another writer is live would be the race the lease exists to
    // prevent.
    let lease = Lease::take(&layout.lock).map_err(|error| match error {
        LeaseError::AlreadyLeased => OpenRefusal::AlreadyLeased,
        LeaseError::Unsuitable => OpenRefusal::UnsuitableLock,
        LeaseError::Io => OpenRefusal::Io,
    })?;

    let connection = sqlite::open(&layout.database).map_err(OpenRefusal::Database)?;
    let recorded = read_meta(&connection)?;

    let ready = journal_checkpoint::ready_path(layout);
    let (install, recorded_sequence) = match recorded {
        Some(meta) => meta,
        None => {
            // A ready marker is outside database restore, beside the fence.
            // Restoring a pre-use database never grants permission to reset it.
            if crate::os::exists(&ready) {
                return Err(OpenRefusal::LogForeign);
            }
            let preparing: Option<Vec<u8>> = connection
                .query_row(
                    "SELECT install_id FROM store_initialization WHERE id=1",
                    [],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|_| OpenRefusal::Io)?;
            let install = match preparing {
                Some(bytes) => bytes.try_into().map_err(|_| OpenRefusal::LogForeign)?,
                None => {
                    if crate::os::exists(&layout.log) {
                        return Err(OpenRefusal::LogForeign);
                    }
                    let install = mint_install(entropy)?;
                    connection
                        .execute(
                            "INSERT INTO store_initialization(id,install_id) VALUES(1,?1)",
                            [install.as_slice()],
                        )
                        .map_err(|_| OpenRefusal::Io)?;
                    install
                }
            };
            if crate::os::exists(&layout.log) {
                finish_initial_header(&layout.log, &install)?;
                if !read_log(&layout.log, &install)?.entries.is_empty() {
                    return Err(OpenRefusal::LogForeign);
                }
            } else {
                write_header(&layout.log, &install)?;
            }
            let tx = connection
                .unchecked_transaction()
                .map_err(|_| OpenRefusal::Io)?;
            write_meta(&tx, &install, 0)?;
            tx.execute("DELETE FROM store_initialization WHERE id=1", [])
                .map_err(|_| OpenRefusal::Io)?;
            tx.commit().map_err(|_| OpenRefusal::Io)?;
            (install, 0)
        }
    };

    let sql_checkpoint = read_checkpoint_meta(&connection, &install)?;
    let ready_state = match journal_checkpoint::read_ready(layout, &install) {
        Ok(value) => Some(value),
        Err(CheckpointError::Missing) => None,
        Err(error) => return Err(map_checkpoint_error(error)),
    };
    // A selected generation may be followed by an incomplete, never-selected
    // candidate. But a *nonempty* later tail proves that generation was used:
    // the protocol forbids appends before selector durability. If selector and
    // SQL were both restored older while newer files survived, silently using
    // the old generation would lose a protected signing fact.
    let highest_named = sql_checkpoint
        .map_or(0, |meta| meta.generation)
        .max(ready_state.map_or(0, |state| match state {
            Ready::InitialLog => 0,
            Ready::Checkpoint(meta) => meta.generation,
        }));
    let unselected_candidate = journal_checkpoint::discover_unselected(layout, highest_named)
        .map_err(map_checkpoint_error)?;

    let checkpoint_meta = match (ready_state, sql_checkpoint) {
        (None | Some(Ready::InitialLog), None) => None,
        (None, Some(_)) => return Err(OpenRefusal::LogMissing),
        (Some(Ready::InitialLog), Some(next)) => {
            if next.generation != 1 {
                return Err(OpenRefusal::LogCorrupt);
            }
            let previous = read_log(&layout.log, &install)?;
            verify_predecessor(&previous, &next)?;
            Some(next)
        }
        (Some(Ready::Checkpoint(selected)), sql) => Some(match sql {
            Some(meta) if meta.generation == selected.generation => {
                if meta != selected || recorded_sequence < selected.base_sequence {
                    return Err(OpenRefusal::LogCorrupt);
                }
                selected
            }
            Some(next) if selected.generation.checked_add(1) == Some(next.generation) => {
                let previous = journal_checkpoint::read_generation(layout, &install, selected)
                    .map_err(map_checkpoint_error)?;
                verify_predecessor(&previous.tail, &next)?;
                next
            }
            older
                if older.is_none_or(|meta| meta.generation < selected.generation)
                    && recorded_sequence <= selected.base_sequence =>
            {
                selected
            }
            _ => return Err(OpenRefusal::LogCorrupt),
        }),
    };
    let (active_log_path, checkpoint_bytes, log) = if let Some(meta) = checkpoint_meta {
        let generation = journal_checkpoint::read_generation(layout, &install, meta)
            .map_err(map_checkpoint_error)?;
        require_recorded_sequence(&generation.tail, recorded_sequence)?;
        journal_checkpoint::repair_selected_tail(&generation, recorded_sequence)
            .map_err(map_checkpoint_error)?;
        (
            generation.tail_path,
            Some(generation.snapshot),
            generation.tail,
        )
    } else {
        let log = read_log(&layout.log, &install)?;
        require_recorded_sequence(&log, recorded_sequence)?;
        ensure_ready(&ready, &install)?;
        (layout.log.clone(), None, log)
    };

    let replayed = log
        .entries
        .into_iter()
        .filter(|entry| entry.sequence > recorded_sequence)
        .collect();

    Ok(OpenedStore {
        connection,
        install,
        replayed,
        repaired_torn_tail: log.torn_tail,
        active_log_path,
        base_sequence: log.base_sequence,
        checkpoint_bytes,
        checkpoint_meta,
        selector_needs_publish: checkpoint_meta
            .is_some_and(|meta| ready_state != Some(Ready::Checkpoint(meta))),
        checkpoint_sql_needs_repair: checkpoint_meta != sql_checkpoint,
        unselected_candidate,
        lease: Arc::new(lease),
    })
}

fn verify_predecessor(log: &log::ParsedLog, next: &GenerationMeta) -> Result<(), OpenRefusal> {
    if log.next_sequence() - 1 != next.base_sequence || log.head != next.predecessor_head {
        return Err(OpenRefusal::LogCorrupt);
    }
    Ok(())
}

fn require_recorded_sequence(log: &log::ParsedLog, recorded: u64) -> Result<(), OpenRefusal> {
    let held = log.next_sequence() - 1;
    if held < recorded {
        return Err(OpenRefusal::LogBehindDatabase {
            log: held,
            database: recorded,
        });
    }
    Ok(())
}

fn map_checkpoint_error(error: CheckpointError) -> OpenRefusal {
    match error {
        CheckpointError::Missing => OpenRefusal::LogMissing,
        CheckpointError::Unsuitable | CheckpointError::Corrupt | CheckpointError::TooLarge => {
            OpenRefusal::LogCorrupt
        }
        CheckpointError::Io => OpenRefusal::Io,
    }
}

fn read_checkpoint_meta(
    connection: &Connection,
    install: &[u8; 32],
) -> Result<Option<GenerationMeta>, OpenRefusal> {
    let exists: bool = connection
        .query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='journal_checkpoint_meta')", [], |row| row.get(0))
        .map_err(|_| OpenRefusal::Io)?;
    if !exists {
        return Ok(None);
    }
    let row: Option<(i64, i64, Vec<u8>, Vec<u8>)> = connection
        .query_row("SELECT generation,base_sequence,snapshot_root,predecessor_head FROM journal_checkpoint_meta WHERE id=1", [], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)))
        .optional()
        .map_err(|_| OpenRefusal::LogCorrupt)?;
    row.map(|(generation, base_sequence, root, predecessor)| {
        let generation = u64::try_from(generation).map_err(|_| OpenRefusal::LogCorrupt)?;
        let base_sequence = u64::try_from(base_sequence).map_err(|_| OpenRefusal::LogCorrupt)?;
        journal_checkpoint::meta_from_sql(
            install,
            generation,
            base_sequence,
            predecessor
                .try_into()
                .map_err(|_| OpenRefusal::LogCorrupt)?,
            root.try_into().map_err(|_| OpenRefusal::LogCorrupt)?,
        )
        .map_err(map_checkpoint_error)
    })
    .transpose()
}

/// Read the log, repairing a torn final entry.
///
/// Truncation is the only repair ever performed, and only to a boundary the
/// parser proved: everything before it verified, and what follows is a strict
/// prefix of a frame that was never finished.
fn read_log(path: &Path, install: &[u8; 32]) -> Result<log::ParsedLog, OpenRefusal> {
    let mut file = crate::os::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::NotFound => OpenRefusal::LogMissing,
            _ => OpenRefusal::Io,
        })?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(|_| OpenRefusal::Io)?;

    let parsed = log::parse(&bytes, install).map_err(|error| match error {
        LogError::ForeignOrMissingHeader => OpenRefusal::LogForeign,
        LogError::Corrupt | LogError::TooLarge | LogError::PayloadTooLarge => {
            OpenRefusal::LogCorrupt
        }
    })?;

    if parsed.torn_tail {
        file.set_len(parsed.clean_length as u64)
            .map_err(|_| OpenRefusal::Io)?;
        // Synced before anything is allowed to append: a truncation that is
        // still in flight when the next entry lands would leave the file with
        // a hole where the torn frame was.
        file.sync_data().map_err(|_| OpenRefusal::Io)?;
    }
    Ok(parsed)
}

fn read_meta(connection: &Connection) -> Result<Option<([u8; 32], u64)>, OpenRefusal> {
    let mut statement = connection
        .prepare("SELECT install_id, last_log_seq FROM latch_meta WHERE id = 1")
        .map_err(|_| OpenRefusal::Io)?;
    let mut rows = statement.query([]).map_err(|_| OpenRefusal::Io)?;
    let Some(row) = rows.next().map_err(|_| OpenRefusal::Io)? else {
        return Ok(None);
    };
    let install: Vec<u8> = row.get(0).map_err(|_| OpenRefusal::Io)?;
    let sequence: i64 = row.get(1).map_err(|_| OpenRefusal::Io)?;
    let install: [u8; 32] = install.try_into().map_err(|_| OpenRefusal::LogForeign)?;
    Ok(Some((
        install,
        u64::try_from(sequence).map_err(|_| OpenRefusal::Io)?,
    )))
}

fn write_meta(
    connection: &Connection,
    install: &[u8; 32],
    sequence: u64,
) -> Result<(), OpenRefusal> {
    connection
        .execute(
            "INSERT INTO latch_meta (id, install_id, last_log_seq) VALUES (1, ?1, ?2)
             ON CONFLICT(id) DO UPDATE SET install_id = ?1, last_log_seq = ?2",
            rusqlite::params![
                install.as_slice(),
                i64::try_from(sequence).unwrap_or(i64::MAX)
            ],
        )
        .map(|_| ())
        .map_err(|_| OpenRefusal::Io)
}

fn write_header(path: &Path, install: &[u8; 32]) -> Result<(), OpenRefusal> {
    use crate::os::unix::OpenOptionsExt as _;
    let mut file = crate::os::fs::OpenOptions::new()
        .write(true)
        // Never truncate, never replace. Creating exclusively is what makes
        // "there was already a log here" an answer rather than an accident.
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| OpenRefusal::Io)?;
    file.write_all(&log::header(install))
        .map_err(|_| OpenRefusal::Io)?;
    file.sync_all().map_err(|_| OpenRefusal::Io)?;
    sync_parent(path)?;
    file.rewind().map_err(|_| OpenRefusal::Io)?;
    Ok(())
}

// Only a recorded initialization with no ready marker reaches this path.
// No signing operation could have run yet. Repair exactly the expected header's
// strict prefixes; an unrelated or extended file is never reset.
fn finish_initial_header(path: &Path, install: &[u8; 32]) -> Result<(), OpenRefusal> {
    use crate::os::unix::OpenOptionsExt as _;
    let expected = log::header(install);
    let mut file = crate::os::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(crate::os::rfs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)
        .map_err(|_| OpenRefusal::Io)?;
    if file.metadata().map_err(|_| OpenRefusal::Io)?.len() >= expected.len() as u64 {
        return Ok(());
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(|_| OpenRefusal::Io)?;
    if !expected.starts_with(&bytes) {
        return Err(OpenRefusal::LogForeign);
    }
    file.rewind().map_err(|_| OpenRefusal::Io)?;
    file.write_all(&expected).map_err(|_| OpenRefusal::Io)?;
    file.sync_all().map_err(|_| OpenRefusal::Io)?;
    sync_parent(path)
}

fn mint_install(entropy: &mut impl Entropy) -> Result<[u8; 32], OpenRefusal> {
    let mut install = [0_u8; 32];
    entropy.fill(&mut install).ok_or(OpenRefusal::Io)?;
    Ok(install)
}

/// The ready marker follows the protected log's backup exclusion policy.
fn sync_parent(path: &Path) -> Result<(), OpenRefusal> {
    crate::os::fs::File::open(path.parent().ok_or(OpenRefusal::Io)?)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| OpenRefusal::Io)
}

fn ensure_ready(path: &Path, install: &[u8; 32]) -> Result<(), OpenRefusal> {
    use crate::os::unix::OpenOptionsExt as _;
    let expected = log::header(install);
    if crate::os::exists(path) {
        return if crate::os::fs::read(path).map_err(|_| OpenRefusal::Io)? == expected {
            Ok(())
        } else {
            Err(OpenRefusal::LogForeign)
        };
    }
    let mut temporary = path.as_os_str().to_os_string();
    temporary.push(".pending");
    let temporary = std::path::PathBuf::from(temporary);
    // The private, exclusively leased namespace contains no writer but us.
    // A leftover pending marker never authorized a signature and is replaced.
    let mut file = crate::os::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(crate::os::rfs::OFlags::NOFOLLOW.bits() as i32)
        .open(&temporary)
        .map_err(|_| OpenRefusal::Io)?;
    file.write_all(&expected).map_err(|_| OpenRefusal::Io)?;
    file.sync_all().map_err(|_| OpenRefusal::Io)?;
    crate::os::fs::rename(&temporary, path).map_err(|_| OpenRefusal::Io)?;
    sync_parent(path)
}

#[cfg(test)]
mod checkpoint_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct FixedEntropy;
    impl Entropy for FixedEntropy {
        fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
            bytes.fill(0x39);
            Some(())
        }
    }
    fn layout() -> StoreLayout {
        let count = NEXT.fetch_add(1, Ordering::Relaxed);
        let home = std::env::temp_dir().join(format!(
            "mdk-checkpoint-open-{}-{count}",
            std::process::id()
        ));
        crate::os::fs::create_dir(&home).unwrap();
        StoreLayout::beside(&home, "table")
    }
    fn sql_prepare(layout: &StoreLayout, meta: GenerationMeta) {
        let db = sqlite::open(&layout.database).unwrap();
        db.execute("INSERT INTO journal_checkpoint_meta(id,generation,base_sequence,snapshot_root,predecessor_head) VALUES(1,?1,?2,?3,?4)",
            rusqlite::params![meta.generation as i64,meta.base_sequence as i64,meta.snapshot_root.as_slice(),meta.predecessor_head.as_slice()]).unwrap();
    }

    #[test]
    fn sql_prepared_generation_stays_unselected_until_typed_validation() {
        let layout = layout();
        let initial = open(&layout, &mut FixedEntropy).unwrap();
        let install = initial.install;
        drop(initial);
        let old = log::parse(&crate::os::fs::read(&layout.log).unwrap(), &install).unwrap();
        let meta = journal_checkpoint::prepare_generation(
            &layout,
            &install,
            1,
            0,
            old.head,
            b"typed-state-awaiting-validation",
        )
        .unwrap();
        sql_prepare(&layout, meta);
        let inspection = open(&layout, &mut FixedEntropy).unwrap();
        assert!(inspection.selector_needs_publish);
        assert!(!inspection.checkpoint_sql_needs_repair);
        assert_eq!(
            inspection.checkpoint_bytes.as_deref(),
            Some(b"typed-state-awaiting-validation".as_slice())
        );
        assert_eq!(
            inspection.active_log_path,
            journal_checkpoint::tail_path(&layout, 1)
        );
        assert_eq!(
            journal_checkpoint::read_ready(&layout, &install),
            Ok(Ready::InitialLog)
        );
        drop(inspection);
        journal_checkpoint::publish_selector(&layout, &install, meta, Ready::InitialLog).unwrap();
        let selected = open(&layout, &mut FixedEntropy).unwrap();
        assert!(!selected.selector_needs_publish);
        assert!(!selected.checkpoint_sql_needs_repair);
        drop(selected);
        crate::os::fs::remove_dir_all(layout.log.parent().unwrap()).unwrap();
    }

    #[test]
    fn selected_generation_with_older_sql_requires_reconciliation() {
        let layout = layout();
        let initial = open(&layout, &mut FixedEntropy).unwrap();
        let install = initial.install;
        drop(initial);
        let old = log::parse(&crate::os::fs::read(&layout.log).unwrap(), &install).unwrap();
        let meta =
            journal_checkpoint::prepare_generation(&layout, &install, 1, 0, old.head, b"state")
                .unwrap();
        sql_prepare(&layout, meta);
        journal_checkpoint::publish_selector(&layout, &install, meta, Ready::InitialLog).unwrap();
        let db = sqlite::open(&layout.database).unwrap();
        db.execute("DELETE FROM journal_checkpoint_meta", [])
            .unwrap();
        drop(db);
        let inspection = open(&layout, &mut FixedEntropy).unwrap();
        assert!(inspection.checkpoint_sql_needs_repair);
        assert_eq!(inspection.checkpoint_meta, Some(meta));
        drop(inspection);
        crate::os::fs::remove_dir_all(layout.log.parent().unwrap()).unwrap();
    }
}
