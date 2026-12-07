//! Opening a table's database, and the shape it must have.
//!
//! # Copied, never depended on
//!
//! `crates/bitcoin-mdk-host-sqlite` does most of this well and cannot be used:
//! it re-imports a crate this work deletes, keeps its head inside the same
//! database file so there is no rollback fence at all, and documents that two
//! writers *serialize* rather than fail loudly — which is the opposite of what
//! the lease next door is for. So the open discipline is taken and the rest is
//! left.
//!
//! # What the open refuses, and why each one
//!
//! The path is resolved by canonicalising the *parent* and rejoining the leaf,
//! so a symlinked directory cannot move the database while a symlinked leaf is
//! still visible to the check. The leaf is then inspected before SQLite ever
//! opens it, because SQLite will happily follow a symlink or create a file
//! where a socket used to be. A new database is created private, and its parent
//! directory is fsynced, or a crash can lose the directory entry for a file
//! whose contents survived.
//!
//! A file that is neither pristine nor ours is refused rather than migrated. A
//! wallet that opens somebody else's database and starts writing tables into it
//! has already done the damage by the time anyone notices.
//!
//! # The durability settings are re-checked, not just set
//!
//! `synchronous=FULL` and the two full-fsync settings are what make a committed
//! transaction actually durable — on Apple platforms the difference between
//! `fsync` and `F_FULLFSYNC` is the difference between "the drive was told" and
//! "the drive did it". Any code anywhere can issue a `PRAGMA` that downgrades
//! them, so they are verified again at every ordering rather than trusted from
//! open.
//!
//! And automatic checkpointing is **off**. Left on, a checkpoint can fire
//! inside a commit and spend an fsync the three-barrier budget never allowed
//! for — so the gate would be measured against a number that silently varies
//! with how full the write-ahead log happened to be.

use std::path::{Path, PathBuf};

use rusqlite::{Connection, OpenFlags};

mod inspection;
/// Read-only recognition of a database's disposable inspection copy (S16).
pub(crate) fn inspection_recognized(database: &std::path::Path) -> bool {
    inspection::recognize(database)
}

/// Identifies a Roundtable table database. "RTBL" as a big-endian integer.
pub const APPLICATION_ID: i32 = 0x5254_424c;
/// Internal, unshipped storage profile. Nothing earlier migrates: a store
/// written by an older build is refused and must be wiped.
pub const SCHEMA_VERSION: i32 = 59;

/// Why a database could not be opened.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SqliteError {
    /// The path is not somewhere a database may be opened.
    UnsuitablePath,
    /// The file exists and is not a Roundtable table.
    NotOurs,
    /// SQLite reported the file as damaged.
    Corrupt,
    /// The durability settings are not what they must be.
    ///
    /// Its own answer because it is not a disk problem: something changed a
    /// pragma, and continuing would mean committing transactions that are not
    /// durable while believing they are.
    Undurable,
    /// The file could not be opened, created, or synced.
    Io,
}

/// Open or create a table's database.
///
/// # Errors
///
/// Any of [`SqliteError`].
pub fn open(path: &Path) -> Result<Connection, SqliteError> {
    let resolved = resolve(path)?;
    let existed = inspect(&resolved)?;
    inspection::cleanup(&resolved)?;

    if existed {
        // Even closing a read/write connection can checkpoint a crash-left WAL.
        // Inspect the committed profile through a reader before giving SQLite
        // permission to repair, checkpoint, or change the journal mode. The
        // caller's store lease covers both this reader and the eventual writer.
        // SQLite may rebuild its disposable SHM index and create a missing,
        // empty WAL; the database and every pre-existing WAL or rollback
        // journal belonging to an unsupported profile must remain untouched.
        let reader = Connection::open_with_flags(&resolved, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|_| SqliteError::Io)?;
        // In the browser this last connection can checkpoint the WAL even when
        // opened read-only. Leave the committed pages for the wallet's writer.
        reader
            .set_db_config(
                rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
                true,
            )
            .map_err(|_| SqliteError::Io)?;
        // Preserve the exact SQLite recovery error before the public error mapping.
        // All other read failures remain refusals, never invitations to repair originals.
        let probe = reader.query_row("PRAGMA application_id", [], |row| row.get::<_, i64>(0));
        if matches!(&probe, Err(rusqlite::Error::SqliteFailure(error, _))
            if error.extended_code == rusqlite::ffi::SQLITE_READONLY_ROLLBACK)
        {
            reader.close().map_err(|_| SqliteError::Io)?;
            inspection::classify_recovered_copy(&resolved)?;
        } else {
            probe.map_err(|_| SqliteError::Undurable)?;
            classify(&reader)?;
            reader.close().map_err(|_| SqliteError::Io)?;
        }
    }

    let connection = Connection::open(&resolved).map_err(|_| SqliteError::Io)?;
    exclusive(&connection)?;
    if !existed {
        restrict(&resolved)?;
        // The file's contents can survive a crash that loses its directory
        // entry, leaving a database that exists and cannot be found.
        sync_parent(&resolved)?;
    }

    let stamp = classify(&connection)?;
    configure(&connection)?;
    validate_pragmas(&connection)?;
    stamp.apply(&connection)?;

    let check: String = connection
        .query_row("PRAGMA quick_check", [], |row| row.get(0))
        .map_err(|_| SqliteError::Corrupt)?;
    if !check.eq_ignore_ascii_case("ok") {
        return Err(SqliteError::Corrupt);
    }

    create_schema(&connection)?;
    Ok(connection)
}

/// Re-check the durability settings.
///
/// Called at the start of every ordering. Setting them once at open and
/// trusting them afterwards would mean a single stray pragma anywhere turns
/// every later commit into a lie.
///
/// # Errors
///
/// [`SqliteError::Undurable`] if anything has changed.
pub fn validate_pragmas(connection: &Connection) -> Result<(), SqliteError> {
    let locking: String = query(connection, "PRAGMA locking_mode")?;
    let journal: String = query(connection, "PRAGMA journal_mode")?;
    let synchronous: i64 = query(connection, "PRAGMA synchronous")?;
    let foreign_keys: i64 = query(connection, "PRAGMA foreign_keys")?;
    let trusted_schema: i64 = query(connection, "PRAGMA trusted_schema")?;
    let fullfsync: i64 = query(connection, "PRAGMA fullfsync")?;
    let checkpoint_fullfsync: i64 = query(connection, "PRAGMA checkpoint_fullfsync")?;
    let autocheckpoint: i64 = query(connection, "PRAGMA wal_autocheckpoint")?;

    if !locking.eq_ignore_ascii_case("exclusive")
        || !journal.eq_ignore_ascii_case("wal")
        || synchronous != 2
        || foreign_keys != 1
        || trusted_schema != 0
        || fullfsync != 1
        || checkpoint_fullfsync != 1
        // Zero, not merely small: a checkpoint firing inside a commit spends an
        // fsync the barrier budget never allowed for.
        || autocheckpoint != 0
    {
        return Err(SqliteError::Undurable);
    }
    Ok(())
}

/// One connection owns the database on every platform, as the store's lease
/// already requires. Set before a connection first touches the WAL, the WAL
/// index lives in that connection's memory instead of a shared-memory file.
/// Browsers give SQLite no shared memory, so this is the one setting all three
/// apps can use.
fn exclusive(connection: &Connection) -> Result<(), SqliteError> {
    let locking: String = connection
        .query_row("PRAGMA locking_mode = EXCLUSIVE", [], |row| row.get(0))
        .map_err(|_| SqliteError::Io)?;
    if !locking.eq_ignore_ascii_case("exclusive") {
        return Err(SqliteError::Undurable);
    }
    Ok(())
}

fn configure(connection: &Connection) -> Result<(), SqliteError> {
    let mode: String = connection
        .query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))
        .map_err(|_| SqliteError::Io)?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(SqliteError::Undurable);
    }
    for (name, value) in [
        ("synchronous", "FULL"),
        ("fullfsync", "1"),
        ("checkpoint_fullfsync", "1"),
        ("foreign_keys", "1"),
        ("trusted_schema", "0"),
        ("wal_autocheckpoint", "0"),
    ] {
        connection
            .pragma_update(None, name, value)
            .map_err(|_| SqliteError::Io)?;
    }
    Ok(())
}

enum Stamp {
    None,
    Version,
    IdentityAndVersion,
}

impl Stamp {
    // Classification is read-only. Finish interrupted initialization only after
    // the writer's durability settings have been established and checked.
    fn apply(self, connection: &Connection) -> Result<(), SqliteError> {
        if matches!(self, Self::IdentityAndVersion) {
            connection
                .pragma_update(None, "application_id", APPLICATION_ID)
                .map_err(|_| SqliteError::Io)?;
        }
        if !matches!(self, Self::None) {
            connection
                .pragma_update(None, "user_version", SCHEMA_VERSION)
                .map_err(|_| SqliteError::Io)?;
        }
        Ok(())
    }
}

fn classify(connection: &Connection) -> Result<Stamp, SqliteError> {
    let application_id: i64 = query(connection, "PRAGMA application_id")?;
    let user_version: i64 = query(connection, "PRAGMA user_version")?;
    let objects: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'",
            [],
            |row| row.get(0),
        )
        .map_err(|_| SqliteError::Corrupt)?;

    // Ours, stamped, but not yet versioned. The two stamps are two separate
    // writes, so a crash between them leaves exactly this — and without an arm
    // for it the next open reads "not ours" and refuses the device's own
    // database permanently. Finishing the stamp is safe because the identifier
    // is already ours and nothing has been written under it.
    if application_id == i64::from(APPLICATION_ID) && user_version == 0 {
        return Ok(Stamp::Version);
    }

    let pristine = application_id == 0 && user_version == 0 && objects == 0;
    if pristine {
        return Ok(Stamp::IdentityAndVersion);
    }
    if application_id == i64::from(APPLICATION_ID) && user_version == i64::from(SCHEMA_VERSION) {
        return Ok(Stamp::None);
    }
    // Not ours, or ours from an older build. Refused rather than migrated: a
    // wallet that opens somebody else's database and starts writing has done
    // the damage before anyone notices, and the product has not shipped, so
    // an older store is a development store to wipe.
    Err(SqliteError::NotOurs)
}

/// Canonicalise the parent and rejoin the leaf.
///
/// Canonicalising the whole path would resolve a symlinked leaf too, which is
/// exactly the thing the next step needs to be able to see.
fn resolve(path: &Path) -> Result<PathBuf, SqliteError> {
    let parent = path.parent().ok_or(SqliteError::UnsuitablePath)?;
    let leaf = path.file_name().ok_or(SqliteError::UnsuitablePath)?;
    let parent = crate::os::fs::canonicalize(parent).map_err(|_| SqliteError::UnsuitablePath)?;
    if !crate::os::fs::metadata(&parent).is_ok_and(|metadata| metadata.is_dir()) {
        return Err(SqliteError::UnsuitablePath);
    }
    Ok(parent.join(leaf))
}

/// Whether the file already exists, refusing anything that is not a plain file.
fn inspect(path: &Path) -> Result<bool, SqliteError> {
    match crate::os::fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.is_file() {
                // A symlink, a directory, a socket. SQLite would follow the
                // first and create beside the others.
                return Err(SqliteError::UnsuitablePath);
            }
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(SqliteError::Io),
    }
}

fn restrict(path: &Path) -> Result<(), SqliteError> {
    use crate::os::unix::PermissionsExt as _;
    crate::os::fs::set_permissions(path, crate::os::fs::Permissions::from_mode(0o600))
        .map_err(|_| SqliteError::Io)
}

fn sync_parent(path: &Path) -> Result<(), SqliteError> {
    let parent = path.parent().ok_or(SqliteError::UnsuitablePath)?;
    crate::os::fs::File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| SqliteError::Io)
}

fn query<T: rusqlite::types::FromSql>(
    connection: &Connection,
    pragma: &str,
) -> Result<T, SqliteError> {
    connection
        .query_row(pragma, [], |row| row.get(0))
        .map_err(|_| SqliteError::Undurable)
}

/// Wallet projections, relay delivery obligations and the protected log watermark.
const TABLE_SCHEMA: &str = "
            -- Public, authenticated creation context. Invitation capabilities
            -- and account private keys never enter this row.
            CREATE TABLE IF NOT EXISTS formation_context (
                id             INTEGER PRIMARY KEY CHECK (id = 1),
                context        BLOB NOT NULL,
                -- The name itself; the context above commits to its hash.
                name           TEXT NOT NULL
            ) STRICT;

            -- Initialization is resumable only before the external ready marker.
            CREATE TABLE IF NOT EXISTS store_initialization (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                install_id BLOB NOT NULL CHECK (length(install_id) = 32)
            ) STRICT;

            -- One row per transaction anyone has proposed. Created by whichever
            -- ordering first has the motion in hand -- F3 for one that
            -- arrived, F2 for one composed here -- and never by an ordering of
            -- its own: a first sighting precedes no irreversible act that F2
            -- and F3 do not already precede, and an ordering costs an fsync.
            --
            -- The primary key enforces the set-once header: a row is created
            -- only from a header its proposer's stamp authenticates, or from
            -- this device's own preparation. first_seen_from and
            -- intake_member remain fixed, including across restart.
            CREATE TABLE IF NOT EXISTS motions (
                txid                    BLOB PRIMARY KEY NOT NULL,
                psbt                    BLOB NOT NULL,
                -- Peer-supplied and deliberately unconstrained. A CHECK here
                -- would let one member choose a byte that fails the whole
                -- inbound transaction, and a batch that cannot commit is a
                -- cursor that never advances again. The bound that matters is
                -- applied by the payload decoder, before any of this.
                memo                    TEXT NOT NULL,
                proposer_slot           INTEGER NOT NULL,
                replaces                BLOB,
                -- Which of the two ways this motion reached this device, not a
                -- seat and not a time. Written from which ordering created the
                -- row, so a peer can neither set it nor change it.
                first_seen_from         TEXT NOT NULL
                    CHECK (first_seen_from IN ('mine','peer')),
                -- How many arrivals tried to change a header already fixed.
                -- Should be zero. A column rather than a counter in memory
                -- because the arrival carrying the alteration is written to
                -- `inbox_seen` in the same transaction and never examined
                -- again: a count a restart erased was a count of the only
                -- chance anyone had to notice.
                altered                 INTEGER NOT NULL DEFAULT 0,
                -- Immutable member whose seal first introduced this motion.
                -- Quota ownership does not change when original prose arrives.
                intake_member           INTEGER NOT NULL DEFAULT 0 CHECK(intake_member BETWEEN 0 AND 255),
                -- Derived only from locally verified threshold signatures.
                signing_complete        INTEGER NOT NULL DEFAULT 0 CHECK(signing_complete IN (0,1)),
                signed_by_me_at         INTEGER,
                broadcast_attempted_at  INTEGER
            ) STRICT;

            CREATE INDEX IF NOT EXISTS motions_pending_intake ON motions(intake_member)
                WHERE first_seen_from='peer' AND signed_by_me_at IS NULL AND signing_complete=0;

            -- Cross-binding to the append-only log. install_id says whose log
            -- this is; last_log_seq is a LOW WATER MARK, so a log ahead of it
            -- replays and only a log behind it fails closed.
            CREATE TABLE IF NOT EXISTS latch_meta (
                id             INTEGER PRIMARY KEY CHECK (id = 1),
                install_id     BLOB NOT NULL,
                last_log_seq   INTEGER NOT NULL
            ) STRICT;

            -- Wraps owed to relays, holding their exact bytes so a republish
            -- is byte-identical and keeps its event identifier.
            CREATE TABLE IF NOT EXISTS outbox (
                event_id       BLOB PRIMARY KEY NOT NULL,
                txid           BLOB,
                nonce_allocation BLOB CHECK(nonce_allocation IS NULL OR (txid IS NULL AND length(nonce_allocation)=16)),
                event_json     BLOB NOT NULL,
                relay_ok_mask  INTEGER NOT NULL DEFAULT 0,
                relay_list_hash BLOB NOT NULL,
                size_class     INTEGER NOT NULL,
                created_at     INTEGER NOT NULL,
                remints        INTEGER NOT NULL DEFAULT 0
            ) STRICT;

            CREATE INDEX IF NOT EXISTS outbox_nonce_allocation ON outbox(nonce_allocation)
                WHERE nonce_allocation IS NOT NULL;

            CREATE TABLE IF NOT EXISTS outbox_attempts (
                event_id BLOB NOT NULL REFERENCES outbox(event_id) ON DELETE CASCADE,
                relay INTEGER NOT NULL CHECK (relay BETWEEN 0 AND 7),
                state TEXT NOT NULL CHECK (state IN ('pending','in_flight','blocked','acknowledged')),
                deadline INTEGER NOT NULL,
                failures INTEGER NOT NULL,
                reason TEXT,
                PRIMARY KEY (event_id, relay)
            ) STRICT;

            -- Durable original signed evidence survives completed relay retries.
            -- Only verified, useful spend artifacts are inserted, with the
            -- motion merge in F3 or the local signature/outbox in F2.
            CREATE TABLE IF NOT EXISTS retained_artifacts (
                logical_id     BLOB PRIMARY KEY NOT NULL CHECK(length(logical_id)=32),
                author         BLOB NOT NULL CHECK(length(author)=32),
                seal_json      BLOB NOT NULL CHECK(length(seal_json)<=65536),
                txid           BLOB NOT NULL REFERENCES motions(txid),
                retained_at    INTEGER NOT NULL CHECK(retained_at>=0),
                next_refresh_at INTEGER NOT NULL CHECK(next_refresh_at>=0),
                refreshes      INTEGER NOT NULL DEFAULT 0 CHECK(refreshes>=0)
            ) STRICT;
            CREATE INDEX IF NOT EXISTS retained_artifacts_due ON retained_artifacts(next_refresh_at,author);
            CREATE INDEX IF NOT EXISTS retained_artifacts_motion ON retained_artifacts(txid);

            CREATE TABLE IF NOT EXISTS maintenance_meta (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                credit_at INTEGER NOT NULL, generation_credit INTEGER NOT NULL,
                byte_credit INTEGER NOT NULL, last_mint INTEGER,
                generated INTEGER NOT NULL, acknowledged INTEGER NOT NULL, expired INTEGER NOT NULL,
                last_first_author BLOB NOT NULL CHECK(length(last_first_author)=32),
                last_recurring_author BLOB NOT NULL CHECK(length(last_recurring_author)=32),
                last_send_event BLOB NOT NULL CHECK(length(last_send_event)=32),
                last_send_relay INTEGER NOT NULL
            ) STRICT;
            INSERT OR IGNORE INTO maintenance_meta VALUES(1,0,240,3774873600,NULL,0,0,0,zeroblob(32),zeroblob(32),zeroblob(32),0);
            CREATE TABLE IF NOT EXISTS maintenance_generations (
                generation INTEGER PRIMARY KEY,
                logical_id BLOB NOT NULL REFERENCES retained_artifacts(logical_id),
                event_id BLOB UNIQUE NOT NULL CHECK(length(event_id)=32),
                enqueued_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
                relay_count INTEGER NOT NULL CHECK(relay_count BETWEEN 1 AND 8),
                acknowledged_mask INTEGER NOT NULL DEFAULT 0,
                outcome TEXT NOT NULL CHECK(outcome IN ('pending','acknowledged','expired')),
                completed_at INTEGER
            ) STRICT;
            CREATE UNIQUE INDEX IF NOT EXISTS maintenance_one_pending
                ON maintenance_generations(logical_id) WHERE outcome='pending';
            -- Refusal/backoff survives a fresh outer identifier. Artifact-scoped:
            -- one malformed artifact cannot block unrelated retained evidence.
            CREATE TABLE IF NOT EXISTS maintenance_relay_gates (
                logical_id BLOB NOT NULL REFERENCES retained_artifacts(logical_id),
                relay INTEGER NOT NULL CHECK(relay BETWEEN 0 AND 7),
                state TEXT NOT NULL CHECK(state IN ('pending','blocked')),
                deadline INTEGER NOT NULL, failures INTEGER NOT NULL, reason TEXT,
                PRIMARY KEY(logical_id,relay)
            ) STRICT;

            CREATE TABLE IF NOT EXISTS maintenance_target_gates (
                relay INTEGER PRIMARY KEY CHECK(relay BETWEEN 0 AND 7),
                state TEXT NOT NULL CHECK(state IN ('pending','blocked')),
                deadline INTEGER NOT NULL, failures INTEGER NOT NULL, reason TEXT
            ) STRICT;

            -- Bounded outer-ID cache. Permanent action deduplication is keyed
            -- by the inner identity in retained_artifacts, independent of wrap.
            CREATE TABLE IF NOT EXISTS inbox_seen (
                event_id       BLOB PRIMARY KEY NOT NULL,
                seen_at        INTEGER NOT NULL
            ) STRICT;

            -- Keyed by PLANE, not by relay: the courier keeps one cursor and
            -- proposes the minimum across the relays it is connected to, and formation and spending
            -- share a relay list, so whichever committed last would otherwise
            -- overwrite the other.
            CREATE TABLE IF NOT EXISTS cursor (
                plane          TEXT PRIMARY KEY NOT NULL CHECK (plane IN ('formation','table')),
                max_created_at INTEGER NOT NULL
            ) STRICT;

";

/// Journal checkpoint metadata and the local SQL charge records.
const CHECKPOINT_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS journal_checkpoint_meta (
 id INTEGER PRIMARY KEY CHECK(id=1), generation INTEGER NOT NULL CHECK(generation>0),
 base_sequence INTEGER NOT NULL CHECK(base_sequence>=0),
 snapshot_root BLOB NOT NULL CHECK(length(snapshot_root)=32),
 predecessor_head BLOB NOT NULL CHECK(length(predecessor_head)=32)
) STRICT;
CREATE TABLE IF NOT EXISTS peer_sql_charges(id BLOB PRIMARY KEY NOT NULL CHECK(length(id)=32),owner INTEGER NOT NULL CHECK(owner BETWEEN 0 AND 19),bytes INTEGER NOT NULL CHECK(bytes>=0)) STRICT;
CREATE TABLE IF NOT EXISTS local_delivery_consumption(
 scope BLOB NOT NULL CHECK(length(scope)=32),generation INTEGER NOT NULL CHECK(generation>0),
 event_id BLOB NOT NULL UNIQUE CHECK(length(event_id)=32),txid BLOB NOT NULL CHECK(length(txid)=32),
 reserved_bytes INTEGER NOT NULL CHECK(reserved_bytes>=0),PRIMARY KEY(scope,generation,event_id)
) STRICT;
CREATE TABLE IF NOT EXISTS local_action_sql_applications(
 scope BLOB NOT NULL CHECK(length(scope)=32),generation INTEGER NOT NULL CHECK(generation>0),
 txid BLOB NOT NULL CHECK(length(txid)=32),PRIMARY KEY(scope,generation)
) STRICT;
CREATE TABLE IF NOT EXISTS admission_receipts (
 ticket BLOB PRIMARY KEY NOT NULL CHECK(length(ticket)=32),generation INTEGER NOT NULL CHECK(generation>0),
 receipt_digest BLOB NOT NULL CHECK(length(receipt_digest)=32),txid BLOB NOT NULL CHECK(length(txid)=32),
 logical_id BLOB NOT NULL CHECK(length(logical_id)=32),owner INTEGER NOT NULL CHECK(owner BETWEEN 0 AND 19),
 context BLOB NOT NULL CHECK(length(context)=32)
) STRICT;
";

/// Every table a table's database has, created in one transaction.
///
/// STRICT throughout: without it SQLite stores whatever it is given and a
/// mistyped write becomes a value nobody expected, discovered much later.
/// There are no steps to replay: a store an older build wrote is refused
/// before this runs, and every statement is idempotent, so a reopen changes
/// nothing.
fn create_schema(connection: &Connection) -> Result<(), SqliteError> {
    let recovery = super::orderings::recovery::SCHEMA;
    let names = super::orderings::member_names::SCHEMA;
    let proposals = super::proposals::SCHEMA;
    let fixed_delivery = super::orderings::fixed_delivery_cache::SCHEMA;
    let fixed_inbox = super::orderings::fixed_inbox::SCHEMA;
    let tally_inventory = super::orderings::tally_inventory_store::SCHEMA;
    let tally_delivery = super::orderings::tally_delivery_store::SCHEMA;
    let tally_session_evidence = super::orderings::tally_session_evidence::SCHEMA;
    let tally_notices = super::orderings::tally_notice_store::SCHEMA;
    let negotiation = super::orderings::negotiation::SCHEMA;
    let preparation = super::proposals::PREPARATION_SCHEMA;
    let broadcast = super::orderings::broadcast_state::SCHEMA;
    let comments = super::orderings::proposal_comments::SCHEMA;
    connection
        .execute_batch(&format!(
            "BEGIN IMMEDIATE;
            {TABLE_SCHEMA} {recovery}
            {names} {proposals} {fixed_delivery} {fixed_inbox} {tally_inventory} {tally_delivery} {tally_session_evidence} {tally_notices} {negotiation}
            {preparation} {CHECKPOINT_SCHEMA} {broadcast} {comments}
            COMMIT;"
        ))
        .map_err(|_| SqliteError::Io)
}
