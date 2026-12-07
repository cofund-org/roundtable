//! Recover only a disposable copy when SQLite cannot classify a hot journal read-only.

use crate::os::fs::{File, Metadata};
use crate::os::unix::{DirBuilderExt as _, MetadataExt as _};
use std::io::Read as _;
use std::path::{Path, PathBuf};

use crate::os::rfs::{Mode, OFlags};
use rusqlite::Connection;

use super::{classify, SqliteError};

const MAX_COPY_BYTES: u64 = 128 * 1024 * 1024;
const MAX_CACHE_BYTES: u64 = 256 * 1024 * 1024;
const FILES: [&str; 4] = [
    "inspection.db",
    "inspection.db-journal",
    "inspection.db-wal",
    "inspection.db-shm",
];

fn cache_path(database: &Path) -> PathBuf {
    let mut name = database.as_os_str().to_os_string();
    name.push("-inspection");
    PathBuf::from(name)
}

fn private_owned(metadata: &Metadata) -> bool {
    metadata.uid() == crate::os::geteuid().as_raw() && metadata.mode() & 0o077 == 0
}

fn check_file(metadata: &Metadata) -> Result<(), SqliteError> {
    if !metadata.is_file()
        || !private_owned(metadata)
        || metadata.nlink() != 1
        || metadata.len() > MAX_COPY_BYTES
    {
        return Err(SqliteError::UnsuitablePath);
    }
    Ok(())
}

/// Check a reserved cache without changing it: only the known files, each
/// private, owned, single-link and bounded, together within the cache limit.
fn validate(directory: &Path, metadata: &Metadata) -> Result<Vec<PathBuf>, SqliteError> {
    if !metadata.is_dir() || !private_owned(metadata) {
        return Err(SqliteError::UnsuitablePath);
    }
    let mut paths = Vec::new();
    let mut total = 0u64;
    for entry in crate::os::fs::read_dir(directory).map_err(|_| SqliteError::Io)? {
        let entry = entry.map_err(|_| SqliteError::Io)?;
        if paths.len() == FILES.len() || !FILES.iter().any(|name| entry.file_name() == *name) {
            return Err(SqliteError::UnsuitablePath);
        }
        let path = entry.path();
        let metadata = crate::os::fs::symlink_metadata(&path).map_err(|_| SqliteError::Io)?;
        check_file(&metadata)?;
        total = total
            .checked_add(metadata.len())
            .ok_or(SqliteError::UnsuitablePath)?;
        if total > MAX_CACHE_BYTES {
            return Err(SqliteError::UnsuitablePath);
        }
        paths.push(path);
    }
    Ok(paths)
}

/// Validate the complete reserved cache before removing anything. In particular, an
/// unknown entry or symlink must never turn cleanup into removal of somebody else's data.
pub(super) fn cleanup(database: &Path) -> Result<(), SqliteError> {
    let directory = cache_path(database);
    let metadata = match crate::os::fs::symlink_metadata(&directory) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(SqliteError::Io),
    };
    for path in validate(&directory, &metadata)? {
        crate::os::fs::remove_file(path).map_err(|_| SqliteError::Io)?;
    }
    crate::os::fs::remove_dir(directory).map_err(|_| SqliteError::Io)
}

/// Read-only recognition of `<database>-inspection` for hosts (S16), under the
/// same rules cleanup applies. Nothing is removed or created.
pub(super) fn recognize(database: &Path) -> bool {
    let directory = cache_path(database);
    crate::os::fs::symlink_metadata(&directory)
        .is_ok_and(|metadata| validate(&directory, &metadata).is_ok())
}

fn copy_file(
    source: &Path,
    destination: &Path,
    total: &mut u64,
    required: bool,
) -> Result<(), SqliteError> {
    let descriptor =
        match crate::os::rfs::open(source, OFlags::RDONLY | OFlags::NOFOLLOW, Mode::empty()) {
            Ok(descriptor) => descriptor,
            Err(crate::os::Errno::NOENT) if !required => return Ok(()),
            Err(_) => return Err(SqliteError::UnsuitablePath),
        };
    let input = File::from(descriptor);
    let metadata = input.metadata().map_err(|_| SqliteError::Io)?;
    check_file(&metadata)?;
    *total = total
        .checked_add(metadata.len())
        .ok_or(SqliteError::UnsuitablePath)?;
    if *total > MAX_COPY_BYTES {
        return Err(SqliteError::UnsuitablePath);
    }
    let output = crate::os::rfs::open(
        destination,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|_| SqliteError::Io)?;
    let mut output = File::from(output);
    let mut limited = (&input).take(metadata.len());
    if std::io::copy(&mut limited, &mut output).map_err(|_| SqliteError::Io)? != metadata.len()
        || input.metadata().map_err(|_| SqliteError::Io)?.len() != metadata.len()
    {
        return Err(SqliteError::Io);
    }
    Ok(())
}

/// Called only after SQLITE_READONLY_ROLLBACK, while the caller retains the store lease.
/// SQLite recovers and classifies the copy; originals receive no write access on failure.
pub(super) fn classify_recovered_copy(database: &Path) -> Result<(), SqliteError> {
    cleanup(database)?;
    let directory = cache_path(database);
    crate::os::fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .map_err(|_| SqliteError::Io)?;
    let result = (|| {
        let mut total = 0u64;
        for (suffix, name, required) in [
            ("", "inspection.db", true),
            ("-journal", "inspection.db-journal", true),
            ("-wal", "inspection.db-wal", false),
        ] {
            let mut source = database.as_os_str().to_os_string();
            source.push(suffix);
            copy_file(
                Path::new(&source),
                &directory.join(name),
                &mut total,
                required,
            )?;
        }
        let recovered =
            Connection::open(directory.join("inspection.db")).map_err(|_| SqliteError::Io)?;
        classify(&recovered)?;
        let integrity: String = recovered
            .query_row("PRAGMA quick_check", [], |row| row.get(0))
            .map_err(|_| SqliteError::Corrupt)?;
        if !integrity.eq_ignore_ascii_case("ok") {
            return Err(SqliteError::Corrupt);
        }
        recovered.close().map_err(|_| SqliteError::Io)?;
        Ok(())
    })();
    // Cleanup failure is a refusal too, even if recovered classification succeeded.
    cleanup(database)?;
    result
}
