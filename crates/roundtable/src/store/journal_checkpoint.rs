//! Physical checkpoint generations for the protected table journal.
//!
//! This module owns file formats and durable publication, not the meaning of
//! journal records. The caller must compare a candidate snapshot with full
//! history before committing SQL preparation, and must commit that SQL before
//! [`publish_selector`] makes a new generation active.

use crate::os::fs::{File, OpenOptions};
use crate::os::unix::{MetadataExt as _, OpenOptionsExt as _};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use bitcoin::hashes::{sha256, Hash as _, HashEngine as _};

use super::log::{self, ParsedLog};
use crate::table::seams::StoreLayout;

const CHECKPOINT_MAGIC: [u8; 8] = *b"MDKCP2\0\0";
const TAIL_MAGIC: [u8; 8] = *b"MDKTL2\0\0";
const READY_MAGIC: [u8; 8] = *b"MDKRDY2\0";
const CHECKPOINT_TAG: &[u8] = b"MDK/LatchLog/Checkpoint/v2";
const TAIL_TAG: &[u8] = b"MDK/LatchLog/TailHeader/v2";
const READY_TAG: &[u8] = b"MDK/LatchLog/Ready/v2";
const CHAIN_TAG: &[u8] = b"MDK/LatchLog/CheckpointChain/v2";
const DIGEST_BYTES: usize = 32;
const CHECKPOINT_FIXED: usize = 8 + 8 + 8 + 32 + 8;
const TAIL_BODY_BYTES: usize = 8 + 8 + 8 + 32 + 32;
const READY_BODY_BYTES: usize = TAIL_BODY_BYTES + 32;
pub(crate) const TAIL_HEADER_BYTES: usize = TAIL_BODY_BYTES + DIGEST_BYTES;

/// A selected or prepared generation's immutable commitment. Sequence numbers
/// remain absolute across every rotation; generation zero is the v1 log.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct GenerationMeta {
    pub generation: u64,
    pub base_sequence: u64,
    pub predecessor_head: [u8; 32],
    pub snapshot_root: [u8; 32],
    pub tail_header_digest: [u8; 32],
}

/// Reconstruct the complete physical commitment from the SQL fields. The
/// selector additionally carries the tail-header digest, derived here rather
/// than stored a second time in SQL.
pub(crate) fn meta_from_sql(
    install: &[u8; 32],
    generation: u64,
    base_sequence: u64,
    predecessor_head: [u8; 32],
    snapshot_root: [u8; 32],
) -> Result<GenerationMeta, CheckpointError> {
    if generation == 0 || base_sequence == u64::MAX {
        return Err(CheckpointError::Corrupt);
    }
    let mut meta = GenerationMeta {
        generation,
        base_sequence,
        predecessor_head,
        snapshot_root,
        tail_header_digest: [0; 32],
    };
    let tail = tail_header(install, &meta);
    meta.tail_header_digest = tail[TAIL_BODY_BYTES..]
        .try_into()
        .expect("fixed digest length");
    Ok(meta)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CheckpointError {
    Missing,
    Unsuitable,
    Corrupt,
    TooLarge,
    Io,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Ready {
    InitialLog,
    Checkpoint(GenerationMeta),
}

/// A fully verified physical generation. `snapshot` still needs the caller's
/// typed record validation and old-history equivalence proof before promotion.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct VerifiedGeneration {
    pub meta: GenerationMeta,
    pub snapshot: Vec<u8>,
    pub tail: ParsedLog,
    pub tail_path: PathBuf,
}

/// The immutable path for one generation's checkpoint.
pub(crate) fn checkpoint_path(layout: &StoreLayout, generation: u64) -> PathBuf {
    with_suffix(&layout.log, &format!(".checkpoint.g{generation}"))
}

/// The append-only path for one generation's tail.
pub(crate) fn tail_path(layout: &StoreLayout, generation: u64) -> PathBuf {
    with_suffix(&layout.log, &format!(".tail.g{generation}"))
}

pub(crate) fn ready_path(layout: &StoreLayout) -> PathBuf {
    with_suffix(&layout.log, ".ready")
}

/// A selector prepared for the next generation, left only by a crash.
pub(crate) fn pending_path(layout: &StoreLayout) -> PathBuf {
    with_suffix(&ready_path(layout), ".pending")
}

/// The largest ready or pending selector file.
pub(crate) const SELECTOR_BYTES: usize = READY_BODY_BYTES + DIGEST_BYTES;

/// The reserved name prefixes of generation files beside `layout.log`.
pub(crate) fn generation_prefixes(layout: &StoreLayout) -> Option<(String, String)> {
    let leaf = layout.log.file_name()?.to_str()?;
    Some((format!("{leaf}.checkpoint.g"), format!("{leaf}.tail.g")))
}

/// A canonical generation number: at least one, decimal, no leading zero.
pub(crate) fn generation_number(suffix: &str) -> Option<u64> {
    let generation = suffix.parse::<u64>().ok()?;
    (generation != 0 && suffix == generation.to_string()).then_some(generation)
}

/// Discover at most the immediately following unselected generation. Such
/// files can be left by a crash before SQL preparation. Any higher generation
/// gap, malformed reserved name, foreign inode, or tail with possible frames
/// refuses instead of silently reopening an older history.
pub(crate) fn discover_unselected(
    layout: &StoreLayout,
    highest_authorized: u64,
) -> Result<Option<u64>, CheckpointError> {
    let parent = layout.log.parent().ok_or(CheckpointError::Io)?;
    let leaf = layout
        .log
        .file_name()
        .ok_or(CheckpointError::Io)?
        .to_string_lossy();
    let checkpoint_prefix = format!("{leaf}.checkpoint.g");
    let tail_prefix = format!("{leaf}.tail.g");
    let next = highest_authorized
        .checked_add(1)
        .ok_or(CheckpointError::Corrupt)?;
    let mut found = false;
    let mut count = 0usize;
    for entry in crate::os::fs::read_dir(parent).map_err(|_| CheckpointError::Io)? {
        let entry = entry.map_err(|_| CheckpointError::Io)?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let (suffix, maximum) = if let Some(suffix) = name.strip_prefix(&checkpoint_prefix) {
            (suffix, log::MAX_LOG_BYTES)
        } else if let Some(suffix) = name.strip_prefix(&tail_prefix) {
            (suffix, TAIL_HEADER_BYTES)
        } else {
            continue;
        };
        count = count.checked_add(1).ok_or(CheckpointError::Corrupt)?;
        if count > 16 {
            return Err(CheckpointError::Corrupt);
        }
        let generation = generation_number(suffix).ok_or(CheckpointError::Corrupt)?;
        if generation > highest_authorized {
            if generation != next {
                return Err(CheckpointError::Corrupt);
            }
            let (file, _) = checked_file(&entry.path(), maximum)?;
            drop(file);
            found = true;
        }
    }
    Ok(found.then_some(next))
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    name.into()
}

fn digest(tag: &[u8], install: &[u8; 32], body: &[u8]) -> [u8; 32] {
    let tag_hash = sha256::Hash::hash(tag);
    let mut engine = sha256::Hash::engine();
    engine.input(tag_hash.as_ref());
    engine.input(tag_hash.as_ref());
    engine.input(install);
    engine.input(body);
    sha256::Hash::from_engine(engine).to_byte_array()
}

fn checkpoint_bytes(
    install: &[u8; 32],
    generation: u64,
    base_sequence: u64,
    predecessor_head: &[u8; 32],
    snapshot: &[u8],
) -> Result<(Vec<u8>, [u8; 32]), CheckpointError> {
    let total = CHECKPOINT_FIXED
        .checked_add(snapshot.len())
        .and_then(|value| value.checked_add(DIGEST_BYTES))
        .ok_or(CheckpointError::TooLarge)?;
    if total > log::MAX_LOG_BYTES || generation == 0 || base_sequence == u64::MAX {
        return Err(CheckpointError::TooLarge);
    }
    let length = u64::try_from(snapshot.len()).map_err(|_| CheckpointError::TooLarge)?;
    let mut bytes = Vec::with_capacity(total);
    bytes.extend_from_slice(&CHECKPOINT_MAGIC);
    bytes.extend_from_slice(&generation.to_be_bytes());
    bytes.extend_from_slice(&base_sequence.to_be_bytes());
    bytes.extend_from_slice(predecessor_head);
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(snapshot);
    let root = digest(CHECKPOINT_TAG, install, &bytes);
    bytes.extend_from_slice(&root);
    Ok((bytes, root))
}

fn tail_body(meta: &GenerationMeta) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(TAIL_BODY_BYTES);
    bytes.extend_from_slice(&TAIL_MAGIC);
    bytes.extend_from_slice(&meta.generation.to_be_bytes());
    bytes.extend_from_slice(&meta.base_sequence.to_be_bytes());
    bytes.extend_from_slice(&meta.predecessor_head);
    bytes.extend_from_slice(&meta.snapshot_root);
    bytes
}

fn tail_header(install: &[u8; 32], meta: &GenerationMeta) -> Vec<u8> {
    let mut bytes = tail_body(meta);
    bytes.extend_from_slice(&digest(TAIL_TAG, install, &bytes));
    bytes
}

fn initial_head(install: &[u8; 32], meta: &GenerationMeta) -> [u8; 32] {
    digest(CHAIN_TAG, install, &tail_body(meta))
}

fn ready_bytes(install: &[u8; 32], meta: &GenerationMeta) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(READY_BODY_BYTES + DIGEST_BYTES);
    bytes.extend_from_slice(&READY_MAGIC);
    bytes.extend_from_slice(&meta.generation.to_be_bytes());
    bytes.extend_from_slice(&meta.base_sequence.to_be_bytes());
    bytes.extend_from_slice(&meta.predecessor_head);
    bytes.extend_from_slice(&meta.snapshot_root);
    bytes.extend_from_slice(&meta.tail_header_digest);
    bytes.extend_from_slice(&digest(READY_TAG, install, &bytes));
    bytes
}

fn checked_file(path: &Path, max: usize) -> Result<(File, usize), CheckpointError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(crate::os::rfs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::NotFound => CheckpointError::Missing,
            _ => CheckpointError::Io,
        })?;
    let metadata = file.metadata().map_err(|_| CheckpointError::Io)?;
    if !metadata.is_file()
        || metadata.uid() != crate::os::geteuid().as_raw()
        || metadata.nlink() != 1
        || metadata.mode() & 0o777 != 0o600
    {
        return Err(CheckpointError::Unsuitable);
    }
    let length = usize::try_from(metadata.len()).map_err(|_| CheckpointError::TooLarge)?;
    if length > max {
        return Err(CheckpointError::TooLarge);
    }
    Ok((file, length))
}

fn read_checked(path: &Path, max: usize) -> Result<Vec<u8>, CheckpointError> {
    let (mut file, length) = checked_file(path, max)?;
    let mut bytes = Vec::with_capacity(length);
    (&mut file)
        .take(u64::try_from(max).map_err(|_| CheckpointError::TooLarge)? + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| CheckpointError::Io)?;
    if bytes.len() != length
        || file.metadata().map_err(|_| CheckpointError::Io)?.len() != length as u64
    {
        return Err(CheckpointError::Io);
    }
    Ok(bytes)
}

fn write_exclusive(path: &Path, bytes: &[u8]) -> Result<(), CheckpointError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(crate::os::rfs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)
        .map_err(|_| CheckpointError::Io)?;
    file.write_all(bytes).map_err(|_| CheckpointError::Io)?;
    file.sync_all().map_err(|_| CheckpointError::Io)?;
    let metadata = file.metadata().map_err(|_| CheckpointError::Io)?;
    if !metadata.is_file()
        || metadata.uid() != crate::os::geteuid().as_raw()
        || metadata.nlink() != 1
        || metadata.mode() & 0o777 != 0o600
        || metadata.len() != bytes.len() as u64
    {
        return Err(CheckpointError::Unsuitable);
    }
    sync_parent(path)
}

fn sync_parent(path: &Path) -> Result<(), CheckpointError> {
    File::open(path.parent().ok_or(CheckpointError::Io)?)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| CheckpointError::Io)
}

/// Write and sync immutable generation files while the old selector remains
/// authoritative. The caller must prove the snapshot has the same protected
/// meaning as the old full journal before preparing SQL to point at it.
pub(crate) fn prepare_generation(
    layout: &StoreLayout,
    install: &[u8; 32],
    generation: u64,
    base_sequence: u64,
    predecessor_head: [u8; 32],
    snapshot: &[u8],
) -> Result<GenerationMeta, CheckpointError> {
    let (checkpoint, root) = checkpoint_bytes(
        install,
        generation,
        base_sequence,
        &predecessor_head,
        snapshot,
    )?;
    let mut meta = GenerationMeta {
        generation,
        base_sequence,
        predecessor_head,
        snapshot_root: root,
        tail_header_digest: [0; 32],
    };
    let tail = tail_header(install, &meta);
    meta.tail_header_digest = tail[TAIL_BODY_BYTES..]
        .try_into()
        .expect("fixed tail header digest length");
    let checkpoint_file = checkpoint_path(layout, generation);
    let tail_file = tail_path(layout, generation);
    let checkpoint_exists = crate::os::fs::symlink_metadata(&checkpoint_file).is_ok();
    let tail_exists = crate::os::fs::symlink_metadata(&tail_file).is_ok();
    // A crash can leave fully synced candidate files before SQL preparation.
    // Exact bytes are safe to reuse; a different candidate under the same
    // generation name is never overwritten or silently adopted.
    if checkpoint_exists && read_checked(&checkpoint_file, log::MAX_LOG_BYTES)? != checkpoint {
        return Err(CheckpointError::Corrupt);
    }
    if tail_exists && read_checked(&tail_file, log::MAX_LOG_BYTES)? != tail {
        return Err(CheckpointError::Corrupt);
    }
    if !checkpoint_exists {
        write_exclusive(&checkpoint_file, &checkpoint)?;
    }
    if !tail_exists {
        write_exclusive(&tail_file, &tail)?;
    }
    let verified = read_generation(layout, install, meta)?;
    if verified.snapshot != snapshot
        || verified.tail.next_sequence() != base_sequence + 1
        || verified.tail.torn_tail
    {
        return Err(CheckpointError::Corrupt);
    }
    Ok(meta)
}

/// Verify physical checkpoint and tail bytes against SQL or selector metadata.
/// The typed snapshot still needs the caller's semantic decoder and validation.
pub(crate) fn read_generation(
    layout: &StoreLayout,
    install: &[u8; 32],
    meta: GenerationMeta,
) -> Result<VerifiedGeneration, CheckpointError> {
    if meta.generation == 0 || meta.base_sequence == u64::MAX {
        return Err(CheckpointError::Corrupt);
    }
    let checkpoint = read_checked(
        &checkpoint_path(layout, meta.generation),
        log::MAX_LOG_BYTES,
    )?;
    if checkpoint.len() < CHECKPOINT_FIXED + DIGEST_BYTES
        || checkpoint[..8] != CHECKPOINT_MAGIC
        || u64::from_be_bytes(checkpoint[8..16].try_into().expect("fixed slice")) != meta.generation
        || u64::from_be_bytes(checkpoint[16..24].try_into().expect("fixed slice"))
            != meta.base_sequence
        || checkpoint[24..56] != meta.predecessor_head
    {
        return Err(CheckpointError::Corrupt);
    }
    let declared = u64::from_be_bytes(checkpoint[56..64].try_into().expect("fixed slice"));
    let snapshot_len = usize::try_from(declared).map_err(|_| CheckpointError::TooLarge)?;
    if CHECKPOINT_FIXED
        .checked_add(snapshot_len)
        .and_then(|len| len.checked_add(DIGEST_BYTES))
        != Some(checkpoint.len())
    {
        return Err(CheckpointError::Corrupt);
    }
    let body_end = checkpoint.len() - DIGEST_BYTES;
    let root = digest(CHECKPOINT_TAG, install, &checkpoint[..body_end]);
    if checkpoint[body_end..] != meta.snapshot_root || root != meta.snapshot_root {
        return Err(CheckpointError::Corrupt);
    }
    let expected_header = tail_header(install, &meta);
    if expected_header[TAIL_BODY_BYTES..] != meta.tail_header_digest {
        return Err(CheckpointError::Corrupt);
    }
    let active = tail_path(layout, meta.generation);
    let tail_bytes = read_checked(&active, log::MAX_LOG_BYTES)?;
    if snapshot_len
        .checked_add(tail_bytes.len())
        .is_none_or(|total| total > log::MAX_LOG_BYTES)
    {
        return Err(CheckpointError::TooLarge);
    }
    let parsed = log::parse_from(
        &tail_bytes,
        install,
        &expected_header,
        meta.base_sequence,
        initial_head(install, &meta),
    )
    .map_err(|_| CheckpointError::Corrupt)?;
    Ok(VerifiedGeneration {
        meta,
        snapshot: checkpoint[CHECKPOINT_FIXED..body_end].to_vec(),
        tail: parsed,
        tail_path: active,
    })
}

/// Read the selector. A v1 marker is recognized without changing it, so old
/// stores can rotate in place without a destructive reset.
pub(crate) fn read_ready(
    layout: &StoreLayout,
    install: &[u8; 32],
) -> Result<Ready, CheckpointError> {
    let bytes = read_checked(&ready_path(layout), READY_BODY_BYTES + DIGEST_BYTES)?;
    if bytes == log::header(install) {
        return Ok(Ready::InitialLog);
    }
    if bytes.len() != READY_BODY_BYTES + DIGEST_BYTES || bytes[..8] != READY_MAGIC {
        return Err(CheckpointError::Corrupt);
    }
    let expected = digest(READY_TAG, install, &bytes[..READY_BODY_BYTES]);
    if bytes[READY_BODY_BYTES..] != expected {
        return Err(CheckpointError::Corrupt);
    }
    let meta = GenerationMeta {
        generation: u64::from_be_bytes(bytes[8..16].try_into().expect("fixed slice")),
        base_sequence: u64::from_be_bytes(bytes[16..24].try_into().expect("fixed slice")),
        predecessor_head: bytes[24..56].try_into().expect("fixed slice"),
        snapshot_root: bytes[56..88].try_into().expect("fixed slice"),
        tail_header_digest: bytes[88..120].try_into().expect("fixed slice"),
    };
    if meta.generation == 0 || meta.base_sequence == u64::MAX {
        return Err(CheckpointError::Corrupt);
    }
    Ok(Ready::Checkpoint(meta))
}

/// Publish the SQL-prepared generation as the active file selection. Callers
/// must hold the stable store lease, have durably committed matching SQL
/// metadata, and have completed full semantic candidate validation. This only
/// changes the selector; it cannot itself certify the SQL prerequisites.
pub(crate) fn publish_selector(
    layout: &StoreLayout,
    install: &[u8; 32],
    meta: GenerationMeta,
    expected_previous: Ready,
) -> Result<(), CheckpointError> {
    match read_ready(layout, install)? {
        Ready::Checkpoint(current) if current == meta => return Ok(()),
        current if current == expected_previous => {}
        _ => return Err(CheckpointError::Corrupt),
    }
    read_generation(layout, install, meta)?;
    let pending = pending_path(layout);
    if let Ok((file, _)) = checked_file(&pending, SELECTOR_BYTES) {
        drop(file);
        crate::os::fs::remove_file(&pending).map_err(|_| CheckpointError::Io)?;
        sync_parent(&pending)?;
    } else if crate::os::fs::symlink_metadata(&pending).is_ok() {
        return Err(CheckpointError::Unsuitable);
    }
    let bytes = ready_bytes(install, &meta);
    write_exclusive(&pending, &bytes)?;
    crate::os::fs::rename(&pending, ready_path(layout)).map_err(|_| CheckpointError::Io)?;
    sync_parent(&ready_path(layout))?;
    if read_ready(layout, install)? != Ready::Checkpoint(meta) {
        return Err(CheckpointError::Corrupt);
    }
    Ok(())
}

/// Repair only a strict-prefix final tail frame after the selected generation
/// has been verified and SQL low-water has been checked against its last good
/// sequence. No snapshot or selector is repaired by truncation.
pub(crate) fn repair_selected_tail(
    generation: &VerifiedGeneration,
    sql_low_water: u64,
) -> Result<bool, CheckpointError> {
    if sql_low_water > generation.tail.next_sequence() - 1 {
        return Err(CheckpointError::Corrupt);
    }
    if !generation.tail.torn_tail {
        return Ok(false);
    }
    let file = OpenOptions::new()
        .write(true)
        .custom_flags(crate::os::rfs::OFlags::NOFOLLOW.bits() as i32)
        .open(&generation.tail_path)
        .map_err(|_| CheckpointError::Io)?;
    let metadata = file.metadata().map_err(|_| CheckpointError::Io)?;
    if !metadata.is_file()
        || metadata.uid() != crate::os::geteuid().as_raw()
        || metadata.nlink() != 1
        || metadata.mode() & 0o777 != 0o600
    {
        return Err(CheckpointError::Unsuitable);
    }
    file.set_len(generation.tail.clean_length as u64)
        .map_err(|_| CheckpointError::Io)?;
    file.sync_data().map_err(|_| CheckpointError::Io)?;
    Ok(true)
}

/// Remove an abandoned, never-selected candidate. A nonempty or malformed
/// tail could contain protected writes from a previously selected generation;
/// refuse to erase it even when an older selector/database are present.
#[cfg(test)]
pub(crate) fn remove_empty_unselected(
    layout: &StoreLayout,
    install: &[u8; 32],
    meta: GenerationMeta,
) -> Result<(), CheckpointError> {
    let generation = read_generation(layout, install, meta)?;
    if generation.tail.torn_tail || !generation.tail.entries.is_empty() {
        return Err(CheckpointError::Corrupt);
    }
    for path in [
        tail_path(layout, meta.generation),
        checkpoint_path(layout, meta.generation),
    ] {
        crate::os::fs::remove_file(&path).map_err(|_| CheckpointError::Io)?;
    }
    sync_parent(&layout.log)
}

/// Drop an interrupted pre-SQL checkpoint candidate. The caller must
/// establish that SQL still names `previous` and has not prepared the next
/// generation. A tail is removable only when absent, byte-for-byte equal to
/// this exact candidate's empty header, or a strict prefix of that header. A
/// mismatched or longer tail is never treated as disposable.
pub(crate) fn discard_unprepared_partial_candidate(
    layout: &StoreLayout,
    install: &[u8; 32],
    previous: Ready,
    next_generation: u64,
    old_base: u64,
    old_head: [u8; 32],
    snapshot: &[u8],
) -> Result<(), CheckpointError> {
    if read_ready(layout, install)? != previous {
        return Err(CheckpointError::Corrupt);
    }
    let selected_generation = match previous {
        Ready::InitialLog => {
            let old = read_checked(&layout.log, log::MAX_LOG_BYTES)?;
            let parsed = log::parse(&old, install).map_err(|_| CheckpointError::Corrupt)?;
            if parsed.torn_tail || parsed.next_sequence() - 1 != old_base || parsed.head != old_head
            {
                return Err(CheckpointError::Corrupt);
            }
            0
        }
        Ready::Checkpoint(meta) => {
            let old = read_generation(layout, install, meta)?;
            if old.tail.torn_tail
                || old.tail.next_sequence() - 1 != old_base
                || old.tail.head != old_head
            {
                return Err(CheckpointError::Corrupt);
            }
            meta.generation
        }
    };
    if selected_generation.checked_add(1) != Some(next_generation) {
        return Err(CheckpointError::Corrupt);
    }
    let (expected_checkpoint, root) =
        checkpoint_bytes(install, next_generation, old_base, &old_head, snapshot)?;
    let meta = meta_from_sql(install, next_generation, old_base, old_head, root)?;
    let expected_empty_tail = tail_header(install, &meta);
    refuse_higher_used_tails(layout, next_generation)?;
    let tail = tail_path(layout, next_generation);
    let checkpoint = checkpoint_path(layout, next_generation);
    let mut to_remove = Vec::new();
    match read_checked(&tail, TAIL_HEADER_BYTES) {
        Ok(bytes) if expected_empty_tail.starts_with(&bytes) => to_remove.push(&tail),
        Ok(_) => return Err(CheckpointError::Corrupt),
        Err(CheckpointError::Missing) => {}
        Err(error) => return Err(error),
    }
    match read_checked(&checkpoint, log::MAX_LOG_BYTES) {
        Ok(bytes) if expected_checkpoint.starts_with(&bytes) => to_remove.push(&checkpoint),
        Ok(_) => return Err(CheckpointError::Corrupt),
        Err(CheckpointError::Missing) => {}
        Err(error) => return Err(error),
    }
    for path in to_remove {
        crate::os::fs::remove_file(path).map_err(|_| CheckpointError::Io)?;
    }
    sync_parent(&layout.log)
}

fn refuse_higher_used_tails(layout: &StoreLayout, generation: u64) -> Result<(), CheckpointError> {
    let parent = layout.log.parent().ok_or(CheckpointError::Io)?;
    let leaf = layout.log.file_name().ok_or(CheckpointError::Io)?;
    let mut prefix = leaf.to_os_string();
    prefix.push(".tail.g");
    let prefix = prefix.to_string_lossy();
    for entry in crate::os::fs::read_dir(parent).map_err(|_| CheckpointError::Io)? {
        let entry = entry.map_err(|_| CheckpointError::Io)?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let Some(suffix) = name.strip_prefix(prefix.as_ref()) else {
            continue;
        };
        let next = suffix
            .parse::<u64>()
            .map_err(|_| CheckpointError::Corrupt)?;
        if next == 0 || suffix != next.to_string() {
            return Err(CheckpointError::Corrupt);
        }
        if next <= generation {
            continue;
        }
        match checked_file(&entry.path(), TAIL_HEADER_BYTES) {
            Ok((file, _)) => drop(file),
            Err(_) => return Err(CheckpointError::Corrupt),
        }
    }
    Ok(())
}

/// Retire a fully superseded generation after the selector, SQL projection,
/// typed snapshot, and protected sidecars have passed the caller's cold-open
/// checks. A crash partway through unlinking leaves only optional old files;
/// retry removes the remaining strictly owned files. The selected generation
/// is never touched.
pub(crate) fn retire_previous(
    layout: &StoreLayout,
    install: &[u8; 32],
    previous: Ready,
    selected: GenerationMeta,
) -> Result<(), CheckpointError> {
    if read_ready(layout, install)? != Ready::Checkpoint(selected) {
        return Err(CheckpointError::Corrupt);
    }
    let current = read_generation(layout, install, selected)?;
    if current.tail.torn_tail {
        return Err(CheckpointError::Corrupt);
    }
    let prior_generation = match previous {
        Ready::InitialLog => 0,
        Ready::Checkpoint(meta) => meta.generation,
    };
    if prior_generation.checked_add(1) != Some(selected.generation) {
        return Err(CheckpointError::Corrupt);
    }
    let paths = match previous {
        Ready::InitialLog => vec![layout.log.clone()],
        Ready::Checkpoint(meta) => vec![
            tail_path(layout, meta.generation),
            checkpoint_path(layout, meta.generation),
        ],
    };
    let present = paths
        .iter()
        .map(|path| match crate::os::fs::symlink_metadata(path) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(_) => Err(CheckpointError::Io),
        })
        .collect::<Result<Vec<_>, _>>()?;
    if present.iter().all(|exists| *exists) {
        let (tip, head, torn) = match previous {
            Ready::InitialLog => {
                let old = read_checked(&layout.log, log::MAX_LOG_BYTES)?;
                let parsed = log::parse(&old, install).map_err(|_| CheckpointError::Corrupt)?;
                (parsed.next_sequence() - 1, parsed.head, parsed.torn_tail)
            }
            Ready::Checkpoint(meta) => {
                let old = read_generation(layout, install, meta)?;
                (
                    old.tail.next_sequence() - 1,
                    old.tail.head,
                    old.tail.torn_tail,
                )
            }
        };
        if tip != selected.base_sequence || head != selected.predecessor_head || torn {
            return Err(CheckpointError::Corrupt);
        }
    }
    for (path, exists) in paths.iter().zip(present) {
        if !exists {
            continue;
        }
        // Recheck the opened inode shape even on an interrupted cleanup where
        // its partner file is already gone. No old file can be authority after
        // the verified selector points at `selected`.
        let _ = checked_file(path, log::MAX_LOG_BYTES)?;
        crate::os::fs::remove_file(path).map_err(|_| CheckpointError::Io)?;
    }
    sync_parent(&layout.log)
}

/// Finish retirement left by a crash after the selected generation was made
/// durable. The selected checkpoint names the immediately previous generation
/// and its final head, so old files can be checked without consulting a stale
/// SQL row or guessing a lower generation. This is safe to call on every cold
/// open before the next rotation is allowed.
pub(crate) fn retire_selected_predecessor(
    layout: &StoreLayout,
    install: &[u8; 32],
    selected: GenerationMeta,
) -> Result<(), CheckpointError> {
    if selected.generation == 0 || read_ready(layout, install)? != Ready::Checkpoint(selected) {
        return Err(CheckpointError::Corrupt);
    }
    let current = read_generation(layout, install, selected)?;
    if current.tail.torn_tail {
        return Err(CheckpointError::Corrupt);
    }
    if selected.generation == 1 {
        return retire_previous(layout, install, Ready::InitialLog, selected);
    }
    let previous_generation = selected.generation - 1;
    let checkpoint = checkpoint_path(layout, previous_generation);
    let tail = tail_path(layout, previous_generation);
    let checkpoint_bytes = match read_checked(&checkpoint, log::MAX_LOG_BYTES) {
        Ok(bytes) => Some(bytes),
        Err(CheckpointError::Missing) => None,
        Err(error) => return Err(error),
    };
    let tail_bytes = match read_checked(&tail, log::MAX_LOG_BYTES) {
        Ok(bytes) => Some(bytes),
        Err(CheckpointError::Missing) => None,
        Err(error) => return Err(error),
    };
    if checkpoint_bytes.is_none() && tail_bytes.is_none() {
        return Ok(());
    }
    let checkpoint_meta = checkpoint_bytes
        .as_deref()
        .map(|bytes| meta_from_checkpoint_file(install, bytes, previous_generation))
        .transpose()?;
    let tail_meta = tail_bytes
        .as_deref()
        .map(|bytes| meta_from_tail_file(install, bytes, previous_generation))
        .transpose()?;
    if checkpoint_meta.is_some() && tail_meta.is_some() && checkpoint_meta != tail_meta {
        return Err(CheckpointError::Corrupt);
    }
    let previous = checkpoint_meta
        .or(tail_meta)
        .ok_or(CheckpointError::Corrupt)?;
    if previous.base_sequence > selected.base_sequence {
        return Err(CheckpointError::Corrupt);
    }
    if let Some(bytes) = tail_bytes {
        let expected = tail_header(install, &previous);
        let parsed = log::parse_from(
            &bytes,
            install,
            &expected,
            previous.base_sequence,
            initial_head(install, &previous),
        )
        .map_err(|_| CheckpointError::Corrupt)?;
        if parsed.torn_tail
            || parsed.next_sequence() - 1 != selected.base_sequence
            || parsed.head != selected.predecessor_head
        {
            return Err(CheckpointError::Corrupt);
        }
    }
    retire_previous(layout, install, Ready::Checkpoint(previous), selected)
}

fn meta_from_checkpoint_file(
    install: &[u8; 32],
    bytes: &[u8],
    generation: u64,
) -> Result<GenerationMeta, CheckpointError> {
    if bytes.len() < CHECKPOINT_FIXED + DIGEST_BYTES || bytes[..8] != CHECKPOINT_MAGIC {
        return Err(CheckpointError::Corrupt);
    }
    let stored_generation = u64::from_be_bytes(bytes[8..16].try_into().expect("fixed slice"));
    let base_sequence = u64::from_be_bytes(bytes[16..24].try_into().expect("fixed slice"));
    let predecessor_head = bytes[24..56].try_into().expect("fixed slice");
    let length = usize::try_from(u64::from_be_bytes(
        bytes[56..64].try_into().expect("fixed slice"),
    ))
    .map_err(|_| CheckpointError::TooLarge)?;
    if stored_generation != generation
        || CHECKPOINT_FIXED
            .checked_add(length)
            .and_then(|n| n.checked_add(DIGEST_BYTES))
            != Some(bytes.len())
    {
        return Err(CheckpointError::Corrupt);
    }
    let body_end = bytes.len() - DIGEST_BYTES;
    let root = digest(CHECKPOINT_TAG, install, &bytes[..body_end]);
    if bytes[body_end..] != root {
        return Err(CheckpointError::Corrupt);
    }
    meta_from_sql(install, generation, base_sequence, predecessor_head, root)
}

fn meta_from_tail_file(
    install: &[u8; 32],
    bytes: &[u8],
    generation: u64,
) -> Result<GenerationMeta, CheckpointError> {
    if bytes.len() < TAIL_HEADER_BYTES || bytes[..8] != TAIL_MAGIC {
        return Err(CheckpointError::Corrupt);
    }
    let stored_generation = u64::from_be_bytes(bytes[8..16].try_into().expect("fixed slice"));
    let base_sequence = u64::from_be_bytes(bytes[16..24].try_into().expect("fixed slice"));
    let predecessor_head = bytes[24..56].try_into().expect("fixed slice");
    let snapshot_root = bytes[56..88].try_into().expect("fixed slice");
    if stored_generation != generation {
        return Err(CheckpointError::Corrupt);
    }
    let meta = meta_from_sql(
        install,
        generation,
        base_sequence,
        predecessor_head,
        snapshot_root,
    )?;
    if bytes[..TAIL_HEADER_BYTES] != tail_header(install, &meta) {
        return Err(CheckpointError::Corrupt);
    }
    Ok(meta)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    const INSTALL: [u8; 32] = [0x5a; 32];
    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn layout(label: &str) -> StoreLayout {
        let nonce = NEXT.fetch_add(1, Ordering::Relaxed);
        let home = std::env::temp_dir().join(format!(
            "mdk-checkpoint-{label}-{}-{nonce}",
            std::process::id()
        ));
        crate::os::fs::create_dir(&home).expect("private test home");
        StoreLayout::beside(&home, "table")
    }

    fn initialize_first_log(layout: &StoreLayout) -> (u64, [u8; 32]) {
        let mut bytes = log::header(&INSTALL);
        let mut parsed = log::parse(&bytes, &INSTALL).expect("legacy header");
        for payload in [b"one".as_slice(), b"two".as_slice()] {
            bytes.extend(
                log::encode(&INSTALL, parsed.next_sequence(), &parsed.head, payload)
                    .expect("legacy frame"),
            );
            parsed = log::parse(&bytes, &INSTALL).expect("legacy chain");
        }
        write_exclusive(&layout.log, &bytes).expect("legacy log");
        write_exclusive(&ready_path(layout), &log::header(&INSTALL)).expect("legacy ready");
        (parsed.next_sequence() - 1, parsed.head)
    }

    #[test]
    fn generation_keeps_absolute_sequence_and_selected_root() {
        let layout = layout("sequence");
        let (base, predecessor) = initialize_first_log(&layout);
        let snapshot = b"canonical protected state";
        let meta = prepare_generation(&layout, &INSTALL, 1, base, predecessor, snapshot)
            .expect("durable candidate");
        let generation = read_generation(&layout, &INSTALL, meta).expect("candidate readback");
        assert_eq!(generation.snapshot, snapshot);
        assert_eq!(generation.tail.next_sequence(), base + 1);
        assert_eq!(read_ready(&layout, &INSTALL), Ok(Ready::InitialLog));

        publish_selector(&layout, &INSTALL, meta, Ready::InitialLog).expect("selector publication");
        assert_eq!(read_ready(&layout, &INSTALL), Ok(Ready::Checkpoint(meta)));
        let entry = log::encode(
            &INSTALL,
            base + 1,
            &generation.tail.head,
            b"used-nonce-after-rotation",
        )
        .expect("global sequence frame");
        let mut tail = OpenOptions::new()
            .append(true)
            .open(tail_path(&layout, 1))
            .expect("active tail");
        tail.write_all(&entry).expect("append");
        tail.sync_data().expect("durable append");
        let after = read_generation(&layout, &INSTALL, meta).expect("selected generation");
        assert_eq!(after.tail.next_sequence(), base + 2);
        assert_eq!(after.tail.entries[0].payload, b"used-nonce-after-rotation");
        crate::os::fs::remove_dir_all(layout.log.parent().expect("home")).expect("cleanup");
    }

    #[test]
    fn selected_snapshot_damage_never_falls_back_to_legacy() {
        let layout = layout("damage");
        let (base, predecessor) = initialize_first_log(&layout);
        let meta = prepare_generation(&layout, &INSTALL, 1, base, predecessor, b"state")
            .expect("candidate");
        publish_selector(&layout, &INSTALL, meta, Ready::InitialLog).expect("selected");
        let path = checkpoint_path(&layout, 1);
        let mut bytes = crate::os::fs::read(&path).expect("checkpoint");
        bytes[CHECKPOINT_FIXED] ^= 1;
        crate::os::fs::write(&path, bytes).expect("damage");
        assert_eq!(read_ready(&layout, &INSTALL), Ok(Ready::Checkpoint(meta)));
        assert_eq!(
            read_generation(&layout, &INSTALL, meta),
            Err(CheckpointError::Corrupt)
        );
        crate::os::fs::remove_dir_all(layout.log.parent().expect("home")).expect("cleanup");
    }

    #[test]
    fn unselected_tail_with_frames_is_never_deleted() {
        let layout = layout("no-unsafe-cleanup");
        let (base, predecessor) = initialize_first_log(&layout);
        let meta = prepare_generation(&layout, &INSTALL, 1, base, predecessor, b"state")
            .expect("candidate");
        remove_empty_unselected(&layout, &INSTALL, meta).expect("unused candidate");
        assert!(!checkpoint_path(&layout, 1).exists());
        let meta = prepare_generation(&layout, &INSTALL, 1, base, predecessor, b"state")
            .expect("second candidate");
        let candidate = read_generation(&layout, &INSTALL, meta).expect("candidate");
        let entry = log::encode(
            &INSTALL,
            base + 1,
            &candidate.tail.head,
            b"new signing fact",
        )
        .expect("frame");
        let mut tail = OpenOptions::new()
            .append(true)
            .open(tail_path(&layout, 1))
            .expect("tail");
        tail.write_all(&entry).expect("append");
        tail.sync_data().expect("durable");
        assert_eq!(
            remove_empty_unselected(&layout, &INSTALL, meta),
            Err(CheckpointError::Corrupt)
        );
        assert!(checkpoint_path(&layout, 1).exists());
        assert!(tail_path(&layout, 1).exists());
        crate::os::fs::remove_dir_all(layout.log.parent().expect("home")).expect("cleanup");
    }

    #[test]
    fn complete_pre_sql_candidate_is_reused_only_when_exact() {
        let layout = layout("idempotent-candidate");
        let (base, predecessor) = initialize_first_log(&layout);
        let first = prepare_generation(&layout, &INSTALL, 1, base, predecessor, b"state")
            .expect("first candidate");
        let again = prepare_generation(&layout, &INSTALL, 1, base, predecessor, b"state")
            .expect("same durable candidate");
        assert_eq!(again, first);
        assert_eq!(
            prepare_generation(&layout, &INSTALL, 1, base, predecessor, b"different"),
            Err(CheckpointError::Corrupt)
        );
        crate::os::fs::remove_dir_all(layout.log.parent().expect("home")).expect("cleanup");
    }

    #[test]
    fn previous_generation_retires_only_after_selected_and_is_idempotent() {
        let layout = layout("retire-old");
        let (base, predecessor) = initialize_first_log(&layout);
        let meta = prepare_generation(&layout, &INSTALL, 1, base, predecessor, b"state")
            .expect("candidate");
        assert_eq!(
            retire_previous(&layout, &INSTALL, Ready::InitialLog, meta),
            Err(CheckpointError::Corrupt),
            "an unselected candidate cannot retire the old fence"
        );
        publish_selector(&layout, &INSTALL, meta, Ready::InitialLog).expect("selector");
        retire_previous(&layout, &INSTALL, Ready::InitialLog, meta).expect("retired");
        assert!(!layout.log.exists());
        retire_previous(&layout, &INSTALL, Ready::InitialLog, meta).expect("idempotent retry");
        crate::os::fs::remove_dir_all(layout.log.parent().expect("home")).expect("cleanup");
    }

    #[test]
    fn partial_unprepared_candidate_can_be_removed_without_touching_old_history() {
        use crate::os::unix::PermissionsExt as _;
        let layout = layout("partial-candidate");
        let (base, predecessor) = initialize_first_log(&layout);
        let checkpoint = checkpoint_path(&layout, 1);
        let (expected, root) = checkpoint_bytes(&INSTALL, 1, base, &predecessor, b"state").unwrap();
        crate::os::fs::write(&checkpoint, &expected[..21]).expect("interrupted candidate");
        crate::os::fs::set_permissions(&checkpoint, crate::os::fs::Permissions::from_mode(0o600))
            .expect("private candidate");
        let meta = meta_from_sql(&INSTALL, 1, base, predecessor, root).unwrap();
        let tail = tail_path(&layout, 1);
        crate::os::fs::write(&tail, &tail_header(&INSTALL, &meta)[..21]).unwrap();
        crate::os::fs::set_permissions(&tail, crate::os::fs::Permissions::from_mode(0o600))
            .unwrap();
        discard_unprepared_partial_candidate(
            &layout,
            &INSTALL,
            Ready::InitialLog,
            1,
            base,
            predecessor,
            b"state",
        )
        .expect("safe pre-SQL cleanup");
        assert!(!checkpoint.exists());
        assert!(!tail.exists());
        assert!(layout.log.exists());
        prepare_generation(&layout, &INSTALL, 1, base, predecessor, b"state")
            .expect("fresh candidate after interruption");
        crate::os::fs::remove_dir_all(layout.log.parent().expect("home")).expect("cleanup");
    }

    #[test]
    fn a_partial_candidate_tail_is_not_discarded_as_an_empty_tail() {
        use crate::os::unix::PermissionsExt as _;
        let layout = layout("partial-tail");
        let (base, predecessor) = initialize_first_log(&layout);
        let tail = tail_path(&layout, 1);
        crate::os::fs::write(&tail, b"partial tail header").unwrap();
        crate::os::fs::set_permissions(&tail, crate::os::fs::Permissions::from_mode(0o600))
            .unwrap();
        assert_eq!(
            discard_unprepared_partial_candidate(
                &layout,
                &INSTALL,
                Ready::InitialLog,
                1,
                base,
                predecessor,
                b"state",
            ),
            Err(CheckpointError::Corrupt)
        );
        assert!(tail.exists());
        assert!(layout.log.exists());
        crate::os::fs::remove_dir_all(layout.log.parent().expect("home")).unwrap();
    }

    #[test]
    fn crash_left_candidate_is_removed_before_old_tail_grows_and_next_rotation_succeeds() {
        let layout = layout("candidate-resume-rotation");
        let (base, predecessor) = initialize_first_log(&layout);
        let old_snapshot = b"state at sequence two";
        let candidate =
            prepare_generation(&layout, &INSTALL, 1, base, predecessor, old_snapshot).unwrap();
        assert_eq!(discover_unselected(&layout, 0), Ok(Some(1)));
        // This models private Ledger::open cleanup before any new F1 append.
        discard_unprepared_partial_candidate(
            &layout,
            &INSTALL,
            Ready::InitialLog,
            1,
            base,
            predecessor,
            old_snapshot,
        )
        .unwrap();
        assert_eq!(discover_unselected(&layout, 0), Ok(None));
        let mut file = OpenOptions::new().append(true).open(&layout.log).unwrap();
        let frame = log::encode(&INSTALL, base + 1, &predecessor, b"new signing fact").unwrap();
        file.write_all(&frame).unwrap();
        file.sync_data().unwrap();
        let old = log::parse(&crate::os::fs::read(&layout.log).unwrap(), &INSTALL).unwrap();
        assert_eq!(old.next_sequence(), base + 2);
        let meta = prepare_generation(
            &layout,
            &INSTALL,
            1,
            base + 1,
            old.head,
            b"state including new fact",
        )
        .unwrap();
        assert_ne!(candidate.snapshot_root, meta.snapshot_root);
        publish_selector(&layout, &INSTALL, meta, Ready::InitialLog).unwrap();
        retire_selected_predecessor(&layout, &INSTALL, meta).unwrap();
        assert!(!layout.log.exists());
        assert_eq!(
            read_generation(&layout, &INSTALL, meta)
                .unwrap()
                .tail
                .next_sequence(),
            base + 2
        );
        crate::os::fs::remove_dir_all(layout.log.parent().unwrap()).unwrap();
    }

    #[test]
    fn interrupted_prior_retirement_finishes_from_surviving_checkpoint_only() {
        let layout = layout("retire-prior-partial");
        let (base, predecessor) = initialize_first_log(&layout);
        let first =
            prepare_generation(&layout, &INSTALL, 1, base, predecessor, b"state one").unwrap();
        publish_selector(&layout, &INSTALL, first, Ready::InitialLog).unwrap();
        retire_selected_predecessor(&layout, &INSTALL, first).unwrap();
        let first_tail = read_generation(&layout, &INSTALL, first).unwrap().tail;
        let frame = log::encode(
            &INSTALL,
            base + 1,
            &first_tail.head,
            b"later protected fact",
        )
        .unwrap();
        let mut file = OpenOptions::new()
            .append(true)
            .open(tail_path(&layout, 1))
            .unwrap();
        file.write_all(&frame).unwrap();
        file.sync_data().unwrap();
        let previous = read_generation(&layout, &INSTALL, first).unwrap().tail;
        let second =
            prepare_generation(&layout, &INSTALL, 2, base + 1, previous.head, b"state two")
                .unwrap();
        publish_selector(&layout, &INSTALL, second, Ready::Checkpoint(first)).unwrap();
        // A crash can occur after removing the old tail but before removing
        // its checkpoint. The selected generation remains complete.
        crate::os::fs::remove_file(tail_path(&layout, 1)).unwrap();
        retire_selected_predecessor(&layout, &INSTALL, second).unwrap();
        assert!(!checkpoint_path(&layout, 1).exists());
        assert!(checkpoint_path(&layout, 2).exists());
        assert_eq!(read_ready(&layout, &INSTALL), Ok(Ready::Checkpoint(second)));
        crate::os::fs::remove_dir_all(layout.log.parent().unwrap()).unwrap();
    }

    #[test]
    fn interrupted_prior_retirement_checks_surviving_tail_before_unlink() {
        let layout = layout("retire-prior-tail-only");
        let (base, predecessor) = initialize_first_log(&layout);
        let first =
            prepare_generation(&layout, &INSTALL, 1, base, predecessor, b"state one").unwrap();
        publish_selector(&layout, &INSTALL, first, Ready::InitialLog).unwrap();
        retire_selected_predecessor(&layout, &INSTALL, first).unwrap();
        let first_tail = read_generation(&layout, &INSTALL, first).unwrap().tail;
        let frame = log::encode(&INSTALL, base + 1, &first_tail.head, b"later fact").unwrap();
        let mut file = OpenOptions::new()
            .append(true)
            .open(tail_path(&layout, 1))
            .unwrap();
        file.write_all(&frame).unwrap();
        file.sync_data().unwrap();
        let previous = read_generation(&layout, &INSTALL, first).unwrap().tail;
        let second =
            prepare_generation(&layout, &INSTALL, 2, base + 1, previous.head, b"state two")
                .unwrap();
        publish_selector(&layout, &INSTALL, second, Ready::Checkpoint(first)).unwrap();
        crate::os::fs::remove_file(checkpoint_path(&layout, 1)).unwrap();
        retire_selected_predecessor(&layout, &INSTALL, second).unwrap();
        assert!(!tail_path(&layout, 1).exists());
        assert_eq!(read_ready(&layout, &INSTALL), Ok(Ready::Checkpoint(second)));
        crate::os::fs::remove_dir_all(layout.log.parent().unwrap()).unwrap();
    }

    #[test]
    fn noncanonical_or_skipped_generation_names_never_become_disposable_candidates() {
        use crate::os::unix::PermissionsExt as _;
        let layout = layout("generation-name");
        initialize_first_log(&layout);
        let leading_zero = with_suffix(&layout.log, ".tail.g01");
        crate::os::fs::write(&leading_zero, b"not a canonical generation").unwrap();
        crate::os::fs::set_permissions(&leading_zero, crate::os::fs::Permissions::from_mode(0o600))
            .unwrap();
        assert_eq!(
            discover_unselected(&layout, 0),
            Err(CheckpointError::Corrupt)
        );
        crate::os::fs::remove_file(&leading_zero).unwrap();
        let skipped = with_suffix(&layout.log, ".checkpoint.g3");
        crate::os::fs::write(&skipped, b"skipped generation").unwrap();
        crate::os::fs::set_permissions(&skipped, crate::os::fs::Permissions::from_mode(0o600))
            .unwrap();
        assert_eq!(
            discover_unselected(&layout, 0),
            Err(CheckpointError::Corrupt)
        );
        crate::os::fs::remove_dir_all(layout.log.parent().unwrap()).unwrap();
    }
}
