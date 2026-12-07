//! Read-only recognition of the files one store keeps beside its table name.
//!
//! Hosts ask the core which entries of a saved table's folder are the store's
//! own instead of keeping a copy of these names and limits; a host copy drifted
//! once and refused every folder the current store writes (S16). Every name
//! here comes from the same definitions the writers use. Nothing is created,
//! locked, repaired or decrypted.
use crate::os::unix::MetadataExt as _;
use crate::store::{journal_checkpoint, log::MAX_LOG_BYTES, signing_blobs::Blobs, sqlite};
use crate::table::seams::StoreLayout;
use std::path::{Path, PathBuf};

/// What one recognised entry says about the folder.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StorePart {
    /// Durable store state. It never proves a table's identity by itself.
    Store,
    /// A selector a crash left before its generation was chosen.
    Pending,
}

/// The entry carries this store's name but is not something it writes: unsafe,
/// oversized, or in a shape the store never produces.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Unrecognized;

/// The journal keeps at most this many generation files at once.
const MAX_GENERATION_FILES: usize = 16;

/// One store's reserved names inside a folder.
pub struct StoreShape {
    directory: PathBuf,
    layout: StoreLayout,
    generations: usize,
}

impl StoreShape {
    /// The store written by `StoreLayout::beside(directory, table)`.
    #[must_use]
    pub fn new(directory: &Path, table: &str) -> Self {
        Self {
            directory: directory.to_path_buf(),
            layout: StoreLayout::beside(directory, table),
            generations: 0,
        }
    }

    /// `Ok(None)` when the name is not this store's; `Err` when it is, but the
    /// entry is not something the store writes.
    pub fn claim(&mut self, name: &str) -> Result<Option<StorePart>, Unrecognized> {
        let path = self.directory.join(name);
        let accept = |ok: bool, part: StorePart| {
            if ok {
                Ok(Some(part))
            } else {
                Err(Unrecognized)
            }
        };
        let database = leaf(&self.layout.database).ok_or(Unrecognized)?;
        if name == database
            || ["-wal", "-shm", "-journal"]
                .iter()
                .any(|s| name == format!("{database}{s}"))
        {
            return accept(private_file(&path, None), StorePart::Store);
        }
        if name == format!("{database}-inspection") {
            return accept(
                sqlite::inspection_recognized(&self.layout.database),
                StorePart::Store,
            );
        }
        if name == leaf(&self.layout.log).ok_or(Unrecognized)? {
            return accept(
                private_file(&path, Some(MAX_LOG_BYTES as u64)),
                StorePart::Store,
            );
        }
        let selector = journal_checkpoint::SELECTOR_BYTES as u64;
        if name == leaf(&journal_checkpoint::ready_path(&self.layout)).ok_or(Unrecognized)? {
            return accept(private_file(&path, Some(selector)), StorePart::Store);
        }
        if name == leaf(&journal_checkpoint::pending_path(&self.layout)).ok_or(Unrecognized)? {
            return accept(private_file(&path, Some(selector)), StorePart::Pending);
        }
        let (checkpoint, tail) =
            journal_checkpoint::generation_prefixes(&self.layout).ok_or(Unrecognized)?;
        if let Some(suffix) = name
            .strip_prefix(&checkpoint)
            .or_else(|| name.strip_prefix(&tail))
        {
            self.generations += 1;
            return accept(
                journal_checkpoint::generation_number(suffix).is_some()
                    && self.generations <= MAX_GENERATION_FILES
                    && private_file(&path, Some(MAX_LOG_BYTES as u64)),
                StorePart::Store,
            );
        }
        if name == leaf(&self.layout.lock).ok_or(Unrecognized)? {
            return accept(lease_file(&path), StorePart::Store);
        }
        if name == leaf(&self.layout.signing).ok_or(Unrecognized)? {
            let evidence = Blobs::open(&self.layout.signing, [0; 32], false)
                .and_then(|blobs| blobs.usage())
                .is_ok();
            return accept(evidence, StorePart::Store);
        }
        Ok(None)
    }
}

fn leaf(path: &Path) -> Option<String> {
    path.file_name()?.to_str().map(str::to_owned)
}

/// A regular, owned, private, single-link file within `max` bytes.
fn private_file(path: &Path, max: Option<u64>) -> bool {
    crate::os::fs::symlink_metadata(path).is_ok_and(|m| {
        m.is_file()
            && m.uid() == crate::os::geteuid().as_raw()
            && m.nlink() == 1
            && m.mode() & 0o077 == 0
            && max.is_none_or(|max| m.len() <= max)
    })
}

/// The lease is empty, owned, single-link and exactly 0600, as the lease writes it.
fn lease_file(path: &Path) -> bool {
    crate::os::fs::symlink_metadata(path).is_ok_and(|m| {
        m.is_file()
            && m.uid() == crate::os::geteuid().as_raw()
            && m.nlink() == 1
            && m.mode() & 0o777 == 0o600
            && m.len() == 0
    })
}
