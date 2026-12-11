//! The one definition of a saved table's native folder (S16).
//!
//! Android, desktop and Apple ask [`browser_table_recognize_table_home`]
//! instead of keeping their own copy of native's file names, kinds and limits.
//! Writers use the names below; the core store recognises its own files. The
//! check is read-only: nothing is created, locked, repaired or decrypted.
use super::*;
use roundtable::store::shape::{StorePart, StoreShape};

/// The negotiation store beside a table's context.
pub(super) const FORMATION_STORE: &str = "formation";
/// The formed member's store.
pub(super) const MEMBER_STORE: &str = "member-v3";
/// The binding to this installation's wallet registry.
pub(super) const WALLET_REGISTRY: &str = "wallet-registry";
/// The registry binding holds one path of at most this many bytes.
pub(super) const MAX_REGISTRY_BYTES: u64 = 4096;
/// Recorded command outcomes, created by the first recorded command.
pub(super) const COMMAND_OUTCOMES: &str = "command-outcomes-v1";
/// Recorded command outcomes keep at most this many records.
pub(super) const MAX_COMMAND_RECORDS: usize = 4096;
/// A context being written: `member-context-<24 hex>.tmp`.
pub(super) const CONTEXT_TEMP_PREFIX: &str = "member-context-";
/// A restore recipe being written: `restore-recipe-<24 hex>.tmp`.
pub(super) const RECIPE_TEMP_PREFIX: &str = "restore-recipe-";
/// Wallet databases, one per table kind.
pub(super) const SCRIPT_WALLET_STORE: &str = "wallet-v3.sqlite3";
pub(super) const MUSIG2_WALLET_STORE: &str = "wallet-v3-musig2.sqlite3";
pub(super) const FROST_WALLET_STORE: &str = "wallet-v3-frost.sqlite3";
/// The Post-quantum wallet's own database, written by hand (`wallet::p2mr_tracking`).
pub(super) const P2MR_WALLET_STORE: &str = crate::wallet::p2mr_tracking::WALLET_STORE;
/// The coordinator's per-table P2MR database beside the member store
/// (`roundtable::table::p2mr_state`): reservations, signatures, device records, checkpoints.
pub(super) const P2MR_MEMBER_STORE: &str = "member-v3-p2mr.sqlite3";

/// A folder lists at most this many entries.
const MAX_ENTRIES: usize = 256;

/// What a table's native folder holds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BrowserTableTableHome {
    /// Nothing that belongs to a table: missing, or only neutral bindings.
    Empty,
    /// Only files an interrupted create or restore leaves; no identity yet.
    Uncommitted,
    /// A saved table: its context or committed restore recipe is present.
    Table,
}

/// Classify `home_directory` (a table's `v3` folder) without changing it.
/// Anything the native side does not write is refused.

pub fn browser_table_recognize_table_home(
    home_directory: String,
) -> Result<BrowserTableTableHome, BrowserError> {
    recognize(Path::new(&home_directory))
}

pub(super) fn recognize(home: &Path) -> Result<BrowserTableTableHome, BrowserError> {
    let refused = |what: &str| Err(invalid(&format!("saved table folder has {what}")));
    let unreadable = || BrowserError::internal("saved table folder is unreadable");
    let metadata = match crate::wallet::os::fs::symlink_metadata(home) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(BrowserTableTableHome::Empty)
        }
        Err(_) => return Err(unreadable()),
    };
    if !metadata.is_dir() || !owned_private(&metadata) {
        return refused("an unsafe folder");
    }
    let mut stores = [
        StoreShape::new(home, FORMATION_STORE),
        StoreShape::new(home, MEMBER_STORE),
    ];
    let (mut identity, mut pending, mut state) = (false, false, false);
    for (count, entry) in crate::wallet::os::fs::read_dir(home)
        .map_err(|_| unreadable())?
        .enumerate()
    {
        if count >= MAX_ENTRIES {
            return refused("too many entries");
        }
        let entry = entry.map_err(|_| unreadable())?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            return refused("an unknown entry");
        };
        let path = entry.path();
        // A live writer may rename an entry between listing and checking it.
        let metadata = match crate::wallet::os::fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Err(unreadable()),
        };
        if name == METADATA_FILE {
            if !bounded(&metadata, 1, MAX_CONTEXT_BYTES as u64) {
                return refused("an unsuitable context");
            }
            identity = true;
        } else if temporary(&name, CONTEXT_TEMP_PREFIX) {
            if !bounded(&metadata, 0, MAX_CONTEXT_BYTES as u64) {
                return refused("an unsuitable context in progress");
            }
            pending = true;
        } else if name == restore::RECIPE_FILE {
            if !bounded(&metadata, 1, restore::MAX_RECIPE_BYTES as u64) {
                return refused("an unsuitable restore recipe");
            }
            identity = true;
        } else if temporary(&name, RECIPE_TEMP_PREFIX) {
            if !bounded(&metadata, 0, restore::MAX_RECIPE_BYTES as u64) {
                return refused("an unsuitable restore recipe in progress");
            }
            pending = true;
        } else if name == WALLET_REGISTRY {
            if !bounded(&metadata, 1, MAX_REGISTRY_BYTES) {
                return refused("an unsuitable registry binding");
            }
        } else if name == COMMAND_OUTCOMES {
            if !decision_store::DecisionStore::recognize(&path, MAX_COMMAND_RECORDS) {
                return refused("unsuitable command outcomes");
            }
            state = true;
        } else if wallet_store(&name) {
            if !bounded(&metadata, 0, u64::MAX) {
                return refused("an unsuitable wallet database");
            }
            state = true;
        } else {
            let mut claimed = None;
            for store in &mut stores {
                match store.claim(&name) {
                    Ok(Some(part)) => {
                        claimed = Some(part);
                        break;
                    }
                    Ok(None) => {}
                    Err(_) => return refused("an unsuitable store file"),
                }
            }
            match claimed {
                Some(StorePart::Store) => state = true,
                Some(StorePart::Pending) => pending = true,
                None => return refused("an unknown entry"),
            }
        }
    }
    // Creation saves the context first; an interrupted restore keeps a recipe.
    // Store state alone cannot prove which table it belongs to.
    if state && !identity {
        return refused("store state without an identity");
    }
    Ok(if identity {
        BrowserTableTableHome::Table
    } else if pending {
        BrowserTableTableHome::Uncommitted
    } else {
        BrowserTableTableHome::Empty
    })
}

fn owned_private(metadata: &crate::wallet::os::fs::Metadata) -> bool {
    metadata.uid() == crate::wallet::os::geteuid().as_raw() && metadata.mode() & 0o077 == 0
}

/// A regular, owned, private, single-link file within `min..=max` bytes.
fn bounded(metadata: &crate::wallet::os::fs::Metadata, min: u64, max: u64) -> bool {
    metadata.is_file()
        && owned_private(metadata)
        && metadata.nlink() == 1
        && (min..=max).contains(&metadata.len())
}

/// `<prefix><24 lowercase hex>.tmp`, as the writers name them.
fn temporary(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix)
        .and_then(|rest| rest.strip_suffix(".tmp"))
        .is_some_and(|hex| {
            hex.len() == 24
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
}

fn wallet_store(name: &str) -> bool {
    [
        SCRIPT_WALLET_STORE,
        MUSIG2_WALLET_STORE,
        FROST_WALLET_STORE,
        P2MR_WALLET_STORE,
        P2MR_MEMBER_STORE,
    ]
    .iter()
    .any(|db| {
        name == *db
            || ["-wal", "-shm", "-journal"]
                .iter()
                .any(|s| name == format!("{db}{s}"))
    })
}
