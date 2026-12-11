//! What the Kotlin host in this worker needs beside the engine's requests
//! (`app_calls`): preparing a wallet's home, new custody, the host's step,
//! SHA-256 (the browser's own is asynchronous), and the host's own files. Those
//! files (here: the custody it keeps) go through the same file bridge the
//! engine uses, so one owner holds all of a wallet's storage.

use crate::wallet::{
    browser_table_bind_wallet_registry, browser_table_install_nonce_marker,
    browser_table_mint_software_custody,
};
use crate::{mkdir_all, text, tick};
use bitcoin::hashes::{sha256, Hash};
use serde_json::json;
use wasm_bindgen::prelude::*;

fn failure(error: impl std::fmt::Debug) -> JsValue {
    JsValue::from_str(&text(error))
}

/// Install the app's nonce marker, kept in `directory` in the site's own storage, before any
/// table opens. It outlives the page, so a MuSig2 or FROST table is still usable after a
/// reload. The folder is made if it is missing and belongs beside the app's data, not inside
/// it: a table restored or copied on its own must not bring a marker with it.
#[wasm_bindgen]
pub fn engine_install_stored_marker(directory: String) -> Result<(), JsValue> {
    mkdir_all(&directory).map_err(failure)?;
    browser_table_install_nonce_marker(Box::new(crate::marker::StoredMarker::new(directory)));
    Ok(())
}

/// New software custody for a table: the bytes the host keeps.
#[wasm_bindgen]
pub fn engine_mint_custody() -> Result<Vec<u8>, JsValue> {
    let minted = browser_table_mint_software_custody();
    tick();
    Ok(minted.map_err(failure)?.blob)
}

/// The host's step, for the host's own loop.
#[wasm_bindgen]
pub fn engine_tick() {
    tick();
}

fn io(path: &str, error: roundtable::browser_files::Error) -> JsValue {
    JsValue::from_str(&format!("{path}: {error:?}"))
}

/// Make a folder and its parents for the host's own files.
#[wasm_bindgen]
pub fn host_mkdirs(path: String) -> Result<(), JsValue> {
    mkdir_all(&path).map_err(failure)
}

/// Replace a host file durably: write a temporary file beside it, flush it,
/// then rename it over the old one in one step.
#[wasm_bindgen]
pub fn host_write(path: String, bytes: Vec<u8>) -> Result<(), JsValue> {
    use roundtable::browser_files as fs;
    let temporary = format!("{path}.tmp");
    let options = fs::OpenOptions {
        create: true,
        truncate: true,
        ..Default::default()
    };
    let handle = fs::open(&temporary, options).map_err(|e| io(&temporary, e))?;
    let written = fs::write_at(handle, &bytes, 0).and_then(|n| {
        if n == bytes.len() {
            fs::flush(handle)
        } else {
            Err(fs::Error::Io)
        }
    });
    fs::close(handle);
    written.map_err(|e| io(&temporary, e))?;
    fs::rename(&temporary, &path, false).map_err(|e| io(&path, e))
}

/// A host file's bytes, or nothing if it is not there.
#[wasm_bindgen]
pub fn host_read(path: String) -> Result<Option<Vec<u8>>, JsValue> {
    use roundtable::browser_files as fs;
    let size = match fs::stat(&path) {
        Ok(stat) => usize::try_from(stat.size).map_err(failure)?,
        Err(fs::Error::NotFound) => return Ok(None),
        Err(error) => return Err(io(&path, error)),
    };
    let handle = fs::open(&path, fs::OpenOptions::default()).map_err(|e| io(&path, e))?;
    let mut bytes = vec![0; size];
    let read = fs::read_at(handle, &mut bytes, 0);
    fs::close(handle);
    let read = read.map_err(|e| io(&path, e))?;
    bytes.truncate(read);
    Ok(Some(bytes))
}

/// The names in a host folder, as JSON.
#[wasm_bindgen]
pub fn host_list(path: String) -> Result<String, JsValue> {
    let entries = roundtable::browser_files::list(&path).map_err(|e| io(&path, e))?;
    let names: Vec<_> = entries.into_iter().map(|(name, _)| name).collect();
    Ok(json!(names).to_string())
}

/// SHA-256 as lowercase hex, for the host's request correlation.
#[wasm_bindgen]
pub fn host_sha256(bytes: Vec<u8>) -> String {
    sha256::Hash::hash(&bytes).to_string()
}

// The host's file layer. The shared host's stores are written against the JVM's file classes;
// in the browser those names are small classes over these calls (apps/roundtable-host,
// src/browser/kotlin/java). A refusal is the bridge's own closed reason, by name.

fn reason(error: roundtable::browser_files::Error) -> JsValue {
    JsValue::from_str(&format!("{error:?}"))
}

fn whole(value: f64) -> Result<u64, JsValue> {
    if value.is_finite() && value >= 0.0 && value.fract() == 0.0 && value <= 9_007_199_254_740_992.0
    {
        Ok(value as u64)
    } else {
        Err(JsValue::from_str("Invalid"))
    }
}

/// What is at `path`: nothing, or `[kind, size, modified, id]` with kind 0 for a file and 1 for
/// a folder, the size in bytes, the modification time in milliseconds, and the entry's identity
/// while this worker runs (it survives a rename and is never reused).
#[wasm_bindgen]
pub fn host_fs_stat(path: String) -> Result<Option<Vec<f64>>, JsValue> {
    use roundtable::browser_files::{stat, Error, Kind};
    match stat(&path) {
        Ok(found) => Ok(Some(vec![
            if found.kind == Kind::Directory {
                1.0
            } else {
                0.0
            },
            found.size as f64,
            found.modified_ms as f64,
            found.id as f64,
        ])),
        Err(Error::NotFound) => Ok(None),
        Err(error) => Err(reason(error)),
    }
}

/// Open a file and return its handle.
#[wasm_bindgen]
pub fn host_fs_open(
    path: String,
    create: bool,
    create_new: bool,
    truncate: bool,
) -> Result<u32, JsValue> {
    let options = roundtable::browser_files::OpenOptions {
        create,
        create_new,
        truncate,
    };
    roundtable::browser_files::open(&path, options).map_err(reason)
}

/// Release a handle.
#[wasm_bindgen]
pub fn host_fs_close(handle: u32) {
    roundtable::browser_files::close(handle);
}

/// Up to `length` bytes from `offset`; fewer at the end of the file.
#[wasm_bindgen]
pub fn host_fs_read(handle: u32, length: u32, offset: f64) -> Result<Vec<u8>, JsValue> {
    let mut bytes = vec![0; length as usize];
    let read =
        roundtable::browser_files::read_at(handle, &mut bytes, whole(offset)?).map_err(reason)?;
    bytes.truncate(read);
    Ok(bytes)
}

/// Write `bytes` at `offset`; returns how many were written.
#[wasm_bindgen]
pub fn host_fs_write(handle: u32, bytes: Vec<u8>, offset: f64) -> Result<u32, JsValue> {
    let written =
        roundtable::browser_files::write_at(handle, &bytes, whole(offset)?).map_err(reason)?;
    u32::try_from(written).map_err(|_| JsValue::from_str("Invalid"))
}

/// The open file's size in bytes.
#[wasm_bindgen]
pub fn host_fs_size(handle: u32) -> Result<f64, JsValue> {
    Ok(roundtable::browser_files::fstat(handle)
        .map_err(reason)?
        .size as f64)
}

/// Flush the open file's written bytes to storage.
#[wasm_bindgen]
pub fn host_fs_flush(handle: u32) -> Result<(), JsValue> {
    roundtable::browser_files::flush(handle).map_err(reason)
}

/// Create one folder; its parent must exist.
#[wasm_bindgen]
pub fn host_fs_mkdir(path: String) -> Result<(), JsValue> {
    roundtable::browser_files::mkdir(&path).map_err(reason)
}

/// Remove a file, or an empty folder.
#[wasm_bindgen]
pub fn host_fs_remove(path: String) -> Result<(), JsValue> {
    roundtable::browser_files::remove(&path).map_err(reason)
}

/// Move a file, replacing one already at `to` in one step unless `no_replace`.
#[wasm_bindgen]
pub fn host_fs_rename(from: String, to: String, no_replace: bool) -> Result<(), JsValue> {
    roundtable::browser_files::rename(&from, &to, no_replace).map_err(reason)
}

/// The entries of a folder, sorted: each name behind `d` for a folder or `f` for a file.
#[wasm_bindgen]
pub fn host_fs_list(path: String) -> Result<Vec<String>, JsValue> {
    use roundtable::browser_files::Kind;
    let entries = roundtable::browser_files::list(&path).map_err(reason)?;
    Ok(entries
        .into_iter()
        .map(|(name, kind)| {
            let prefix = if kind == Kind::Directory { 'd' } else { 'f' };
            format!("{prefix}{name}")
        })
        .collect())
}

/// Take the exclusive lock on `path`, creating the file if missing. A second holder is refused
/// with `Busy`.
#[wasm_bindgen]
pub fn host_fs_lock(path: String) -> Result<u32, JsValue> {
    roundtable::browser_files::lock(&path).map_err(reason)
}

/// Release a lock.
#[wasm_bindgen]
pub fn host_fs_unlock(lock: u32) {
    roundtable::browser_files::unlock(lock);
}

// The binding's plain functions the shared host calls by name (apps/roundtable-host,
// src/browser/kotlin/org/bitcoinmdk/mobile/EngineCalls.kt). A refusal is "Category|detail", which
// the host raises as the binding's own failure type.

fn refusal(error: crate::wallet::BrowserError) -> JsValue {
    JsValue::from_str(&crate::wallet::app_worker::refusal_text(&error))
}

/// What a table's engine folder holds: 0 nothing, 1 an interrupted create or restore, 2 a table.
#[wasm_bindgen]
pub fn engine_recognize_table_home(home: String) -> Result<u8, JsValue> {
    use crate::wallet::BrowserTableTableHome as Home;
    let recognized = crate::wallet::browser_table_recognize_table_home(home);
    tick();
    Ok(match recognized.map_err(refusal)? {
        Home::Empty => 0,
        Home::Uncommitted => 1,
        Home::Table => 2,
    })
}

#[wasm_bindgen]
pub fn engine_recovery_wallet_id(
    custody: u32,
    file: u32,
    network: &str,
) -> Result<String, JsValue> {
    use crate::wallet::BrowserNetwork;
    let expected = match network {
        "REGTEST" => BrowserNetwork::Regtest,
        "SIGNET" => BrowserNetwork::Signet,
        "MUTINYNET" => BrowserNetwork::Mutinynet,
        "SHRINCSNET" => BrowserNetwork::Shrincsnet,
        _ => return Err(JsValue::from_str("Unsupported Bitcoin network")),
    };
    let result = crate::wallet::browser_recovery_wallet_id(custody as i32, file as i32, expected);
    tick();
    result.map_err(refusal)
}

/// Bind a table's engine folder to the device's wallet registry.
#[wasm_bindgen]
pub fn engine_bind_wallet_registry(home: String, registry: String) -> Result<(), JsValue> {
    let bound = browser_table_bind_wallet_registry(home, registry);
    tick();
    bound.map_err(refusal)
}

/// The network changed under the engine's connections.
#[wasm_bindgen]
pub fn engine_network_changed() {
    crate::wallet::browser_network_changed();
    tick();
}

/// Whether this engine creates Tally research-preview signing profiles.
#[wasm_bindgen]
pub fn engine_tally_preview() -> bool {
    crate::wallet::browser_table_tally_preview()
}

/// Whether this engine was built with FROST tables.
#[wasm_bindgen]
pub fn engine_frost_available() -> bool {
    crate::wallet::browser_table_frost_available()
}

/// New software custody with the words that restore it: the custody bytes
/// first, then each word.
#[wasm_bindgen]
pub fn engine_mint_custody_with_words() -> Result<js_sys::Array, JsValue> {
    let minted = browser_table_mint_software_custody();
    tick();
    let minted = minted.map_err(refusal)?;
    let values = js_sys::Array::new();
    values.push(&js_sys::Uint8Array::from(minted.blob.as_slice()));
    for word in &minted.words {
        values.push(&JsValue::from_str(word));
    }
    Ok(values)
}

/// The custody a set of words restores.
#[wasm_bindgen]
pub fn engine_custody_from_words(words: Vec<String>) -> Result<Vec<u8>, JsValue> {
    let custody = crate::wallet::browser_table_software_custody_from_words(words);
    tick();
    custody.map_err(refusal)
}

/// Copy an invitation from one file handle into another, within the engine's bound.
#[wasm_bindgen]
pub fn engine_spool_invitation(source: i32, destination: i32) -> Result<f64, JsValue> {
    let copied = crate::wallet::browser_roundtable_spool_invitation_attachment(source, destination);
    tick();
    copied.map(|bytes| bytes as f64).map_err(refusal)
}

/// What asks the Mutinynet faucet for a new table's first coins: the relay frame to send, the
/// amount it asks for in sats, then each relay the faucet listens on. Every call makes a new
/// sender that is not kept.
#[wasm_bindgen]
pub fn engine_mutinynet_airdrop_request(address: String) -> Result<js_sys::Array, JsValue> {
    use crate::faucet::{request, Entropy, AIRDROP_SATS, FAUCET_KEY, FAUCET_RELAYS};
    use rand::RngCore;
    let mut entropy = Entropy {
        sender: [0; 32],
        iv: [0; 16],
        aux: [0; 32],
    };
    let mut random = rand::rngs::OsRng;
    random.fill_bytes(&mut entropy.sender);
    random.fill_bytes(&mut entropy.iv);
    random.fill_bytes(&mut entropy.aux);
    let frame = request(&address, FAUCET_KEY, &entropy, crate::now()).map_err(failure)?;
    let values = js_sys::Array::new();
    values.push(&JsValue::from_str(&frame));
    values.push(&JsValue::from_f64(AIRDROP_SATS as f64));
    for relay in FAUCET_RELAYS {
        values.push(&JsValue::from_str(relay));
    }
    Ok(values)
}


/// The decrypted contents of the table message a relay event carried, as JSON, if the engine
/// still holds them in memory. Nothing is read from the journal or from any table.
#[wasm_bindgen]
pub fn engine_recent_relay_message(event_id: String) -> Option<String> {
    roundtable::socket::observation::recent_message(&event_id)
}
