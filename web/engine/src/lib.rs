//! WebAssembly entry point for the browser wallet worker.
#![cfg(target_arch = "wasm32")]
mod app_calls;
mod browser_net;
mod changes;
mod electrum;
mod faucet;
mod host_calls;
mod marker;
mod storage;
mod stored_marker;
mod wallet;
use serde_json::{json, Value};
use wasm_bindgen::prelude::*;
/// work the call handed to workers runs before anything else happens.
fn tick() {
    crate::wallet::browser_host::tick();
}

fn now() -> u64 {
    (js_sys::Date::now() / 1000.0) as u64
}

fn text(error: impl std::fmt::Debug) -> String {
    format!("{error:?}")
}

fn post(line: &Value) {
    let global = js_sys::global();
    if let Ok(post) = js_sys::Reflect::get(&global, &JsValue::from_str("postMessage")) {
        if let Some(post) = post.dyn_ref::<js_sys::Function>() {
            let _ = post.call1(&global, &JsValue::from_str(&line.to_string()));
        }
    }
}

/// Connect to the helper workers and register the SQLite storage layer.
#[wasm_bindgen]
pub fn start(
    fs_shared: JsValue,
    fs_port: JsValue,
    net_shared: JsValue,
    net_port: JsValue,
) -> Result<(), JsValue> {
    std::panic::set_hook(Box::new(|info| {
        // The JavaScript stack names the WebAssembly functions on the way.
        let stack = js_sys::Reflect::get(&js_sys::Error::new(""), &JsValue::from_str("stack"))
            .ok()
            .and_then(|stack| stack.as_string())
            .unwrap_or_default();
        post(&json!({ "error": format!("panic: {info}"), "stack": stack }));
    }));
    roundtable::browser_files::install(&fs_shared, &fs_port);
    crate::browser_net::install(&net_shared, &net_port);
    crate::storage::install().map_err(|error| JsValue::from_str(&text(error)))
}
fn mkdir_all(path: &str) -> Result<(), String> {
    let mut at = String::new();
    for part in path.split('/').filter(|part| !part.is_empty()) {
        at.push('/');
        at.push_str(part);
        match roundtable::browser_files::mkdir(&at) {
            Ok(()) | Err(roundtable::browser_files::Error::Exists) => {}
            Err(error) => return Err(format!("mkdir {at}: {error:?}")),
        }
    }
    Ok(())
}
