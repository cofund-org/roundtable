//! WebSocket application framing; never accumulate across message boundaries.
use crate::electrum::{bounded_json, Error, MAX_FRAME_ITEMS, MAX_MESSAGE_BYTES};
use roundtable_core::transport::memory::MemoryGuard;
use serde_json::Value;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

pub(crate) fn parse(text: &str, guard: &MemoryGuard) -> Result<(Vec<Value>, usize), Error> {
    if text.len() > MAX_MESSAGE_BYTES {
        return Err(Error::Limit);
    }
    // Supplied text, escaped-string scratch and bounded response metadata.
    if !guard.charge(
        text.len()
            .checked_mul(2)
            .and_then(|n| n.checked_add(16 * 1024))
            .ok_or(Error::Limit)?,
    ) {
        return Err(Error::Limit);
    }
    let before_decoded = guard.charged_bytes();
    let reserved = guard.clone();
    let refused = Arc::new(AtomicBool::new(false));
    let refusal = Arc::clone(&refused);
    let budget: bounded_json::ResponseBudget = Arc::new(move |bytes| {
        let accepted = reserved.charge(bytes);
        if !accepted {
            refusal.store(true, Ordering::Relaxed);
        }
        accepted
    });
    let bytes = text.as_bytes();
    let mut cursor = 0;
    let mut roots = Vec::new();
    while cursor < bytes.len() {
        let separator = cursor;
        while cursor < bytes.len() && matches!(bytes[cursor], b' ' | b'\t' | b'\r' | b'\n') {
            cursor += 1;
        }
        if cursor == bytes.len() {
            break;
        }
        if !roots.is_empty() && !bytes[separator..cursor].contains(&b'\n') {
            return Err(Error::Framing);
        }
        if !matches!(bytes[cursor], b'{' | b'[') {
            return Err(Error::Framing);
        }
        let begin = cursor;
        let mut depth = 0usize;
        let mut quoted = false;
        let mut escaped = false;
        let mut complete = false;
        while cursor < bytes.len() {
            let byte = bytes[cursor];
            cursor += 1;
            if quoted {
                if escaped {
                    escaped = false;
                } else if byte == b'\\' {
                    escaped = true;
                } else if byte == b'"' {
                    quoted = false;
                }
            } else {
                match byte {
                    b'"' => quoted = true,
                    b'{' | b'[' => {
                        depth += 1;
                        if depth > 128 {
                            return Err(Error::Limit);
                        }
                    }
                    b'}' | b']' => {
                        depth = depth.checked_sub(1).ok_or(Error::Framing)?;
                        if depth == 0 {
                            complete = true;
                            break;
                        }
                    }
                    _ => {}
                }
            }
        }
        if !complete {
            return Err(Error::Framing);
        }
        let value = bounded_json::parse(&text[begin..cursor], &budget).map_err(|_| {
            if refused.load(Ordering::Relaxed) {
                Error::Limit
            } else {
                Error::Malformed
            }
        })?;
        match value {
            Value::Array(values) => {
                if values.is_empty() || values.len() > MAX_FRAME_ITEMS - roots.len() {
                    return Err(Error::Limit);
                }
                if !guard.charge(values.len().checked_mul(1024).ok_or(Error::Limit)?) {
                    return Err(Error::Limit);
                }
                roots.extend(values);
            }
            value => {
                if roots.len() == MAX_FRAME_ITEMS {
                    return Err(Error::Limit);
                }
                if !guard.charge(1024) {
                    return Err(Error::Limit);
                }
                roots.push(value);
            }
        }
    }
    if roots.is_empty() {
        return Err(Error::Framing);
    }
    Ok((roots, guard.charged_bytes() - before_decoded))
}
