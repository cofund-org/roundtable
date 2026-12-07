//! Shared process bounds. These are local admission choices, not Nostr rules.

use std::time::Duration;

pub const ACTIVE_ENDPOINTS: usize = 16;
pub const DIALS: usize = 4;
pub const ENDPOINTS: usize = 128;
pub const SCOPES: usize = 256;
pub const ENDPOINT_SCOPES: usize = 128;
pub const SUBSCRIPTIONS: usize = 16;
pub const REQUESTS: usize = 256;
pub const PENDING_EVENTS: usize = 64;
pub const OWNER_ENTRIES: usize = 64;
pub const OWNER_INBOX_BYTES: usize = 1024 * 1024;
pub const OWNER_OUTBOX_BYTES: usize = 512 * 1024;
pub const PROCESS_BYTES: usize = 64 * 1024 * 1024;
pub const PAGE_POOL_BYTES: usize = 40 * 1024 * 1024;
pub const PAGE_EVENTS: usize = 256;
pub const MESSAGE_BYTES: usize = super::super::grammar::MAX_EVENT_BYTES
    + super::super::grammar::SUBSCRIPTION_ID_BYTES
    + super::super::grammar::MAX_CONTROL_MESSAGE_BYTES;
// Codec/TLS fixed buffers plus raw, parse and outgoing-copy overlap.
pub const CONNECTION_BYTES: usize = 512 * 1024;
pub const EVENT_METADATA_BYTES: usize = 512;
pub const PAGE_METADATA_BYTES: usize = 4096;
pub const COLD_DIAL: Duration = Duration::from_secs(4);
pub const IDLE_CLOSE: Duration = Duration::from_secs(30);
pub const WRITE_OFFER: Duration = Duration::from_secs(5);
pub const APP_FLUSH: Duration = Duration::from_secs(10);
pub const CONTROL_FLUSH: Duration = Duration::from_secs(5);
// Read by the native frame guard only; a browser frames for itself.
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
pub const PARTIAL_MESSAGE: Duration = Duration::from_secs(15);
pub const HEARTBEAT_IDLE: Duration = Duration::from_secs(60);
pub const HEARTBEAT_REPLY: Duration = Duration::from_secs(15);
pub const CLOSE: Duration = Duration::from_secs(2);
pub const PAGE_READY_RETENTION: Duration = Duration::from_secs(30);
pub const TOMBSTONES: usize = 256;
pub const TOMBSTONE_RETENTION: Duration = Duration::from_secs(300);

/// Worst-case memory is reserved before REQ; overlap never discounts a filter.
pub fn page_bytes(events: usize) -> Option<usize> {
    (events > 0 && events <= PAGE_EVENTS).then_some(())?;
    events
        .checked_mul(MESSAGE_BYTES + EVENT_METADATA_BYTES + 8 * 14)?
        .checked_add(PAGE_METADATA_BYTES)
}

/// Fixed-point-free rolling bucket. Refill uses elapsed time, so polling the
/// actor does not reset the budget and idle connections accrue only the cap.
#[derive(Debug)]
pub(crate) struct Bucket {
    available: f64,
    capacity: f64,
    per_second: f64,
    updated: crate::clock::Instant,
}
impl Bucket {
    pub fn new(capacity: usize, per_second: usize, now: crate::clock::Instant) -> Self {
        Self {
            available: capacity as f64,
            capacity: capacity as f64,
            per_second: per_second as f64,
            updated: now,
        }
    }
    pub fn charge(&mut self, amount: usize, now: crate::clock::Instant) -> bool {
        if !self.can_charge(amount, now) {
            return false;
        }
        self.available -= amount as f64;
        true
    }
    pub fn can_charge(&mut self, amount: usize, now: crate::clock::Instant) -> bool {
        self.available = (self.available
            + now.saturating_duration_since(self.updated).as_secs_f64() * self.per_second)
            .min(self.capacity);
        self.updated = now;
        amount as f64 <= self.available
    }
    pub fn refund(&mut self, amount: usize) {
        self.available = (self.available + amount as f64).min(self.capacity);
    }
}
