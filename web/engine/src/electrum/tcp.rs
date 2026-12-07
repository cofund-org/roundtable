//! Bounded newline framing for native TCP/TLS. No socket, task or alternate RPC engine.
//!
//! Feed captured-generation bytes with a fresh host sample. Each call consumes
//! at most 8 KiB and produces at most one staged frame. Accept that frame with a
//! new post-decode sample before supplying more input. Incomplete bytes count
//! against the original operation's wire budget and never refresh its timers.
use crate::electrum::{
    Connection, ConnectionToken, Error, FrameTicket, Moment, OperationToken, MAX_MESSAGE_BYTES,
};
use roundtable_core::transport::memory::MemoryGuard;
use std::sync::Arc;

pub const MAX_TCP_CHUNK: usize = 8 * 1024;

pub struct TcpProgress {
    pub consumed: usize,
    pub frame: Option<FrameTicket>,
}

/// A framer is permanently bound to the connection that created it. There is
/// no reset/rebind operation that could move a partial line into a new source.
pub struct TcpFramer {
    connection: ConnectionToken,
    bytes: Vec<u8>,
    memory: MemoryGuard,
    partial_operation: Option<OperationToken>,
}
impl TcpFramer {
    pub fn has_partial(&self) -> bool {
        !self.bytes.is_empty()
    }
    pub fn new(connection: &Connection) -> Self {
        Self {
            connection: connection.token(),
            bytes: Vec::new(),
            memory: MemoryGuard::new_in(connection.fixed.budget()),
            partial_operation: None,
        }
    }

    fn matches(&self, connection: &Connection, captured: &ConnectionToken) -> bool {
        Arc::ptr_eq(&self.connection.0, &captured.0)
            && Arc::ptr_eq(&self.connection.0, &connection.identity)
    }

    fn clear(&mut self) {
        self.bytes = Vec::new();
        self.memory = MemoryGuard::new_in(self.memory.budget());
        self.partial_operation = None;
    }

    /// Busy consumes no input: the host must accept or retire the staged frame
    /// before retrying under the original deadline. An empty slice is not EOF;
    /// socket closure must call `eof` instead.
    pub fn receive(
        &mut self,
        connection: &mut Connection,
        captured: &ConnectionToken,
        input: &[u8],
        now: Moment,
    ) -> Result<TcpProgress, Error> {
        if !self.matches(connection, captured) {
            // A late foreign callback must not poison the current connection.
            return Err(Error::Stale);
        }
        if connection.staged.is_some() {
            return Err(Error::Busy);
        }
        let result = self.receive_current(connection, input, now);
        if result.is_err() {
            connection.retire();
            self.clear();
        }
        result
    }

    fn receive_current(
        &mut self,
        connection: &mut Connection,
        input: &[u8],
        now: Moment,
    ) -> Result<TcpProgress, Error> {
        connection.poll(now)?;
        let operation = connection.operation.as_ref().map(|op| op.token.clone());
        if !self.bytes.is_empty() {
            let same = match (&self.partial_operation, &operation) {
                (None, None) => true,
                (Some(old), Some(new)) => old.same(new),
                _ => false,
            };
            if !same {
                return Err(Error::Binding);
            }
        } else {
            self.partial_operation = operation;
        }
        let input = &input[..input.len().min(MAX_TCP_CHUNK)];
        let newline = input.iter().position(|byte| *byte == b'\n');
        let content = newline.unwrap_or(input.len());
        let consumed = content + usize::from(newline.is_some());
        // Charge even an incomplete line. A delimiter is wire data too.
        connection.charge_wire(consumed, now)?;
        let length = self
            .bytes
            .len()
            .checked_add(content)
            .filter(|len| *len <= MAX_MESSAGE_BYTES)
            .ok_or(Error::Limit)?;
        if length > self.bytes.capacity() {
            let target = length.next_power_of_two().clamp(4096, MAX_MESSAGE_BYTES);
            // Keep conservative old/new growth-overlap charges until the line
            // is decoded or retired. No speculative uncharged allocation.
            if !self.memory.charge(target) {
                return Err(Error::Limit);
            }
            self.bytes
                .try_reserve_exact(target - self.bytes.len())
                .map_err(|_| Error::Limit)?;
            if self.bytes.capacity() > target {
                return Err(Error::Limit);
            }
        }
        self.bytes.extend_from_slice(&input[..content]);
        let frame = if newline.is_some() {
            let text = std::str::from_utf8(&self.bytes).map_err(|_| Error::Framing)?;
            // This parses through the exact existing dispatcher; it does not
            // accept results or double-charge bytes already observed above.
            let frame = connection.decode_inner(&self.connection, text, now, false)?;
            self.clear();
            frame
        } else {
            None
        };
        Ok(TcpProgress { consumed, frame })
    }

    /// EOF always retires the connection and its pending requests. A partial
    /// line is a framing error even if its bytes happen to be complete JSON.
    pub fn eof(
        &mut self,
        connection: &mut Connection,
        captured: &ConnectionToken,
    ) -> Result<(), Error> {
        if !self.matches(connection, captured) {
            return Err(Error::Stale);
        }
        let partial = !self.bytes.is_empty();
        connection.retire();
        self.clear();
        if partial {
            Err(Error::Framing)
        } else {
            Ok(())
        }
    }
}
