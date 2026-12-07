//! Bounds applied to decrypted bytes before the WebSocket codec buffers them.
//! The codec remains the authoritative RFC6455 validator. This small observer
//! adds a deadline from the first header byte and an eight-fragment work bound.

use super::hub::policy;
use crate::elapsed::{Deadline, Instant};
use std::io;

#[derive(Default)]
pub(crate) struct FrameGuard {
    header: [u8; 14],
    filled: usize,
    wanted: usize,
    remaining: u64,
    opcode: u8,
    final_frame: bool,
    fragments: usize,
    message_bytes: u64,
    started: Option<Instant>,
}
impl FrameGuard {
    pub fn deadline(&self) -> Option<Deadline> {
        self.started.map(|start| {
            Deadline::from_start(start, policy::PARTIAL_MESSAGE)
                .unwrap_or_else(|_| Deadline::expired())
        })
    }
    fn invalid() -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, "websocket framing bound")
    }
    pub fn feed(&mut self, bytes: &[u8], now: Instant) -> io::Result<()> {
        if self
            .deadline()
            .is_some_and(|deadline| deadline.remaining_at(now).is_err())
        {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "partial websocket message",
            ));
        }
        for &byte in bytes {
            self.started.get_or_insert(now);
            if self.remaining > 0 {
                self.remaining -= 1;
                if self.remaining == 0 {
                    self.end_frame();
                }
                continue;
            }
            if self.filled == 0 {
                self.wanted = 2;
            }
            self.header[self.filled] = byte;
            self.filled += 1;
            if self.filled == 2 {
                // Extensions and masked server frames are never admitted.
                if self.header[0] & 0x70 != 0 || self.header[1] & 0x80 != 0 {
                    return Err(Self::invalid());
                }
                self.opcode = self.header[0] & 15;
                self.final_frame = self.header[0] & 0x80 != 0;
                self.wanted += match self.header[1] & 127 {
                    126 => 2,
                    127 => 8,
                    _ => 0,
                };
            }
            if self.filled != self.wanted {
                continue;
            }
            let length = match self.header[1] & 127 {
                126 => u64::from(u16::from_be_bytes(
                    self.header[2..4].try_into().expect("header"),
                )),
                127 => u64::from_be_bytes(self.header[2..10].try_into().expect("header")),
                short => u64::from(short),
            };
            if length > policy::MESSAGE_BYTES as u64 {
                return Err(Self::invalid());
            }
            match self.opcode {
                0 => {
                    if self.fragments == 0 {
                        return Err(Self::invalid());
                    }
                    self.fragments += 1;
                    self.message_bytes = self.message_bytes.saturating_add(length);
                }
                1 | 2 => {
                    if self.fragments != 0 {
                        return Err(Self::invalid());
                    }
                    self.fragments = 1;
                    self.message_bytes = length;
                }
                8..=10 if self.final_frame && length <= 125 => {}
                _ => return Err(Self::invalid()),
            }
            if self.fragments > 8 || self.message_bytes > policy::MESSAGE_BYTES as u64 {
                return Err(Self::invalid());
            }
            self.remaining = length;
            self.filled = 0;
            if length == 0 {
                self.end_frame();
            }
        }
        Ok(())
    }
    fn end_frame(&mut self) {
        if self.opcode <= 2 && self.final_frame {
            self.fragments = 0;
            self.message_bytes = 0;
        }
        // An interleaved control frame never extends a fragmented message's
        // deadline, while an ordinary idle connection has no partial timer.
        if self.fragments == 0 {
            self.started = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn deadline_starts_at_first_header_byte_and_pings_do_not_extend_it() {
        let now = Instant::now().unwrap();
        let mut guard = FrameGuard::default();
        guard.feed(&[0x01], now).unwrap();
        assert_eq!(
            guard.deadline(),
            Some(Deadline::from_start(now, policy::PARTIAL_MESSAGE).unwrap())
        );
        guard
            .feed(
                &[1, b'a', 0x89, 0],
                now.checked_add(std::time::Duration::from_secs(14)).unwrap(),
            )
            .unwrap();
        assert!(guard
            .feed(
                &[0x80, 0],
                now.checked_add(policy::PARTIAL_MESSAGE).unwrap()
            )
            .is_err());
    }
    #[test]
    fn zero_length_continuations_are_still_bounded_work() {
        let now = Instant::now().unwrap();
        let mut guard = FrameGuard::default();
        guard.feed(&[1, 0], now).unwrap();
        for _ in 0..7 {
            guard.feed(&[0, 0], now).unwrap();
        }
        assert!(guard.feed(&[0x80, 0], now).is_err());
    }
    #[test]
    fn completed_message_releases_partial_timer() {
        let mut guard = FrameGuard::default();
        guard
            .feed(&[0x81, 1, b'a'], Instant::now().unwrap())
            .unwrap();
        assert_eq!(guard.deadline(), None);
    }
}
