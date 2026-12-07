//! The browser's Electrum connection: a WebSocket that the browser opens,
//! encrypts and frames itself, reached through the worker network bridge
//! (`bitcoin-mdk-browser-net`). RPC, IDs, validation and budgets stay in the
//! shared dispatcher, as for the native WebSocket driver; this driver keeps
//! that driver's deadlines, size limits and memory charges.
use super::{io, io_failure, Arc, Control, Error, Ordering, LINE_LIMIT};
use crate::browser_net as net;

pub(super) struct Driver {
    socket: net::Socket,
    control: Arc<Control>,
    input_reserved: usize,
    output_reserved: usize,
}

impl Driver {
    /// Open the WebSocket within the connection's remaining time.
    pub(super) fn connect(url: &str, control: Arc<Control>) -> Result<Self, Error> {
        let socket = net::open(url, control.remaining()?).map_err(|error| {
            if error == net::Error::Refused {
                control.retire();
            }
            net_error(error)
        })?;
        control.remaining()?;
        Ok(Self {
            socket,
            control,
            input_reserved: 0,
            output_reserved: 0,
        })
    }

    /// What closes this socket when the connection retires.
    pub(super) fn closer(&self) -> net::Closer {
        self.socket.closer()
    }

    pub(super) fn send(&mut self, wire: &str) -> Result<(), Error> {
        self.control.remaining()?;
        if wire.len() > LINE_LIMIT {
            return Err(invalid("WSS request limit"));
        }
        // The copy the bridge sends, as the native driver reserves its frame.
        self.reserve_highwater(wire.len().saturating_mul(2), false)?;
        self.socket.send(wire).map_err(|error| self.failed(error))?;
        self.control.remaining()?;
        Ok(())
    }

    pub(super) fn read_text(&mut self) -> Result<String, Error> {
        let timeout = self.control.remaining()?;
        let text = self
            .socket
            .recv(timeout, LINE_LIMIT)
            .map_err(|error| self.failed(error))?;
        self.reserve_highwater(text.len(), true)?;
        self.control.record_plaintext(text.as_bytes(), false)?;
        Ok(text)
    }

    pub(super) fn try_read_text(&mut self) -> Result<Option<String>, Error> {
        self.control.remaining()?;
        match self.socket.recv(std::time::Duration::ZERO, LINE_LIMIT) {
            Ok(text) => {
                self.reserve_highwater(text.len(), true)?;
                self.control.record_plaintext(text.as_bytes(), false)?;
                Ok(Some(text))
            }
            Err(net::Error::Timeout) => Ok(None),
            Err(error) => Err(self.failed(error)),
        }
    }

    /// The browser delivers whole messages.
    pub(super) fn at_boundary(&self) -> bool {
        true
    }

    fn failed(&self, error: net::Error) -> Error {
        if error != net::Error::Timeout {
            self.control.retire();
        }
        if error == net::Error::TooLarge {
            self.control.limited.store(true, Ordering::Release);
        }
        net_error(error)
    }

    fn reserve_highwater(&mut self, bytes: usize, input: bool) -> io::Result<()> {
        let previous = if input {
            &mut self.input_reserved
        } else {
            &mut self.output_reserved
        };
        if bytes > *previous {
            if !self.control.fixed_memory.charge(bytes - *previous) {
                self.control
                    .allocation_limited
                    .store(true, Ordering::Release);
                self.control.limited.store(true, Ordering::Release);
                self.control.retire();
                return Err(io_failure(
                    io::ErrorKind::InvalidData,
                    "Electrum WSS input limit",
                ));
            }
            *previous = bytes;
        }
        Ok(())
    }
}

fn invalid(reason: &'static str) -> Error {
    Error::InvalidResponse(serde_json::Value::String(reason.into()))
}

fn net_error(error: net::Error) -> Error {
    let (kind, message) = match error {
        net::Error::Timeout => (io::ErrorKind::TimedOut, "Electrum WSS timed out"),
        net::Error::Closed => (io::ErrorKind::UnexpectedEof, "Electrum stream ended"),
        net::Error::Refused => (
            io::ErrorKind::ConnectionRefused,
            "Electrum WSS connection refused",
        ),
        net::Error::TooLarge => (io::ErrorKind::InvalidData, "Electrum WSS input limit"),
        net::Error::Invalid => (io::ErrorKind::InvalidData, "Electrum WSS message invalid"),
        net::Error::Unsupported => (io::ErrorKind::Unsupported, "Electrum WSS bridge missing"),
    };
    Error::IOError(io_failure(kind, message))
}
