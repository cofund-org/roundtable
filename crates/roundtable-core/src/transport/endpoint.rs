//! Electrum endpoint syntax shared by hosts. Parsing grants no I/O or evidence.
use core::net::{Ipv4Addr, Ipv6Addr};

pub const MAX_ENDPOINT_BYTES: usize = 512;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ElectrumTransport {
    Tcp,
    Tls,
    WebSocketTls,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndpointError {
    Length,
    Characters,
    Scheme,
    Authority,
    Host,
    Port,
    Path,
}
impl EndpointError {
    /// Fixed diagnostics never echo endpoint paths, credentials or remote text.
    pub fn message(self) -> &'static str {
        match self {
            Self::Length => "Electrum endpoint is empty or exceeds 512 bytes",
            Self::Characters => "Electrum endpoint must contain printable ASCII without whitespace",
            Self::Scheme => "Electrum endpoint must use tcp://, ssl:// or wss:// explicitly",
            Self::Authority => "Electrum endpoint authority is invalid",
            Self::Host => "Electrum host is invalid",
            Self::Port => "Electrum endpoint requires a port from 1 to 65535",
            Self::Path => "Electrum endpoint path is invalid or unsupported",
        }
    }
}

/// Borrows validated input without normalizing a route or opening a connection.
/// Native legacy endpoints retain their existing host/explicit-port grammar.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ElectrumEndpoint<'a> {
    original: &'a str,
    transport: ElectrumTransport,
    authority: &'a str,
    host: &'a str,
    port: u16,
    target: &'a str,
}
impl core::fmt::Debug for ElectrumEndpoint<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ElectrumEndpoint")
            .field("transport", &self.transport)
            .finish_non_exhaustive()
    }
}
impl<'a> ElectrumEndpoint<'a> {
    pub fn parse(original: &'a str) -> Result<Self, EndpointError> {
        if original.is_empty() || original.len() > MAX_ENDPOINT_BYTES {
            return Err(EndpointError::Length);
        }
        if !original.is_ascii()
            || original
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(EndpointError::Characters);
        }
        let (transport, rest) = if let Some(rest) = original.strip_prefix("tcp://") {
            (ElectrumTransport::Tcp, rest)
        } else if let Some(rest) = original.strip_prefix("ssl://") {
            (ElectrumTransport::Tls, rest)
        } else if let Some(rest) = original.strip_prefix("wss://") {
            (ElectrumTransport::WebSocketTls, rest)
        } else {
            return Err(EndpointError::Scheme);
        };
        if rest
            .bytes()
            .any(|b| matches!(b, b'?' | b'#' | b'@' | b'\\'))
        {
            return Err(EndpointError::Authority);
        }
        let (authority, target) = match rest.find('/') {
            Some(at) if transport == ElectrumTransport::WebSocketTls => (&rest[..at], &rest[at..]),
            Some(_) => return Err(EndpointError::Path),
            None => (rest, "/"),
        };
        // Do not silently percent-encode or normalize a path before dialing.
        // Restrict to URI path characters and complete percent escapes.
        let bytes = target.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let byte = bytes[i];
            if byte == b'%' {
                if i + 2 >= bytes.len() || !bytes[i + 1..=i + 2].iter().all(u8::is_ascii_hexdigit) {
                    return Err(EndpointError::Path);
                }
                i += 3;
            } else if byte.is_ascii_alphanumeric() || b"/-._~!$&'()*+,;=:".contains(&byte) {
                i += 1;
            } else {
                return Err(EndpointError::Path);
            }
        }
        let (host, port) = if let Some(ipv6) = authority.strip_prefix('[') {
            let (host, suffix) = ipv6.split_once(']').ok_or(EndpointError::Host)?;
            host.parse::<Ipv6Addr>().map_err(|_| EndpointError::Host)?;
            let port = if suffix.is_empty() {
                None
            } else {
                Some(suffix.strip_prefix(':').ok_or(EndpointError::Port)?)
            };
            (host, port)
        } else {
            let (host, port) = authority
                .rsplit_once(':')
                .map_or((authority, None), |(h, p)| (h, Some(p)));
            if !valid_hostname(host) {
                return Err(EndpointError::Host);
            }
            (host, port)
        };
        let port = match port {
            None if transport == ElectrumTransport::WebSocketTls => 443,
            Some(port) => {
                if transport == ElectrumTransport::WebSocketTls
                    && !port.bytes().all(|b| b.is_ascii_digit())
                {
                    return Err(EndpointError::Port);
                }
                port.parse::<u16>()
                    .ok()
                    .filter(|p| *p != 0)
                    .ok_or(EndpointError::Port)?
            }
            None => return Err(EndpointError::Port),
        };
        Ok(Self {
            original,
            transport,
            authority,
            host,
            port,
            target,
        })
    }
    pub fn transport(self) -> ElectrumTransport {
        self.transport
    }
    pub fn original(self) -> &'a str {
        self.original
    }
    pub fn authority(self) -> &'a str {
        self.authority
    }
    pub fn host(self) -> &'a str {
        self.host
    }
    pub fn port(self) -> u16 {
        self.port
    }
    pub fn request_target(self) -> &'a str {
        self.target
    }
}

fn valid_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    if host.parse::<Ipv4Addr>().is_ok() {
        return true;
    }
    if host
        .bytes()
        .all(|byte| byte.is_ascii_digit() || byte == b'.')
    {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preserves_native_hosts_and_explicit_ports() {
        for (url, host, port, transport) in [
            (
                "tcp://127.0.0.1:50001",
                "127.0.0.1",
                50001,
                ElectrumTransport::Tcp,
            ),
            (
                "ssl://electrum.mutinynet.com:50002",
                "electrum.mutinynet.com",
                50002,
                ElectrumTransport::Tls,
            ),
            ("tcp://[::1]:1234", "::1", 1234, ElectrumTransport::Tcp),
            (
                "ssl://Example.COM:+001",
                "Example.COM",
                1,
                ElectrumTransport::Tls,
            ),
        ] {
            let parsed = ElectrumEndpoint::parse(url).unwrap();
            assert_eq!(
                (parsed.host(), parsed.port(), parsed.transport()),
                (host, port, transport)
            );
            assert_eq!(parsed.original(), url);
            assert_eq!(parsed.authority(), url.split_once("://").unwrap().1);
        }
    }
    #[test]
    fn websocket_paths_and_ports_are_explicit_without_normalization() {
        for (url, host, port, target) in [
            (
                "wss://mutinynet.com/electrum-websocket",
                "mutinynet.com",
                443,
                "/electrum-websocket",
            ),
            ("wss://[::1]:5443/a%2Fb/", "::1", 5443, "/a%2Fb/"),
            ("wss://Example.COM", "Example.COM", 443, "/"),
        ] {
            let p = ElectrumEndpoint::parse(url).unwrap();
            assert_eq!(
                (p.host(), p.port(), p.request_target()),
                (host, port, target)
            );
            assert_eq!(p.transport(), ElectrumTransport::WebSocketTls);
            assert!(!format!("{p:?}").contains(host));
        }
    }
    #[test]
    fn refuses_ambiguous_insecure_or_malformed_routes() {
        for url in [
            "",
            "electrum.example:50002",
            "ws://example.org/a",
            "WSS://example.org",
            "tcp://example.org",
            "ssl://example.org:0",
            "tcp://256.1.1.1:1",
            "tcp://999:1",
            "tcp://[::1]",
            "ssl://::1:2",
            "ssl://x..org:1",
            "ssl://-x:1",
            "ssl://x:65536",
            "ssl://x:1/",
            "wss://x:0",
            "wss://x:",
            "wss://x:+1",
            "wss://x?x=1",
            "wss://user:password@x/",
            "wss://x/a#b",
            "wss://x\\evil",
            "wss://[bad]/",
            "wss://x/a b",
            "wss://x/\n",
            "wss://x/%",
            "wss://x/%GG",
            "wss://x/é",
            "wss://x/<path>",
            "wss://x:443:444/",
            "wss://[::1]garbage/",
        ] {
            assert!(ElectrumEndpoint::parse(url).is_err(), "{url:?}");
        }
        assert_eq!(
            ElectrumEndpoint::parse(&"x".repeat(513)),
            Err(EndpointError::Length)
        );
    }
}
