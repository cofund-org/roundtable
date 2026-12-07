//! Validate relay addresses and supply entropy for relay requests.
use std::fmt;
use std::net::IpAddr;
/// Maximum exact relay URL bytes accepted by the connector profile.
pub const MAX_CONNECTOR_RELAY_URL_BYTES: usize = 255;

/// Transport policy selected solely from the exact roster URL.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelayTlsPolicy {
    /// Plain WebSocket is permitted only to a numeric loopback address.
    PlainLoopback,
    /// Public hostname transport uses rustls and the embedded webpki roots.
    WebPkiTls,
}

/// Strict, unambiguous connection target parsed from one roster URL.
#[derive(Clone, Eq, PartialEq)]
pub struct RelayConnectTarget {
    host: String,
    port: u16,
    request_target: String,
    tls_policy: RelayTlsPolicy,
}

impl RelayConnectTarget {
    /// Parse the connector's closed URL profile without DNS or normalization.
    ///
    /// `ws://` requires an IPv4/IPv6 numeric loopback literal. `wss://`
    /// requires a lowercase ASCII DNS hostname. User information, fragments,
    /// noncanonical ports, non-ASCII bytes, and public plain-text targets are
    /// rejected rather than rewritten.
    pub fn parse(url: &str) -> Result<Self, RelayConnectorError> {
        if url.is_empty()
            || url.len() > MAX_CONNECTOR_RELAY_URL_BYTES
            || !url.is_ascii()
            || url
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte == b' ')
            || url.contains('#')
        {
            return Err(RelayConnectorError::InvalidRelayUrl);
        }
        let (tls_policy, default_port, remainder) = if let Some(value) = url.strip_prefix("ws://") {
            (RelayTlsPolicy::PlainLoopback, 80, value)
        } else if let Some(value) = url.strip_prefix("wss://") {
            (RelayTlsPolicy::WebPkiTls, 443, value)
        } else {
            return Err(RelayConnectorError::InvalidRelayUrl);
        };

        let target_start = remainder
            .bytes()
            .position(|byte| matches!(byte, b'/' | b'?'))
            .unwrap_or(remainder.len());
        let authority = &remainder[..target_start];
        let suffix = &remainder[target_start..];
        if authority.is_empty() || authority.contains('@') {
            return Err(RelayConnectorError::InvalidRelayUrl);
        }
        let request_target = if suffix.is_empty() {
            "/".to_owned()
        } else if suffix.starts_with('?') {
            format!("/{suffix}")
        } else {
            suffix.to_owned()
        };
        if !valid_request_target(&request_target) {
            return Err(RelayConnectorError::InvalidRelayUrl);
        }

        let (host, port, bracketed) = parse_authority(authority, default_port)?;
        match tls_policy {
            RelayTlsPolicy::PlainLoopback => {
                let address = host
                    .parse::<IpAddr>()
                    .map_err(|_| RelayConnectorError::InvalidRelayUrl)?;
                if !address.is_loopback() {
                    return Err(RelayConnectorError::InvalidRelayUrl);
                }
                if matches!(address, IpAddr::V6(_)) != bracketed {
                    return Err(RelayConnectorError::InvalidRelayUrl);
                }
            }
            RelayTlsPolicy::WebPkiTls => {
                if bracketed || host.parse::<IpAddr>().is_ok() || !is_canonical_dns_name(&host) {
                    return Err(RelayConnectorError::InvalidRelayUrl);
                }
            }
        }

        Ok(Self {
            host,
            port,
            request_target,
            tls_policy,
        })
    }

    /// Host passed to the injected resolver and rustls hostname verifier.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Exact network port, including the scheme default when omitted.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Exact origin-form HTTP request target.
    #[must_use]
    pub fn request_target(&self) -> &str {
        &self.request_target
    }

    /// Fixed connector-selected TLS policy.
    #[must_use]
    pub const fn tls_policy(&self) -> RelayTlsPolicy {
        self.tls_policy
    }
}

impl fmt::Debug for RelayConnectTarget {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RelayConnectTarget")
            .field("host", &"<redacted>")
            .field("port", &self.port)
            .field("request_target", &"<redacted>")
            .field("tls_policy", &self.tls_policy)
            .finish()
    }
}

/// Fresh entropy seam for the WebSocket handshake key and every frame mask.
pub trait ConnectorEntropy {
    /// Produce sixteen fresh cryptographic bytes for `Sec-WebSocket-Key`.
    fn websocket_key_bytes(&mut self) -> Option<[u8; 16]>;
}

/// Operating-system cryptographic entropy for production connections.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsConnectorEntropy;

impl ConnectorEntropy for OsConnectorEntropy {
    fn websocket_key_bytes(&mut self) -> Option<[u8; 16]> {
        let mut bytes = [0u8; 16];
        crate::entropy::fill(&mut bytes).ok()?;
        Some(bytes)
    }
}
/// A relay address is outside the supported URL profile.
#[derive(Debug)]
pub enum RelayConnectorError {
    /// Invalid scheme, host, port or request target.
    InvalidRelayUrl,
}
fn parse_authority(
    authority: &str,
    default_port: u16,
) -> Result<(String, u16, bool), RelayConnectorError> {
    if let Some(bracketed) = authority.strip_prefix('[') {
        let close = bracketed
            .find(']')
            .ok_or(RelayConnectorError::InvalidRelayUrl)?;
        let host = &bracketed[..close];
        let suffix = &bracketed[close + 1..];
        let port = if suffix.is_empty() {
            default_port
        } else {
            let port = suffix
                .strip_prefix(':')
                .ok_or(RelayConnectorError::InvalidRelayUrl)?;
            parse_port(port)?
        };
        if host.is_empty() || host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(RelayConnectorError::InvalidRelayUrl);
        }
        return Ok((host.to_owned(), port, true));
    }
    if authority.contains(['[', ']']) || authority.matches(':').count() > 1 {
        return Err(RelayConnectorError::InvalidRelayUrl);
    }
    let (host, port) = if let Some((host, port)) = authority.rsplit_once(':') {
        (host, parse_port(port)?)
    } else {
        (authority, default_port)
    };
    if host.is_empty() {
        return Err(RelayConnectorError::InvalidRelayUrl);
    }
    Ok((host.to_owned(), port, false))
}

fn parse_port(port: &str) -> Result<u16, RelayConnectorError> {
    if port.is_empty()
        || !port.bytes().all(|byte| byte.is_ascii_digit())
        || (port.len() > 1 && port.starts_with('0'))
    {
        return Err(RelayConnectorError::InvalidRelayUrl);
    }
    port.parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
        .ok_or(RelayConnectorError::InvalidRelayUrl)
}

fn is_canonical_dns_name(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host != host.to_ascii_lowercase() {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    })
}

fn valid_request_target(target: &str) -> bool {
    if !target.starts_with('/') || target.is_empty() {
        return false;
    }
    let bytes = target.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'%' {
            if index + 2 >= bytes.len()
                || !bytes[index + 1].is_ascii_hexdigit()
                || !bytes[index + 2].is_ascii_hexdigit()
            {
                return false;
            }
            index += 3;
            continue;
        }
        if !(byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
                    | b':'
                    | b'@'
                    | b'/'
                    | b'?'
            ))
        {
            return false;
        }
        index += 1;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_url_profile_rejects_aliases_and_selects_tls_policy() {
        let plain =
            RelayConnectTarget::parse("ws://127.0.0.1:8080/relay?x=1").expect("plain loopback");
        assert_eq!(plain.host(), "127.0.0.1");
        assert_eq!(plain.port(), 8080);
        assert_eq!(plain.request_target(), "/relay?x=1");
        assert_eq!(plain.tls_policy(), RelayTlsPolicy::PlainLoopback);

        let ipv6 = RelayConnectTarget::parse("ws://[::1]/").expect("IPv6 loopback");
        assert_eq!(ipv6.host(), "::1");
        assert_eq!(ipv6.port(), 80);

        let tls =
            RelayConnectTarget::parse("wss://relay.example:443?slot=1").expect("TLS hostname");
        assert_eq!(tls.host(), "relay.example");
        assert_eq!(tls.port(), 443);
        assert_eq!(tls.request_target(), "/?slot=1");
        assert_eq!(tls.tls_policy(), RelayTlsPolicy::WebPkiTls);

        for invalid in [
            "",
            "http://127.0.0.1",
            "WS://127.0.0.1",
            "ws://localhost",
            "ws://192.0.2.1",
            "ws://127.0.0.1:080",
            "ws://127.0.0.1:0",
            "wss://127.0.0.1",
            "wss://[::1]",
            "wss://Relay.Example",
            "wss://relay.example.",
            "wss://user@relay.example",
            "wss://relay.example/#fragment",
            "wss://rélais.example",
            "wss://relay.example/space here",
            "wss://relay.example/back\\slash",
            "wss://relay.example/bad%escape",
            "wss://relay.example/\"quote\"",
        ] {
            assert!(
                matches!(
                    RelayConnectTarget::parse(invalid),
                    Err(RelayConnectorError::InvalidRelayUrl)
                ),
                "accepted {invalid}"
            );
        }
        let secret = "wss://relay.example/secret-token";
        let debug = format!("{:?}", RelayConnectTarget::parse(secret).expect("target"));
        assert!(!debug.contains("relay.example"));
        assert!(!debug.contains("secret-token"));
    }
}
