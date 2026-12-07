//! Single-send mining RPC for disposable Core fixtures. The ordinary client's
//! HTTP transport replays POST after a read failure, which can mine twice.
use super::{ChainError, Rpc};
use bdk_bitcoind_rpc::bitcoincore_rpc::jsonrpc::{base64, serde_json};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

const MAX_RESPONSE: usize = 1024 * 1024;
const MAX_HEADERS: usize = 8192;

pub(super) fn generate_once(
    rpc: &Rpc,
    count: u64,
    address: &str,
    deadline: Instant,
) -> Result<(), ChainError> {
    let endpoint: SocketAddr = rpc
        .url
        .strip_prefix("http://")
        .ok_or_else(|| invalid("mining RPC requires the owned loopback node"))?
        .parse()
        .map_err(|_| invalid("invalid mining RPC endpoint"))?;
    if !endpoint.ip().is_loopback() {
        return Err(invalid("mining RPC requires the owned loopback node"));
    }
    let cookie = std::fs::read_to_string(&rpc.cookie).map_err(ChainError::Io)?;
    let body = serde_json::to_vec(&serde_json::json!({
        "jsonrpc": "1.0", "id": "mine-once", "method": "generatetoaddress", "params": [count, address]
    })).map_err(|_| invalid("invalid mining RPC request"))?;
    let response = post_once(endpoint, cookie.trim(), &body, deadline)?;
    let value: serde_json::Value =
        serde_json::from_slice(&response).map_err(|_| invalid("invalid mining RPC response"))?;
    if value["id"] != "mine-once"
        || !value["error"].is_null()
        || value["result"]
            .as_array()
            .is_none_or(|blocks| blocks.len() as u64 != count)
    {
        return Err(invalid("mining RPC did not confirm the requested blocks"));
    }
    Ok(())
}

fn invalid(message: &str) -> ChainError {
    ChainError::Rpc(message.into())
}

fn remaining(deadline: Instant) -> Result<Duration, ChainError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or(ChainError::Timeout)
}

fn post_once(
    endpoint: SocketAddr,
    cookie: &str,
    body: &[u8],
    deadline: Instant,
) -> Result<Vec<u8>, ChainError> {
    let mut socket =
        TcpStream::connect_timeout(&endpoint, remaining(deadline)?).map_err(ChainError::Io)?;
    let mut request = format!(
        "POST /wallet/miner HTTP/1.1\r\nHost: {endpoint}\r\nAuthorization: Basic {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        base64::encode(cookie), body.len(),
    ).into_bytes();
    request.extend_from_slice(body);
    let mut sent = 0;
    while sent < request.len() {
        socket
            .set_write_timeout(Some(remaining(deadline)?))
            .map_err(ChainError::Io)?;
        let count = socket.write(&request[sent..]).map_err(ChainError::Io)?;
        if count == 0 {
            return Err(invalid("mining RPC write ended early"));
        }
        sent += count;
    }
    // Never reconnect or replay this POST, including after a partial response.
    let mut response = Vec::new();
    let mut header_end = None;
    let mut buffer = [0; 8192];
    loop {
        socket
            .set_read_timeout(Some(remaining(deadline)?))
            .map_err(ChainError::Io)?;
        let count = socket.read(&mut buffer).map_err(ChainError::Io)?;
        if count == 0 {
            break;
        }
        if response.len() + count > MAX_RESPONSE {
            return Err(invalid("mining RPC response exceeds bound"));
        }
        response.extend_from_slice(&buffer[..count]);
        if header_end.is_none() {
            header_end = response.windows(4).position(|bytes| bytes == b"\r\n\r\n");
            if header_end.unwrap_or(response.len()) > MAX_HEADERS {
                return Err(invalid("mining RPC headers exceed bound"));
            }
        }
    }
    remaining(deadline)?;
    let split = header_end.ok_or_else(|| invalid("incomplete mining RPC headers"))?;
    let headers = std::str::from_utf8(&response[..split])
        .map_err(|_| invalid("invalid mining RPC headers"))?;
    let mut lines = headers.lines();
    if !matches!(
        lines.next().and_then(|line| line.split_whitespace().nth(1)),
        Some("200")
    ) {
        return Err(invalid("mining RPC HTTP response was unsuccessful"));
    }
    let mut length = None;
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| invalid("invalid mining RPC header"))?;
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(invalid("unexpected mining RPC transfer encoding"));
        }
        if name.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return Err(invalid("duplicate mining RPC content length"));
            }
            length = Some(
                value
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| invalid("invalid mining RPC content length"))?,
            );
        }
    }
    let body = response.split_off(split + 4);
    if length != Some(body.len()) {
        return Err(invalid("incomplete mining RPC body"));
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn read_request(socket: &mut TcpStream) {
        socket
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let mut bytes = Vec::new();
        let mut next = [0; 1];
        while !bytes.ends_with(b"\r\n\r\n") {
            socket.read_exact(&mut next).unwrap();
            bytes.push(next[0]);
        }
        let headers = String::from_utf8(bytes).unwrap();
        assert!(headers.starts_with("POST /wallet/miner HTTP/1.1\r\n"));
        let length: usize = headers
            .lines()
            .find_map(|line| line.strip_prefix("Content-Length: "))
            .unwrap()
            .parse()
            .unwrap();
        socket.read_exact(&mut vec![0; length]).unwrap();
    }

    #[test]
    fn lost_mining_response_does_not_replay_the_post() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            read_request(&mut socket);
            drop(socket); // Core could have accepted the generation before losing this reply.
            listener.set_nonblocking(true).unwrap();
            let until = Instant::now() + Duration::from_millis(150);
            while Instant::now() < until {
                assert!(
                    matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
                    "mining POST was replayed"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
        });
        assert!(post_once(
            endpoint,
            "test:fixture",
            b"{}",
            Instant::now() + Duration::from_secs(1)
        )
        .is_err());
        server.join().unwrap();
    }

    #[test]
    fn mining_response_preserves_bytes_and_original_deadline() {
        for trickle in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let endpoint = listener.local_addr().unwrap();
            let server = std::thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                read_request(&mut socket);
                if trickle {
                    socket
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 30\r\n\r\n")
                        .unwrap();
                    for _ in 0..30 {
                        if socket.write_all(b"x").is_err() {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(20));
                    }
                } else {
                    socket
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                        .unwrap();
                }
            });
            let started = Instant::now();
            let result = post_once(
                endpoint,
                "test:fixture",
                b"{}",
                started + Duration::from_millis(200),
            );
            if trickle {
                assert!(result.is_err());
                assert!(started.elapsed() < Duration::from_millis(400));
            } else {
                assert_eq!(result.unwrap(), b"{}");
            }
            server.join().unwrap();
        }
    }

    #[test]
    fn mining_requires_loopback_and_bounds_headers_and_response() {
        let rpc = Rpc {
            url: "http://198.51.100.1:1234".into(),
            cookie: "must-not-be-read".into(),
        };
        assert!(
            matches!(generate_once(&rpc, 101, "unused", Instant::now() + Duration::from_secs(1)), Err(ChainError::Rpc(message)) if message.contains("owned loopback"))
        );
        for headers in [true, false] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let endpoint = listener.local_addr().unwrap();
            let server = std::thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                read_request(&mut socket);
                let mut response = if headers {
                    b"HTTP/1.1 200 OK\r\nX-Fill: ".to_vec()
                } else {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 1048577\r\n\r\n".to_vec()
                };
                response.extend(vec![
                    b'x';
                    if headers {
                        MAX_HEADERS
                    } else {
                        MAX_RESPONSE + 1
                    }
                ]);
                let _ = socket.write_all(&response);
            });
            assert!(post_once(
                endpoint,
                "test:fixture",
                b"{}",
                Instant::now() + Duration::from_secs(2)
            )
            .is_err());
            server.join().unwrap();
        }
    }
}
