//! The browser payment's native side. Starts Bitcoin Core (regtest), electrs
//! behind a loopback WSS bridge (the fixture certificate, `localhost` only),
//! and the pinned relay; prints one JSON line with their endpoints; then
//! answers one JSON request per input line until input closes:
//!
//!     {"fund":"<address>","sats":100000}   send and mine one block -> {"txid":..}
//!     {"mine":1}                           -> {"height":..}
//!     {"mempool":"<txid>"}                 -> {"present":true|false,"confirmations":n}
//!     {"recipient":true}                   -> {"address":..}
//!     {"relay":"stop"|"restart"}           -> {"listening":false|true}
//!
//! `ROUNDTABLE_RELAY`, `ROUNDTABLE_BITCOIND` and `ROUNDTABLE_ELECTRS` override where
//! the pinned binaries are.
#![cfg_attr(target_arch = "wasm32", allow(unused))]

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use futures_util::{SinkExt, StreamExt};
    use roundtable_chain_fixture::{ChainBinaries, CoreNode, Electrs, Miner};
    use roundtable_relay_fixture::{PinnedRelay, Qualification, RelayBinary};
    use serde_json::{json, Value};
    use std::io::{BufRead as _, Write as _};
    use std::sync::Arc;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
    use tokio_tungstenite::tungstenite::Message;

    const CERT: &[u8] = include_bytes!("../../tls/server.der");
    const KEY: &[u8] = include_bytes!("../../tls/server-test-key.der");
    const LINE_LIMIT: usize = 16 * 1024 * 1024;

    fn tls() -> Arc<rustls::ServerConfig> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("TLS versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![rustls::pki_types::CertificateDer::from(CERT.to_vec())],
                rustls::pki_types::PrivateKeyDer::Pkcs8(KEY.to_vec().into()),
            )
            .expect("the fixture certificate");
        Arc::new(config)
    }

    // 0 passes through, 1 cuts the next scan history request, 2 remains offline.
    // Each regtest process has its own bridge.
    static SCAN_CUT: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

    /// Electrs speaks newline-delimited JSON over TCP; the browser speaks one
    /// JSON text message per WebSocket message over TLS. Forward each way.
    async fn forward(
        acceptor: tokio_rustls::TlsAcceptor,
        socket: tokio::net::TcpStream,
        backend: u16,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let tls = acceptor.accept(socket).await?;
        let mut socket = tokio_tungstenite::accept_async(tls).await?;
        let backend = tokio::net::TcpStream::connect(("127.0.0.1", backend)).await?;
        let (reader, mut writer) = backend.into_split();
        let mut lines = tokio::io::BufReader::new(reader).lines();
        // ELECTRUM_DELAY_MS holds each answer back that long, as a public server's round
        // trip would (Mutinynet's is about 46 ms). Answers keep their order and overlap.
        let delay = std::time::Duration::from_millis(
            std::env::var("ELECTRUM_DELAY_MS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0),
        );
        let mut held: std::collections::VecDeque<(tokio::time::Instant, String)> =
            Default::default();
        // ELECTRUM_LOG names a file that gets one line per request the browser sends:
        // Unix milliseconds, this connection's number, and the methods asked (a batch names
        // several). For counting how many exchanges a reading takes.
        static CONNECTIONS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let connection = CONNECTIONS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut request_log = std::env::var_os("ELECTRUM_LOG").and_then(|path| {
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .ok()
        });
        loop {
            let due = held.front().map(|(at, _)| *at);
            tokio::select! {
                _ = async {
                    match due {
                        Some(at) => tokio::time::sleep_until(at).await,
                        None => std::future::pending().await,
                    }
                } => {
                    let (_, line) = held.pop_front().expect("a held answer");
                    socket.send(Message::text(line)).await?;
                }
                message = socket.next() => match message {
                    Some(Ok(Message::Text(text))) => {
                        use std::sync::atomic::Ordering;
                        if text.contains("blockchain.scripthash.get_history") {
                            let _ = SCAN_CUT.compare_exchange(1, 2, Ordering::SeqCst, Ordering::SeqCst);
                        }
                        if SCAN_CUT.load(Ordering::SeqCst) == 2 {
                            return Ok(());
                        }

                        if text.contains('\n') || text.len() > LINE_LIMIT {
                            return Err("invalid client framing".into());
                        }
                        if let Some(file) = request_log.as_mut() {
                            use std::io::Write as _;
                            let methods = text
                                .split("\"method\":")
                                .skip(1)
                                .filter_map(|rest| rest.trim_start().strip_prefix('"')?.split('"').next())
                                .collect::<Vec<_>>()
                                .join(",");
                            let now = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map_or(0, |d| d.as_millis());
                            let _ = writeln!(file, "{now} {connection} {methods}");
                        }
                        writer.write_all(text.as_bytes()).await?;
                        writer.write_all(b"\n").await?;
                    }
                    Some(Ok(Message::Ping(_))) => socket.flush().await?,
                    Some(Ok(Message::Close(_))) | None => return Ok(()),
                    Some(Err(error)) => return Err(error.into()),
                    _ => return Err("unexpected client frame".into()),
                },
                line = lines.next_line() => {
                    let Some(line) = line? else { return Ok(()) };
                    if delay.is_zero() {
                        socket.send(Message::text(line)).await?;
                    } else {
                        held.push_back((tokio::time::Instant::now() + delay, line));
                    }
                }
            }
        }
    }

    fn bridge(backend: u16) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bridge port");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let port = listener.local_addr().expect("bridge address").port();
        std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("bridge runtime")
                .block_on(async move {
                    let listener =
                        tokio::net::TcpListener::from_std(listener).expect("bridge listener");
                    let acceptor = tokio_rustls::TlsAcceptor::from(tls());
                    loop {
                        let Ok((socket, _)) = listener.accept().await else {
                            continue;
                        };
                        let acceptor = acceptor.clone();
                        tokio::spawn(async move {
                            if let Err(error) = forward(acceptor, socket, backend).await {
                                eprintln!("WSS bridge connection ended: {error}");
                            }
                        });
                    }
                });
        });
        format!("wss://localhost:{port}/electrum")
    }

    /// With `RELAY_LOG=<file>` or `RELAY_DELAY_MS=<ms>`, the pages reach the relay through a
    /// plain WebSocket proxy. The log gets one line per frame: Unix milliseconds, connection
    /// number, `>` (to the relay) or `<` (from it), the frame's type and its first field (a
    /// subscription id, or an event's kind). Frames from the relay are held back the delay,
    /// in order, as a distant relay's would be.
    fn relay_proxy(target: String) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("relay proxy port");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let port = listener.local_addr().expect("relay proxy address").port();
        std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("relay proxy runtime")
                .block_on(async move {
                    let listener =
                        tokio::net::TcpListener::from_std(listener).expect("relay proxy listener");
                    loop {
                        let Ok((socket, _)) = listener.accept().await else {
                            continue;
                        };
                        let target = target.clone();
                        tokio::spawn(async move {
                            if let Err(error) = relay_forward(socket, target).await {
                                eprintln!("relay proxy connection ended: {error}");
                            }
                        });
                    }
                });
        });
        format!("ws://127.0.0.1:{port}/")
    }

    fn frame_summary(text: &str) -> String {
        let Ok(Value::Array(items)) = serde_json::from_str::<Value>(text) else {
            return "?".into();
        };
        let kind = items.first().and_then(Value::as_str).unwrap_or("?");
        let short = |v: Option<&Value>| {
            v.and_then(Value::as_str)
                .map(|s| s.chars().take(12).collect::<String>())
                .unwrap_or_default()
        };
        match kind {
            "EVENT" => {
                let event = items.iter().rev().find(|v| v.is_object());
                let event_kind = event
                    .and_then(|e| e.get("kind"))
                    .and_then(Value::as_u64)
                    .map_or(String::new(), |k| k.to_string());
                let sub = if items.len() > 2 {
                    short(items.get(1))
                } else {
                    String::new()
                };
                format!("EVENT {event_kind} {sub}")
            }
            "OK" => format!(
                "OK {}",
                items
                    .get(2)
                    .and_then(Value::as_bool)
                    .map_or("?", |ok| if ok { "true" } else { "false" })
            ),
            "REQ" => format!(
                "REQ {} filters={}",
                short(items.get(1)),
                items.len().saturating_sub(2)
            ),
            other => format!("{other} {}", short(items.get(1))),
        }
    }

    async fn relay_forward(
        socket: tokio::net::TcpStream,
        target: String,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let mut client = tokio_tungstenite::accept_async(socket).await?;
        let address = target
            .trim_start_matches("ws://")
            .trim_end_matches('/')
            .to_string();
        let upstream = tokio::net::TcpStream::connect(&address).await?;
        let (mut relay, _) = tokio_tungstenite::client_async(target.as_str(), upstream).await?;
        static CONNECTIONS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let connection = CONNECTIONS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut log = std::env::var_os("RELAY_LOG").and_then(|path| {
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .ok()
        });
        let delay = std::time::Duration::from_millis(
            std::env::var("RELAY_DELAY_MS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0),
        );
        let mut write = |direction: &str, text: &str| {
            if let Some(file) = log.as_mut() {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_millis());
                let _ = writeln!(
                    file,
                    "{now} {connection} {direction} {}",
                    frame_summary(text)
                );
            }
        };
        let mut held: std::collections::VecDeque<(tokio::time::Instant, Message)> =
            Default::default();
        loop {
            let due = held.front().map(|(at, _)| *at);
            tokio::select! {
                _ = async {
                    match due {
                        Some(at) => tokio::time::sleep_until(at).await,
                        None => std::future::pending().await,
                    }
                } => {
                    let (_, message) = held.pop_front().expect("a held frame");
                    client.send(message).await?;
                }
                message = client.next() => match message {
                    Some(Ok(Message::Text(text))) => {
                        write(">", &text);
                        relay.send(Message::Text(text)).await?;
                    }
                    Some(Ok(Message::Binary(bytes))) => relay.send(Message::Binary(bytes)).await?,
                    Some(Ok(Message::Close(_))) | None => return Ok(()),
                    Some(Ok(_)) => {}
                    Some(Err(error)) => return Err(error.into()),
                },
                message = relay.next() => match message {
                    Some(Ok(Message::Text(text))) => {
                        write("<", &text);
                        if delay.is_zero() {
                            client.send(Message::Text(text)).await?;
                        } else {
                            held.push_back((tokio::time::Instant::now() + delay, Message::Text(text)));
                        }
                    }
                    Some(Ok(Message::Binary(bytes))) => client.send(Message::Binary(bytes)).await?,
                    Some(Ok(Message::Close(_))) | None => return Ok(()),
                    Some(Ok(_)) => {}
                    Some(Err(error)) => return Err(error.into()),
                },
            }
        }
    }

    fn set_relay(relay: &mut PinnedRelay, action: &str) -> Result<Value, String> {
        match action {
            "stop" => relay.stop(),
            "restart" => relay.restart().map_err(|e| e.to_string())?,
            _ => return Err("unknown relay action".into()),
        }
        let address = std::net::SocketAddr::from(([127, 0, 0, 1], relay.port()));
        let listening = std::net::TcpStream::connect_timeout(
            &address, std::time::Duration::from_secs(1),
        ).is_ok();
        Ok(json!({ "listening": listening }))
    }

    fn answer(miner: &Miner, relay: &mut PinnedRelay, formation: Option<&mut PinnedRelay>, request: &Value) -> Value {
        let result = (|| -> Result<Value, String> {
            if let Some(action) = request.get("relay").and_then(Value::as_str) {
                return set_relay(relay, action);
            }
            if let Some(action) = request.get("formationRelay").and_then(Value::as_str) {
                return set_relay(formation.ok_or("no separate formation relay")?, action);
            }
            if let Some(control) = request.get("scanCut").and_then(Value::as_str) {
                use std::sync::atomic::Ordering;
                match control {
                    "arm" => SCAN_CUT.store(1, Ordering::SeqCst),
                    "resume" => SCAN_CUT.store(0, Ordering::SeqCst),
                    "status" => {}
                    _ => return Err("unknown scan control".into()),
                }
                return Ok(json!({"offline":SCAN_CUT.load(Ordering::SeqCst)==2}));
            }

            if let Some(address) = request.get("fund").and_then(Value::as_str) {
                let sats = request
                    .get("sats")
                    .and_then(Value::as_u64)
                    .unwrap_or(100_000);
                let txid = miner.fund(address, sats).map_err(|e| e.to_string())?;
                miner.mine(1).map_err(|e| e.to_string())?;
                return Ok(json!({ "txid": txid }));
            }
            if let Some(id) = request.get("payment").and_then(Value::as_str) {
                let address = request
                    .get("destination")
                    .and_then(Value::as_str)
                    .ok_or("missing destination")?;
                let (paid, fee, inputs) = miner
                    .payment_amounts(id, address)
                    .map_err(|e| e.to_string())?;
                return Ok(json!({"paid":paid,"fee":fee,"inputs":inputs}));
            }
            if let Some(count) = request.get("mine").and_then(Value::as_u64) {
                miner.mine(count).map_err(|e| e.to_string())?;
                return Ok(json!({ "height": miner.height().map_err(|e| e.to_string())? }));
            }
            if let Some(txid) = request.get("mempool").and_then(Value::as_str) {
                let present = miner.mempool_contains(txid).map_err(|e| e.to_string())?;
                let confirmations = miner.confirmations(txid).unwrap_or(0);
                return Ok(json!({ "present": present, "confirmations": confirmations }));
            }
            if request.get("recipient").is_some() {
                return Ok(json!({ "address": miner.address() }));
            }
            Err("unknown request".into())
        })();
        result.unwrap_or_else(|error| json!({ "error": error }))
    }

    /// `RELAY_REFUSES_DELETION=1` starts the relay refusing deletion events.
    fn qualification() -> Qualification {
        if std::env::var_os("RELAY_REFUSES_DELETION").is_some() {
            Qualification::RefusesDeletion
        } else {
            Qualification::Unqualified
        }
    }

    pub fn main() {
        let binaries = ChainBinaries::discover().expect("the pinned bitcoind");
        let node = CoreNode::start(&binaries).expect("bitcoind starts");
        let miner = Miner::create_and_mature(&node).expect("a mature miner");
        let electrs = Electrs::start(&binaries, &node).expect("electrs starts");
        let electrum = bridge(electrs.port());
        let relay_binary = RelayBinary::discover().expect("the pinned relay binary");
        let mut relay = PinnedRelay::start_for_ceremony(&relay_binary, qualification())
            .expect("the relay starts");
        let relay_url = if std::env::var_os("RELAY_LOG").is_some()
            || std::env::var_os("RELAY_DELAY_MS").is_some()
        {
            relay_proxy(relay.websocket_url())
        } else {
            relay.websocket_url()
        };
        let mut formation = std::env::var_os("ROUNDTABLE_TEST_SPLIT_RELAYS").map(|_| {
            PinnedRelay::start_for_ceremony(&relay_binary, qualification()).expect("separate formation relay")
        });
        println!("{}", json!({
            "electrum": electrum,
            "relay": relay_url,
            "formationRelay": formation.as_ref().map(PinnedRelay::websocket_url),
        }));
        let _ = std::io::stdout().flush();
        for line in std::io::stdin().lock().lines() {
            let Ok(line) = line else { break };
            let reply = match serde_json::from_str::<Value>(&line) {
                Ok(request) => answer(&miner, &mut relay, formation.as_mut(), &request),
                Err(_) => json!({ "error": "not JSON" }),
            };
            println!("{reply}");
            let _ = std::io::stdout().flush();
        }
        drop(relay);
        drop(electrs);
        drop(miner);
        drop(node);
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn main() {
    native::main();
}

#[cfg(target_arch = "wasm32")]
fn main() {}
