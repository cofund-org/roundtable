use super::*;
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_tungstenite::tungstenite::Message;

#[tokio::test]
async fn queued_expired_work_is_not_polled_even_if_ready() {
    let invoked = std::cell::Cell::new(false);
    let result = within_deadline(NativeDeadline::expired(), async {
        invoked.set(true);
    })
    .await;
    assert!(matches!(result, Err(HubError::Timeout)));
    assert!(!invoked.get());
}

#[tokio::test]
async fn elapsed_or_failed_clock_refuses_a_result_that_became_ready_during_poll() {
    use crate::elapsed::Error;
    for failure in [Error::Expired, Error::Unavailable, Error::Backwards] {
        let completed = std::cell::Cell::new(false);
        let result = within_deadline_checked(
            || {
                if completed.get() {
                    Err(failure)
                } else {
                    Ok(Duration::from_secs(3))
                }
            },
            async {
                completed.set(true);
                42
            },
        )
        .await;
        assert!(completed.get());
        assert!(matches!(result, Err(HubError::Timeout)));
    }
}

#[tokio::test]
async fn failed_clock_while_arming_a_wait_cannot_leave_work_pending() {
    let polls = std::cell::Cell::new(0);
    let result = within_deadline_checked(
        || {
            if polls.get() == 0 {
                Ok(Duration::from_secs(3))
            } else {
                Err(crate::elapsed::Error::Unavailable)
            }
        },
        std::future::poll_fn(|_| {
            polls.set(polls.get() + 1);
            Poll::<()>::Pending
        }),
    )
    .await;
    assert_eq!(polls.get(), 1);
    assert!(matches!(result, Err(HubError::Timeout)));
}

fn roots() -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(
            include_bytes!("../../../../tests/fixtures/tls/ca.der").to_vec(),
        ))
        .unwrap();
    roots
}
fn server_config() -> Arc<rustls::ServerConfig> {
    Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(
                include_bytes!("../../../../tests/fixtures/tls/server.der").to_vec(),
            )],
            rustls::pki_types::PrivatePkcs8KeyDer::from(
                include_bytes!("../../../../tests/fixtures/tls/server-test-key.der").to_vec(),
            )
            .into(),
        )
        .unwrap(),
    )
}
#[tokio::test]
async fn tls_uses_sni_and_requires_trusted_roots_before_websocket_upgrade() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("wss://localhost:{}", listener.local_addr().unwrap().port());
    let server = tokio::spawn(async move {
        let acceptor = tokio_rustls::TlsAcceptor::from(server_config());
        let (first, _) = listener.accept().await.unwrap();
        assert!(acceptor.accept(first).await.is_err());
        let (second, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(second).await.unwrap();
        assert_eq!(tls.get_ref().1.server_name(), Some("localhost"));
        let mut ws = tokio_tungstenite::accept_async(tls).await.unwrap();
        ws.send(Message::Text("[\"NOTICE\",\"fixture\"]".into()))
            .await
            .unwrap();
        while let Some(Ok(message)) = ws.next().await {
            if matches!(message, Message::Close(_)) {
                break;
            }
        }
    });
    assert!(matches!(
        connect(&url, &BoundedDnsResolver::new()).await,
        Err(HubError::Io)
    ));
    let mut socket = connect_with_roots(&url, &BoundedDnsResolver::new(), roots())
        .await
        .unwrap();
    assert_eq!(
        socket.next().await.unwrap().unwrap(),
        Message::Text("[\"NOTICE\",\"fixture\"]".into())
    );
    socket.close(None).await.unwrap();
    server.await.unwrap();
}
#[tokio::test]
async fn upgrade_header_bound_is_enforced_before_http_parser_completion() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut input = [0; 4096];
        assert!(stream.read(&mut input).await.unwrap() > 0);
        let _ = stream
            .write_all(b"HTTP/1.1 101 Switching Protocols\r\nX-Fill: ")
            .await;
        let _ = stream.write_all(&vec![b'a'; 20_000]).await;
    });
    assert!(matches!(
        connect(&url, &BoundedDnsResolver::new()).await,
        Err(HubError::Protocol)
    ));
    server.await.unwrap();
}
#[tokio::test]
async fn cold_handshake_has_one_absolute_deadline_despite_trickle() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut input = [0; 4096];
        assert!(stream.read(&mut input).await.unwrap() > 0);
        for byte in b"HTTP/1.1 101 Switching Protocols" {
            if stream.write_all(&[*byte]).await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    });
    let started = Instant::now();
    assert!(matches!(
        connect(&url, &BoundedDnsResolver::new()).await,
        Err(HubError::Timeout)
    ));
    assert!(started.elapsed() >= policy::COLD_DIAL);
    assert!(started.elapsed() < policy::COLD_DIAL + Duration::from_secs(1));
    server.abort();
}

async fn raw_frames(frames: Vec<u8>, hold: Duration) -> Result<Message, ()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
        socket.get_mut().write_all(&frames).await.unwrap();
        tokio::time::sleep(hold).await;
    });
    let result = match connect(&url, &BoundedDnsResolver::new()).await {
        Ok(mut socket) => {
            match tokio::time::timeout(Duration::from_secs(18), async {
                loop {
                    match socket.next().await {
                        Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                        result => break result,
                    }
                }
            })
            .await
            {
                Ok(Some(Ok(message))) => Ok(message),
                Ok(_) => Err(()),
                Err(_) => panic!("frame reader exceeded absolute bound"),
            }
        }
        Err(_) => Err(()),
    };
    server.abort();
    result
}
#[tokio::test]
async fn production_codec_rejects_masked_rsv_utf8_oversized_and_fragment_flood_frames() {
    let cases = vec![
        vec![0x81, 0x81, 0, 0, 0, 0, b'x'], // Server-to-client masking is prohibited.
        vec![0xc1, 1, b'x'],                // Compression/extensions were never negotiated.
        vec![0x81, 1, 0xff],
        vec![0x88, 1, 0], // A CLOSE code has at least two bytes.
        vec![0x81, 127, 0, 0, 0, 0, 0, 0x10, 0, 0], // Reject before allocating a MiB body.
        [vec![0x01, 0], [0x00, 0].repeat(8)].concat(),
    ];
    for (index, frames) in cases.into_iter().enumerate() {
        assert!(
            raw_frames(frames, Duration::from_secs(1)).await.is_err(),
            "case {index}"
        );
    }
}
#[tokio::test]
async fn fragmented_utf8_with_interleaved_ping_keeps_message_boundaries() {
    let frames = vec![0x01, 1, 0xe2, 0x89, 1, b'p', 0x80, 2, 0x82, 0xac];
    // Drain the interleaved control frame and verify the same fragmented
    // message, including the UTF-8 scalar split across data frames.
    assert_eq!(
        raw_frames(frames, Duration::from_secs(1)).await.unwrap(),
        Message::Text("€".into())
    );
}
#[tokio::test]
async fn lone_header_byte_arms_partial_deadline_without_further_socket_activity() {
    let started = Instant::now();
    assert!(raw_frames(vec![0x81], Duration::from_secs(20))
        .await
        .is_err());
    assert!(started.elapsed() >= policy::PARTIAL_MESSAGE);
    assert!(started.elapsed() < policy::PARTIAL_MESSAGE + Duration::from_secs(2));
}
