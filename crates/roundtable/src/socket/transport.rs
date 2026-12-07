//! Async framing/TLS boundary. URL policy and bounded DNS remain shared with
//! the strict connector, while no blocking socket work runs in a table pump.

use super::hub::{policy, HubError};
#[cfg(test)]
use crate::clock::Instant;
use crate::elapsed::{Deadline as NativeDeadline, Instant as NativeInstant};
use crate::websocket::{BoundedDnsResolver, RelayConnectTarget, RelayTlsPolicy, WireDeadline};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_tungstenite::{tungstenite::protocol::WebSocketConfig, WebSocketStream};

/// Name lookups for relay hosts, on a bounded pool of OS lookup threads.
pub(crate) type Resolver = BoundedDnsResolver;

pub(crate) trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
pub(crate) type Socket = WebSocketStream<UpgradeBound<Box<dyn Io>>>;

/// Wait timers schedule polls; the original native bound governs every poll and
/// returned result, including a future that becomes ready during system sleep.
pub(crate) async fn within_deadline<T>(
    deadline: NativeDeadline,
    work: impl Future<Output = T>,
) -> Result<T, HubError> {
    within_deadline_checked(|| deadline.remaining(), work).await
}

async fn within_deadline_checked<T>(
    mut remaining: impl FnMut() -> Result<Duration, crate::elapsed::Error>,
    work: impl Future<Output = T>,
) -> Result<T, HubError> {
    let mut work = std::pin::pin!(work);
    let mut wake = Box::pin(tokio::time::sleep(Duration::ZERO));
    std::future::poll_fn(|cx| {
        if remaining().is_err() {
            return Poll::Ready(Err(HubError::Timeout));
        }
        if let Poll::Ready(result) = work.as_mut().poll(cx) {
            return Poll::Ready(remaining().map(|_| result).map_err(|_| HubError::Timeout));
        }
        if wake.as_mut().poll(cx).is_ready() {
            let remaining = match remaining() {
                Ok(left) => left,
                Err(_) => return Poll::Ready(Err(HubError::Timeout)),
            };
            wake.as_mut()
                .reset(tokio::time::Instant::now() + remaining.min(Duration::from_millis(100)));
            let _ = wake.as_mut().poll(cx);
        }
        Poll::Pending
    })
    .await
}

/// Plaintext upgrade bytes are bounded before the HTTP parser allocates a
/// complete response. Prefetched WebSocket bytes remain in the normal stream.
pub(crate) struct UpgradeBound<T> {
    inner: T,
    bytes: usize,
    tail: u32,
    upgraded: bool,
    framing: super::frame_guard::FrameGuard,
    partial_timer: Option<Pin<Box<tokio::time::Sleep>>>,
}
impl<T: AsyncRead + Unpin> AsyncRead for UpgradeBound<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(deadline) = self.framing.deadline() {
            let remaining = match deadline.remaining() {
                Ok(left) => left,
                Err(_) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "partial websocket message",
                    )))
                }
            };
            let timer = self.partial_timer.get_or_insert_with(|| {
                Box::pin(tokio::time::sleep(
                    remaining.min(Duration::from_millis(100)),
                ))
            });
            if timer.as_mut().poll(cx).is_ready() {
                timer
                    .as_mut()
                    .reset(tokio::time::Instant::now() + remaining.min(Duration::from_millis(100)));
                let _ = timer.as_mut().poll(cx);
            }
        } else {
            self.partial_timer = None;
        }
        let remaining = if self.upgraded {
            4096
        } else {
            16_384usize.saturating_sub(self.bytes)
        };
        if remaining == 0 {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "upgrade limit",
            )));
        }
        let mut scratch = [0u8; 4096];
        let limit = remaining.min(scratch.len()).min(output.remaining());
        let mut input = ReadBuf::new(&mut scratch[..limit]);
        match Pin::new(&mut self.inner).poll_read(cx, &mut input) {
            Poll::Ready(Ok(())) => {
                let mut framed_from = if self.upgraded {
                    0
                } else {
                    input.filled().len()
                };
                for (index, byte) in input.filled().iter().enumerate() {
                    if !self.upgraded {
                        self.bytes += 1;
                        self.tail = (self.tail << 8) | u32::from(*byte);
                        self.upgraded = self.tail == 0x0d0a0d0a;
                        if self.upgraded {
                            framed_from = index + 1;
                        }
                    }
                }
                if let Err(error) = self.framing.feed(
                    &input.filled()[framed_from..],
                    match NativeInstant::now() {
                        Ok(now) => now,
                        Err(_) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "native frame clock unavailable",
                            )))
                        }
                    },
                ) {
                    return Poll::Ready(Err(error));
                }
                // Arm the wakeup even if this is the only byte the peer sends.
                if let Some(deadline) = self.framing.deadline() {
                    let left = match deadline.remaining() {
                        Ok(left) => left,
                        Err(_) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "partial websocket message",
                            )))
                        }
                    };
                    let mut timer =
                        Box::pin(tokio::time::sleep(left.min(Duration::from_millis(100))));
                    let _ = timer.as_mut().poll(cx);
                    self.partial_timer = Some(timer);
                } else {
                    self.partial_timer = None;
                }
                output.put_slice(input.filled());
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}
impl<T: AsyncWrite + Unpin> AsyncWrite for UpgradeBound<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, input)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub(crate) async fn connect(url: &str, resolver: &BoundedDnsResolver) -> Result<Socket, HubError> {
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    connect_with_roots(url, resolver, roots).await
}

async fn connect_with_roots(
    url: &str,
    resolver: &BoundedDnsResolver,
    roots: rustls::RootCertStore,
) -> Result<Socket, HubError> {
    let target = RelayConnectTarget::parse(url).map_err(|_| HubError::Configuration)?;
    let deadline = NativeDeadline::after(policy::COLD_DIAL).map_err(|_| HubError::Timeout)?;
    within_deadline(deadline, async {
        let mut lookup = resolver
            .begin_lookup(
                target.host(),
                target.port(),
                WireDeadline::from_bound(deadline),
            )
            .map_err(|_| HubError::Deferred)?;
        let addresses = loop {
            deadline.remaining().map_err(|_| HubError::Timeout)?;
            match lookup.try_complete().map_err(|_| HubError::Io)? {
                Some(addresses) => break addresses,
                None => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        };
        let mut connected = None;
        for address in addresses.as_slice() {
            deadline.remaining().map_err(|_| HubError::Timeout)?;
            if let Ok(stream) = tokio::net::TcpStream::connect(address).await {
                deadline.remaining().map_err(|_| HubError::Timeout)?;
                stream.set_nodelay(true).map_err(|_| HubError::Io)?;
                connected = Some(stream);
                break;
            }
        }
        let stream = connected.ok_or(HubError::Io)?;
        deadline.remaining().map_err(|_| HubError::Timeout)?;
        let io: Box<dyn Io> = if target.tls_policy() == RelayTlsPolicy::WebPkiTls {
            let config = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .map_err(|_| HubError::Configuration)?
            .with_root_certificates(roots)
            .with_no_client_auth();
            let name = rustls::pki_types::ServerName::try_from(target.host().to_owned())
                .map_err(|_| HubError::Configuration)?;
            let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
                .connect_with(name, stream, |connection| {
                    connection.set_buffer_limit(Some(64 * 1024))
                })
                .await
                .map_err(|_| HubError::Io)?;
            deadline.remaining().map_err(|_| HubError::Timeout)?;
            Box::new(tls)
        } else {
            Box::new(stream)
        };
        let io = UpgradeBound {
            inner: io,
            bytes: 0,
            tail: 0,
            upgraded: false,
            framing: Default::default(),
            partial_timer: None,
        };
        let config = WebSocketConfig::default()
            .read_buffer_size(8 * 1024)
            .write_buffer_size(0)
            .max_write_buffer_size(128 * 1024)
            .max_message_size(Some(policy::MESSAGE_BYTES))
            .max_frame_size(Some(policy::MESSAGE_BYTES));
        let (socket, response) = tokio_tungstenite::client_async_with_config(url, io, Some(config))
            .await
            .map_err(|_| HubError::Protocol)?;
        deadline.remaining().map_err(|_| HubError::Timeout)?;
        if response.headers().contains_key("sec-websocket-extensions") {
            return Err(HubError::Protocol);
        }
        Ok(socket)
    })
    .await?
}

#[cfg(test)]
#[path = "transport_tests.rs"]
mod tests;
