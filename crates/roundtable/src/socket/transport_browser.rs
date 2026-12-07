//! The browser's relay connection: the browser's own WebSocket, which does its
//! own name lookup, TLS and framing.
//!
//! The rules are the native connector's: the same URL rule (`ws://` only to a
//! numeric loopback address, otherwise `wss://`), the same dial time limit and
//! the same largest message.
//!
//! - **Extensions.** The native connector offers none and refuses any. A
//!   browser always offers compression and may get it. The shared rule is to
//!   accept only what this client offered
//!   (`docs/roundtable/WEB_PARITY_NATIVE_PLAN_2026-09-25.md`, step 7).
//! - **Keepalive.** Browser code cannot send or see WebSocket pings, so the
//!   browser build uses the hub's application probe.
//! - **Incoming backlog.** A browser WebSocket cannot be paused. Messages the
//!   hub has not taken yet are capped; a relay that floods past the cap loses
//!   the connection, as one that overruns the native limits does.
//!
//! A browser WebSocket cannot leave its thread, and the hub's futures must be
//! `Send` for tokio natively. So the WebSocket and its handlers stay in a table
//! this worker owns, and a `Socket` holds only its number and the state the
//! handlers fill.

use super::hub::{policy, rt, HubError};
use crate::elapsed::Deadline as NativeDeadline;
use crate::websocket::RelayConnectTarget;
use futures_util::{Sink, Stream};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, VecDeque};
use std::future::{poll_fn, Future};
use std::pin::{pin, Pin};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;
use tungstenite::Message;
use wasm_bindgen::prelude::*;
use web_sys::{BinaryType, CloseEvent, MessageEvent, WebSocket};

/// Received bytes the hub has not taken yet, at most.
const BACKLOG_BYTES: usize = 16 * policy::CONNECTION_BYTES;
/// How often a flush looks again while the browser still holds unsent bytes.
const DRAIN_POLL: Duration = Duration::from_millis(5);

#[derive(Default)]
struct State {
    open: bool,
    /// The browser reported an error, the relay overran a limit, or the
    /// connection closed uncleanly.
    failed: bool,
    /// The connection has closed; nothing more will arrive.
    closed: bool,
    /// The clean close has been passed to the hub.
    reported: bool,
    incoming: VecDeque<Message>,
    backlog: usize,
    reader: Option<Waker>,
    opener: Option<Waker>,
}

impl State {
    fn wake(&mut self) {
        for waker in [self.reader.take(), self.opener.take()]
            .into_iter()
            .flatten()
        {
            waker.wake();
        }
    }
}

struct Live {
    socket: WebSocket,
    _open: Closure<dyn FnMut()>,
    _message: Closure<dyn FnMut(MessageEvent)>,
    _error: Closure<dyn FnMut()>,
    _close: Closure<dyn FnMut(CloseEvent)>,
}

thread_local! {
    static SOCKETS: RefCell<BTreeMap<u64, Live>> = const { RefCell::new(BTreeMap::new()) };
    static NEXT_SOCKET: Cell<u64> = const { Cell::new(0) };
}

fn with_socket<T>(id: u64, use_socket: impl FnOnce(&WebSocket) -> T) -> Option<T> {
    SOCKETS.with(|sockets| {
        sockets
            .borrow()
            .get(&id)
            .map(|live| use_socket(&live.socket))
    })
}

fn lock(state: &Mutex<State>) -> std::sync::MutexGuard<'_, State> {
    state.lock().unwrap_or_else(|p| p.into_inner())
}

fn failure(reason: &'static str) -> tungstenite::Error {
    tungstenite::Error::Io(std::io::Error::other(reason))
}

/// A relay connection.
pub(crate) struct Socket {
    id: u64,
    state: Arc<Mutex<State>>,
    drain: Option<rt::Sleep>,
}

impl Socket {
    fn open(url: &str) -> Result<Self, HubError> {
        let socket = WebSocket::new(url).map_err(|_| HubError::Configuration)?;
        socket.set_binary_type(BinaryType::Arraybuffer);
        let state = Arc::new(Mutex::new(State::default()));
        let opened = state.clone();
        let open = Closure::<dyn FnMut()>::new(move || {
            let mut state = lock(&opened);
            state.open = true;
            state.wake();
        });
        let received = state.clone();
        let message = Closure::<dyn FnMut(MessageEvent)>::new(move |event: MessageEvent| {
            let mut state = lock(&received);
            if state.closed || state.failed {
                return;
            }
            let data = event.data();
            let message = if let Some(text) = data.as_string() {
                Message::text(text)
            } else if data.is_instance_of::<js_sys::ArrayBuffer>() {
                Message::binary(js_sys::Uint8Array::new(&data).to_vec())
            } else {
                state.failed = true;
                state.wake();
                return;
            };
            let length = message.len();
            if length > policy::MESSAGE_BYTES || state.backlog + length > BACKLOG_BYTES {
                state.failed = true;
                state.wake();
                return;
            }
            state.backlog += length;
            state.incoming.push_back(message);
            state.wake();
        });
        let errored = state.clone();
        let error = Closure::<dyn FnMut()>::new(move || {
            let mut state = lock(&errored);
            state.failed = true;
            state.wake();
        });
        let ended = state.clone();
        let close = Closure::<dyn FnMut(CloseEvent)>::new(move |event: CloseEvent| {
            let mut state = lock(&ended);
            state.closed = true;
            state.failed |= !event.was_clean();
            state.wake();
        });
        socket.set_onopen(Some(open.as_ref().unchecked_ref()));
        socket.set_onmessage(Some(message.as_ref().unchecked_ref()));
        socket.set_onerror(Some(error.as_ref().unchecked_ref()));
        socket.set_onclose(Some(close.as_ref().unchecked_ref()));
        let id = NEXT_SOCKET.with(|next| {
            let id = next.get();
            next.set(id + 1);
            id
        });
        SOCKETS.with(|sockets| {
            sockets.borrow_mut().insert(
                id,
                Live {
                    socket,
                    _open: open,
                    _message: message,
                    _error: error,
                    _close: close,
                },
            )
        });
        Ok(Self {
            id,
            state,
            drain: None,
        })
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        if let Some(live) = SOCKETS.with(|sockets| sockets.borrow_mut().remove(&self.id)) {
            // Detach the handlers before their closures are freed.
            live.socket.set_onopen(None);
            live.socket.set_onmessage(None);
            live.socket.set_onerror(None);
            live.socket.set_onclose(None);
            let _ = live.socket.close();
        }
    }
}

impl Stream for Socket {
    type Item = Result<Message, tungstenite::Error>;
    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let mut state = lock(&self.state);
        if let Some(message) = state.incoming.pop_front() {
            state.backlog -= message.len();
            return Poll::Ready(Some(Ok(message)));
        }
        if state.failed {
            if state.reported {
                return Poll::Ready(None);
            }
            state.reported = true;
            return Poll::Ready(Some(Err(failure("relay connection failed"))));
        }
        if state.closed {
            if state.reported {
                return Poll::Ready(None);
            }
            state.reported = true;
            return Poll::Ready(Some(Ok(Message::Close(None))));
        }
        state.reader = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl Sink<Message> for Socket {
    type Error = tungstenite::Error;

    fn poll_ready(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        let state = lock(&self.state);
        if state.failed || state.closed {
            return Poll::Ready(Err(tungstenite::Error::AlreadyClosed));
        }
        Poll::Ready(Ok(()))
    }

    fn start_send(self: Pin<&mut Self>, message: Message) -> Result<(), Self::Error> {
        let sent = with_socket(self.id, |socket| match &message {
            Message::Text(text) => socket.send_with_str(text.as_str()).map_err(|_| ()),
            Message::Binary(bytes) => socket.send_with_u8_array(bytes).map_err(|_| ()),
            Message::Close(_) => socket.close_with_code(1000).map_err(|_| ()),
            // Browser code can neither send nor see control frames.
            Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => Err(()),
        });
        match sent {
            Some(Ok(())) => Ok(()),
            Some(Err(())) => Err(failure("relay send refused")),
            None => Err(tungstenite::Error::AlreadyClosed),
        }
    }

    /// Done once the browser has handed every queued byte to the network.
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        loop {
            {
                let state = lock(&self.state);
                if state.failed {
                    return Poll::Ready(Err(failure("relay connection failed")));
                }
            }
            match with_socket(self.id, WebSocket::buffered_amount) {
                None => return Poll::Ready(Err(tungstenite::Error::AlreadyClosed)),
                Some(0) => {
                    self.drain = None;
                    return Poll::Ready(Ok(()));
                }
                Some(_) => {}
            }
            let timer = self.drain.get_or_insert_with(|| rt::sleep(DRAIN_POLL));
            if Pin::new(timer).poll(cx).is_pending() {
                return Poll::Pending;
            }
            self.drain = None;
        }
    }

    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        with_socket(self.id, |socket| socket.close_with_code(1000));
        Poll::Ready(Ok(()))
    }
}

/// Run `work`, checking the original bound on every wakeup and on its result,
/// as the native version does.
pub(crate) async fn within_deadline<T>(
    deadline: NativeDeadline,
    work: impl Future<Output = T>,
) -> Result<T, HubError> {
    let mut work = pin!(work);
    let mut wake: Option<rt::Sleep> = None;
    poll_fn(|cx| loop {
        let Ok(left) = deadline.remaining() else {
            return Poll::Ready(Err(HubError::Timeout));
        };
        if let Poll::Ready(result) = work.as_mut().poll(cx) {
            return Poll::Ready(
                deadline
                    .remaining()
                    .map(|_| result)
                    .map_err(|_| HubError::Timeout),
            );
        }
        let timer = wake.get_or_insert_with(|| rt::sleep(left.min(Duration::from_millis(100))));
        if Pin::new(timer).poll(cx).is_pending() {
            return Poll::Pending;
        }
        wake = None;
    })
    .await
}

/// The browser looks relay names up itself, so its resolver holds nothing.
#[derive(Clone, Default)]
pub(crate) struct Resolver;

impl Resolver {
    pub(crate) fn new() -> Self {
        Self
    }

    /// Nothing to join: the browser has no lookup threads.
    pub(crate) fn join_retirement(self) {}
}

/// Open a relay connection under the native URL rule and dial time limit.
pub(crate) async fn connect(url: &str, _: &Resolver) -> Result<Socket, HubError> {
    RelayConnectTarget::parse(url).map_err(|_| HubError::Configuration)?;
    let deadline = NativeDeadline::after(policy::COLD_DIAL).map_err(|_| HubError::Timeout)?;
    let socket = Socket::open(url)?;
    within_deadline(
        deadline,
        poll_fn(|cx| {
            let mut state = lock(&socket.state);
            if state.failed || state.closed {
                return Poll::Ready(Err(HubError::Io));
            }
            if state.open {
                return Poll::Ready(Ok(()));
            }
            state.opener = Some(cx.waker().clone());
            Poll::Pending
        }),
    )
    .await??;
    Ok(socket)
}
