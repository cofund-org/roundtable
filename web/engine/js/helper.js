// The helper worker's side of the network bridge. It owns the WebSockets,
// queues what arrives, and answers each request through the shared buffer.
// Only one request is in flight: the calling worker waits for each.
//
// Format (see src/lib.rs): little-endian integers; strings are a u32 length
// then UTF-8 bytes. Answer: status byte, then the payload.

const OP_OPEN = 1, OP_SEND = 2, OP_RECV = 3, OP_CLOSE = 4;
const OK = 0, TIMEOUT = 1, CLOSED = 2, REFUSED = 3, TOO_LARGE = 4, INVALID = 5;
const LAST_PART = 1;
// Bytes queued per socket before it is closed: the Electrum client's own
// limit on one operation's input, so nothing it would accept is refused here.
const QUEUE_LIMIT = 32 * 1024 * 1024;

let flag = null, data = null;
const sockets = new Map();   // id -> { ws, queue: [Uint8Array], offset, queued, closed, waiter }
let nextId = 1;
let prepared = null;
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });

function answer(status, payload) {
  data[0] = status;
  let length = 1;
  if (payload) { data.set(payload, 1); length += payload.length; }
  Atomics.store(flag, 1, length);
  Atomics.store(flag, 0, 1);
  Atomics.notify(flag, 0);
}

function u32(value) { const out = new Uint8Array(4); new DataView(out.buffer).setUint32(0, value, true); return out; }

// Wake a pending receive, if any, now that the socket has news.
function wake(socket) {
  const waiter = socket.waiter;
  if (waiter) { socket.waiter = null; clearTimeout(waiter.timer); waiter.ready(); }
}

// Overlap the handshake with a cold proposal restore. Native still sends every
// Electrum request and checks every reply after claiming this connection.
function prepareSocket(url) {
  if (!url) return;
  let ws;
  try { ws = new WebSocket(url); } catch { return; }
  const timer = setTimeout(() => { prepared = null; ws.close(); }, 10_000);
  prepared = { ws, timer };
  // A frame received before native sends its first request cannot belong to it.
  ws.onmessage = () => ws.close();
}

function open(url, timeout) {
  let ws;
  try {
    if (prepared && prepared.ws.url === new URL(url).href) {
      ws = prepared.ws;
      clearTimeout(prepared.timer);
      prepared = null;
      if (ws.readyState >= WebSocket.CLOSING) { answer(REFUSED); return; }
    } else ws = new WebSocket(url);
  } catch { answer(REFUSED); return; }
  const id = nextId++;
  const socket = { ws, queue: [], offset: 0, queued: 0, closed: false, waiter: null };
  let settled = false;
  const timer = setTimeout(() => {
    if (settled) return;
    settled = true; socket.closed = true; ws.close(); answer(TIMEOUT);
  }, timeout);
  ws.onopen = () => {
    if (settled) return;
    settled = true; clearTimeout(timer); sockets.set(id, socket); answer(OK, u32(id));
  };
  ws.onclose = () => {
    socket.closed = true; wake(socket);
    if (!settled) { settled = true; clearTimeout(timer); answer(REFUSED); }
  };
  ws.onerror = () => {};
  ws.onmessage = (event) => {
    if (socket.closed) return;
    if (typeof event.data !== 'string') { socket.closed = true; socket.invalid = true; ws.close(); wake(socket); return; }
    const bytes = encoder.encode(event.data);
    socket.queued += bytes.length;
    if (socket.queued > QUEUE_LIMIT) { socket.closed = true; socket.overflow = true; ws.close(); wake(socket); return; }
    socket.queue.push(bytes);
    wake(socket);
  };
  if (ws.readyState === WebSocket.OPEN) ws.onopen();
}

// The next part of the head message, as large as the shared buffer allows.
function part(socket) {
  const head = socket.queue[0];
  const room = data.length - 2;
  const end = Math.min(head.length, socket.offset + room);
  const out = new Uint8Array(1 + end - socket.offset);
  out[0] = end === head.length ? LAST_PART : 0;
  out.set(head.subarray(socket.offset, end), 1);
  if (end === head.length) { socket.queue.shift(); socket.offset = 0; socket.queued -= head.length; } else socket.offset = end;
  return out;
}

function recv(id, timeout) {
  const socket = sockets.get(id);
  if (!socket) { answer(INVALID); return; }
  const ready = () => {
    if (socket.queue.length > 0) answer(OK, part(socket));
    else if (socket.overflow) answer(TOO_LARGE);
    else if (socket.invalid) answer(INVALID);
    else answer(CLOSED);
  };
  if (socket.queue.length > 0 || socket.closed) { ready(); return; }
  socket.waiter = { ready, timer: setTimeout(() => { socket.waiter = null; answer(TIMEOUT); }, timeout) };
}

function send(id, text) {
  const socket = sockets.get(id);
  if (!socket) { answer(INVALID); return; }
  if (socket.closed || socket.ws.readyState !== WebSocket.OPEN) { answer(CLOSED); return; }
  socket.ws.send(text);
  answer(OK);
}

function close(id) {
  const socket = sockets.get(id);
  if (socket) { sockets.delete(id); socket.closed = true; socket.queue = []; socket.ws.close(); wake(socket); }
  answer(OK);
}

export function roundtableNetServe(shared, port, prepareUrl) {
  flag = new Int32Array(shared, 0, 2); data = new Uint8Array(shared, 8);
  prepareSocket(prepareUrl);
  port.onmessage = (message) => {
    const request = new Uint8Array(message.data);
    const view = new DataView(request.buffer, request.byteOffset, request.byteLength);
    try {
      switch (request[0]) {
        case OP_OPEN: {
          const timeout = view.getUint32(1, true), length = view.getUint32(5, true);
          open(decoder.decode(request.subarray(9, 9 + length)), timeout); return;
        }
        case OP_SEND: {
          const id = view.getUint32(1, true), length = view.getUint32(5, true);
          send(id, decoder.decode(request.subarray(9, 9 + length))); return;
        }
        case OP_RECV: recv(view.getUint32(1, true), view.getUint32(5, true)); return;
        case OP_CLOSE: close(view.getUint32(1, true)); return;
        default: answer(INVALID);
      }
    } catch { answer(INVALID); }
  };
}
