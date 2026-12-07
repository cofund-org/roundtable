// The calling worker's side of the file bridge: send one request to the helper
// worker and wait, synchronously, for its answer in the shared buffer.
//
// Buffer layout: Int32 [0] is the state (0 waiting, 1 answered), Int32 [1] is the
// answer's length; the answer's bytes start at byte 8.
let state = null;
let readWindow = null;
const directories = new Map();
const openStats = new Map();
const decoder = new TextDecoder();

export function roundtableFsInstall(shared, port) {
  readWindow = null;
  directories.clear(); openStats.clear();
  state = { flag: new Int32Array(shared, 0, 2), data: new Uint8Array(shared, 8), port };
}

// Calls and milliseconds per operation since the last roundtableFsStats, for measuring.
const NAMES = [null, 'stat', 'open', 'close', 'read', 'write', 'fstat', 'truncate', 'flush',
  'mkdir', 'remove', 'rename', 'list', 'lock', 'unlock', 'available'];
let totals = new Map();

export function roundtableFsStats() {
  const out = {};
  for (const [op, [calls, ms]] of totals) out[NAMES[op] ?? op] = { calls, ms: Math.round(ms * 1000) / 1000 };
  totals = new Map();
  return JSON.stringify(out);
}

export function roundtableFsCall(request) {
  if (state === null) return new Uint8Array([10]);
  const { flag, data, port } = state;
  const op = request[0];
  // The helper assigns directory IDs and timestamps, changing them on namespace
  // operations. File stats by descriptor are stable while its exclusive access
  // handle is open and no descriptor mutates the file.
  let path, handle;
  if (op === 1 && request.length >= 5) {
    const length = new DataView(request.buffer, request.byteOffset + 1, 4).getUint32(0, true);
    if (length === request.length - 5) {
      path = decoder.decode(request.subarray(5));
      const known = directories.get(path);
      if (known) return known.slice();
    }
  } else if (op === 6 && request.length === 5) {
    handle = new DataView(request.buffer, request.byteOffset + 1, 4).getUint32(0, true);
    const known = openStats.get(handle);
    if (known) return known.slice();
  }
  const inspecting = op === 1 || op === 4 || op === 6 || op === 12 || op === 15;
  if (!inspecting) {
    openStats.clear();
    // An ordinary read-only open, close, write, truncate or flush cannot
    // change a parent directory's stat. Invalidate before any other attempt.
    if (!(op === 2 && request.length >= 6 && (request[request.length - 1] & 3) === 0) &&
        op !== 3 && op !== 5 && op !== 7 && op !== 8) directories.clear();
  }
  // Only the helper can offer a window: it holds the exclusive OPFS access
  // handle and knows which files are SQLite databases and WALs. Drop it before
  // any mutation, including writes through another handle or a failed
  // truncate. A reply is always exactly the ordinary read result for Rust.
  let read;
  if (request[0] === 4 && request.length === 17) {
    const fields = new DataView(request.buffer, request.byteOffset, request.byteLength);
    const handle = fields.getUint32(1, true), at = Number(fields.getBigUint64(5, true)), length = fields.getUint32(13, true);
    if (length > 0 && length <= 65536 && Number.isSafeInteger(at + length)) {
      if (readWindow?.handle === handle && at >= readWindow.at && at + length <= readWindow.at + readWindow.bytes.length) {
        const result = new Uint8Array(1 + length);
        result.set(readWindow.bytes.subarray(at - readWindow.at, at - readWindow.at + length), 1);
        return result;
      }
      read = { handle, at, length };
    }
  }
  if (!inspecting || op === 4) readWindow = null;
  const started = performance.now();
  Atomics.store(flag, 0, 0);
  // The request is a view into WebAssembly memory; send a copy.
  if (read) {
    // An older helper ignores the optional trailing byte and answers exactly
    // the requested range. Older callers never receive an extended reply.
    const withWindow = new Uint8Array(request.length + 1);
    withWindow.set(request);
    withWindow[request.length] = 1;
    port.postMessage(withWindow);
  } else {
    port.postMessage(request.slice());
  }
  // The previous reply can notify after the next request has started.
  while (Atomics.load(flag, 0) === 0) Atomics.wait(flag, 0, 0);
  const answer = data.slice(0, Atomics.load(flag, 1));
  const total = totals.get(request[0]) ?? [0, 0];
  total[0] += 1; total[1] += performance.now() - started;
  totals.set(request[0], total);
  if (answer.length === 26 && answer[0] === 0) {
    // Never memoize a missing path, a closed file's size, or a failed request.
    if (path !== undefined && answer[1] === 2 && directories.size < 128) directories.set(path, answer.slice());
    if (handle !== undefined && answer[1] === 1 && openStats.size < 128) openStats.set(handle, answer.slice());
  }
  if (read && answer[0] === 0 && answer.length > 1 + read.length) {
    readWindow = { handle: read.handle, at: read.at, bytes: answer.subarray(1) };
    return answer.slice(0, 1 + read.length);
  }
  return answer;
}
