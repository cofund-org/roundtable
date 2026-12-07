// The helper worker's side of the file bridge. Runs each request with OPFS's
// asynchronous API, writes the answer into the shared buffer and wakes the
// waiting worker. Only one request is in flight: the caller waits for each.
//
// Format (see src/wire.rs): little-endian integers; strings and byte strings
// are a u32 length then the bytes. Answer: status byte, then the payload.
//
// Removing or replacing a file that is still open behaves as on Unix: the name
// changes at once and the open handles keep the old contents until they close.
// OPFS cannot remove an open file, so the helper moves it into a hidden
// directory and removes it at the last close. A rename over an existing file is
// one OPFS move, which replaces the target in one step.
//
// Finding an entry through OPFS means walking its path with asynchronous
// lookups, which costs far more than the request itself. The helper keeps the
// handles it has found, and the size and time of files it has seen closed,
// and changes or drops them with every create, write, rename and remove it
// performs. That relies on one writer per folder: a member's folder is held by
// its lock, whose open access handle no other tab can take.

const OK = 0, NOT_FOUND = 1, EXISTS = 2, NOT_DIRECTORY = 3, IS_DIRECTORY = 4,
  NOT_EMPTY = 5, BUSY = 6, NO_SPACE = 7, INVALID = 8, IO = 9;

class Failure extends Error { constructor(status) { super(String(status)); this.status = status; } }

function statusOf(error) {
  if (error instanceof Failure) return error.status;
  switch (error && error.name) {
    case 'NotFoundError': return NOT_FOUND;
    case 'TypeMismatchError': return NOT_DIRECTORY;
    case 'InvalidModificationError': return NOT_EMPTY;
    case 'NoModificationAllowedError': return BUSY;
    case 'QuotaExceededError': return NO_SPACE;
    default: return IO;
  }
}

let flag = null, data = null;
const handles = new Map();   // handle -> path
const access = new Map();    // path -> { sync, refs, dirty }
const locks = new Map();     // lock -> path
const locked = new Set();    // paths held by a lock
const ids = new Map();       // path -> identity
const modified = new Map();  // path -> ms of our last write
const unlinked = new Set();  // paths in TRASH that are still open
const dirs = new Map();      // path -> directory handle found before
const files = new Map();     // path -> file handle found before
const closed = new Map();    // path -> { size, lastModified } of a closed file
let nextHandle = 1, nextLock = 1, nextId = 1;
// Open files whose names were removed. Emptied when the helper starts: after a
// kill nothing can still hold them. A file another tab still holds stays until
// that tab's helper removes it; names carry a per-helper prefix so tabs never
// collide there.
const TRASH = '.mdk-unlinked';
const PREFIX = crypto.randomUUID();
let started = null;
async function clearTrash() {
  const root = await navigator.storage.getDirectory();
  let trash;
  try { trash = await root.getDirectoryHandle(TRASH); } catch (error) { if (error.name === 'NotFoundError') return; throw error; }
  for await (const name of trash.keys()) {
    try { await trash.removeEntry(name); } catch (error) { if (error.name !== 'NoModificationAllowedError' && error.name !== 'NotFoundError') throw error; }
  }
}

function parts(path) {
  if (typeof path !== 'string' || !path.startsWith('/')) throw new Failure(INVALID);
  const out = path.split('/').filter((p) => p.length > 0);
  if (out.some((p) => p === '.' || p === '..')) throw new Failure(INVALID);
  return out;
}
// Strictly increasing per entry, so a stamp read before a change always
// differs from one read after it, even within one millisecond.
function touch(path) { modified.set(path, Math.max(Date.now(), (modified.get(path) ?? 0) + 1)); }
function touchParent(path) { const i = path.lastIndexOf('/'); touch(i <= 0 ? '/' : path.slice(0, i)); }
function identity(path) { if (!ids.has(path)) ids.set(path, nextId++); return ids.get(path); }
async function directory(names) {
  const key = '/' + names.join('/');
  const known = dirs.get(key);
  if (known) return known;
  let dir = await navigator.storage.getDirectory();
  let at = '';
  for (const name of names) {
    at += '/' + name;
    dir = dirs.get(at) ?? await dir.getDirectoryHandle(name);
    dirs.set(at, dir);
  }
  return dir;
}
// The cache key of a path: its canonical form.
function canon(path) { return '/' + parts(path).join('/'); }
// Drop what the helper knows about `path` and, for a directory, everything
// below it.
function forget(raw) {
  const path = canon(raw);
  const prefix = path + '/';
  for (const map of [dirs, files, closed]) {
    for (const key of [...map.keys()]) if (key === path || key.startsWith(prefix)) map.delete(key);
  }
}
async function parentAndName(path) {
  const names = parts(path);
  if (names.length === 0) throw new Failure(INVALID);
  return { parent: await directory(names.slice(0, -1)), name: names[names.length - 1] };
}
// The entry at path: { kind: 'file' | 'directory', handle }, or null if missing.
async function lookup(path) {
  const names = parts(path);
  if (names.length === 0) return { kind: 'directory', handle: await navigator.storage.getDirectory() };
  const key = canon(path);
  if (files.has(key)) return { kind: 'file', handle: files.get(key) };
  if (dirs.has(key)) return { kind: 'directory', handle: dirs.get(key) };
  let parent;
  try { parent = await directory(names.slice(0, -1)); } catch (error) { if (statusOf(error) === NOT_FOUND) return null; throw error; }
  const name = names[names.length - 1];
  try {
    const handle = await parent.getFileHandle(name);
    files.set(key, handle);
    return { kind: 'file', handle };
  } catch (error) {
    if (error.name === 'NotFoundError') return null;
    if (error.name !== 'TypeMismatchError') throw error;
  }
  const handle = await parent.getDirectoryHandle(name);
  dirs.set(key, handle);
  return { kind: 'directory', handle };
}
async function retain(path, fileHandle) {
  let entry = access.get(path);
  if (!entry) { entry = { sync: await fileHandle.createSyncAccessHandle(), refs: 0, dirty: false }; access.set(path, entry); }
  entry.refs += 1;
  return entry;
}
async function release(path) {
  const entry = access.get(path);
  if (!entry) return;
  entry.refs -= 1;
  if (entry.refs > 0) return;
  // A file written since its last flush is flushed at its last close. Unix
  // does not do this, but OPFS needs it: without it, writes that a later step
  // relies on did not all survive a killed browser (the signing kill test).
  // A file only read is closed without one.
  const size = entry.sync.getSize();
  if (entry.dirty) entry.sync.flush();
  invalidateRead(entry.sync);
  entry.sync.close(); access.delete(path);
  const known = closed.get(canon(path));
  if (known) known.size = size;
  if (unlinked.delete(path)) {
    await (await directory([TRASH])).removeEntry(path.slice(TRASH.length + 2));
    ids.delete(path); modified.delete(path); forget(path);
  }
}
// Everything the helper keeps by path, moved from one path to another.
function repath(from, to) {
  for (const [handle, path] of handles) if (path === from) handles.set(handle, to);
  for (const [lock, path] of locks) if (path === from) locks.set(lock, to);
  if (locked.delete(from)) locked.add(to);
  if (ids.has(from)) { ids.set(to, ids.get(from)); ids.delete(from); }
  if (modified.has(from)) { modified.set(to, modified.get(from)); modified.delete(from); }
  const size = closed.get(canon(from));
  forget(from); forget(to);
  if (size) closed.set(canon(to), size);
}
function openUnder(directoryPath) {
  const prefix = directoryPath + '/';
  for (const path of access.keys()) if (path.startsWith(prefix)) return true;
  return false;
}
// An open file loses its name: its contents move to a hidden file that its open
// handles keep using. A copy, not a move, so that a rename can then replace the
// name in one step.
async function detach(path) {
  const open = access.get(path);
  const size = open.sync.getSize();
  const bytes = new Uint8Array(size);
  if (open.sync.read(bytes, { at: 0 }) !== size) throw new Failure(IO);
  const root = await navigator.storage.getDirectory();
  const trash = await root.getDirectoryHandle(TRASH, { create: true });
  const name = `${PREFIX}-${identity(path)}`;
  const copy = await (await trash.getFileHandle(name, { create: true })).createSyncAccessHandle();
  try {
    copy.truncate(0);
    if (copy.write(bytes, { at: 0 }) !== size) throw new Failure(IO);
    copy.flush();
  } catch (error) { copy.close(); throw error; }
  invalidateRead(open.sync);
  open.sync.close(); access.delete(path);
  const to = `/${TRASH}/${name}`;
  access.set(to, { sync: copy, refs: open.refs, dirty: false });
  repath(path, to); unlinked.add(to);
}
function syncOf(handle) {
  const path = handles.get(handle);
  if (path === undefined) throw new Failure(INVALID);
  return { path, sync: access.get(path).sync };
}

// Checking SQLite pages and replaying WAL frames both read consecutive ranges.
// Grow one window while the reads stay sequential. OPFS grants the underlying
// sync handle exclusive access, including when several logical handles share it.
const readBuffer = new Uint8Array(64 * 1024);
let lastRead = null;
function invalidateRead(sync) {
  if (lastRead?.sync === sync) lastRead = null;
}
function readFile(path, sync, output, at) {
  if (!/\.(?:db|sqlite3?)(?:-wal)?$/.test(path) || !output.length || output.length > readBuffer.length)
    return sync.read(output, { at });
  const previous = lastRead?.sync === sync ? lastRead : null;
  if (previous && at >= previous.begin && at + output.length <= previous.end) {
    output.set(readBuffer.subarray(at - previous.begin, at - previous.begin + output.length));
    previous.next = at + output.length;
    return output.length;
  }
  lastRead = null;
  if (previous?.next === at) {
    const length = Math.min(readBuffer.length, Math.max(4096, output.length * 2, (previous.end - previous.begin) * 2));
    let count;
    try { count = sync.read(readBuffer.subarray(0, length), { at }); }
    catch { /* A speculative read may fail outside the requested range. */ }
    if (count >= output.length) {
      output.set(readBuffer.subarray(0, output.length));
      lastRead = { sync, begin: at, end: at + count, next: at + output.length };
      return output.length;
    }
  }
  const count = sync.read(output, { at });
  lastRead = { sync, begin: at, end: at, next: at + count };
  return count;
}

class Writer {
  constructor() { this.length = 1; }
  room(n) { if (this.length + n > data.length) throw new Failure(INVALID); }
  u8(v) { this.room(1); data[this.length++] = v; }
  u32(v) { this.room(4); new DataView(data.buffer, data.byteOffset + this.length, 4).setUint32(0, v, true); this.length += 4; }
  u64(v) { this.room(8); new DataView(data.buffer, data.byteOffset + this.length, 8).setBigUint64(0, BigInt(v), true); this.length += 8; }
  bytes(b) { this.u32(b.length); this.room(b.length); data.set(b, this.length); this.length += b.length; }
}
class Reader {
  constructor(bytes) { this.b = bytes; this.at = 0; this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength); }
  u8() { return this.b[this.at++]; }
  u32() { const v = this.view.getUint32(this.at, true); this.at += 4; return v; }
  u64() { const v = Number(this.view.getBigUint64(this.at, true)); this.at += 8; return v; }
  bytes() { const n = this.u32(); const v = this.b.subarray(this.at, this.at + n); this.at += n; return v; }
  str() { return new TextDecoder().decode(this.bytes()); }
}

async function statPayload(out, path, entry) {
  if (entry.kind === 'directory') { out.u8(2); out.u64(0); out.u64(modified.get(path) ?? 0); out.u64(identity(path)); return; }
  const open = access.get(path);
  let size, ms;
  if (open) { size = open.sync.getSize(); ms = modified.get(path) ?? 0; }
  else {
    let known = closed.get(canon(path));
    if (!known) { const file = await entry.handle.getFile(); known = { size: file.size, lastModified: file.lastModified }; closed.set(canon(path), known); }
    size = known.size; ms = modified.get(path) ?? known.lastModified;
  }
  out.u8(1); out.u64(size); out.u64(ms); out.u64(identity(path));
}

async function run(request, out) {
  const r = new Reader(request);
  switch (r.u8()) {
    case 1: { // stat
      const path = r.str(); const entry = await lookup(path);
      if (!entry) throw new Failure(NOT_FOUND);
      await statPayload(out, path, entry); return;
    }
    case 2: { // open
      const path = r.str(); const flags = r.u8();
      const create = (flags & 1) !== 0, createNew = (flags & 2) !== 0, truncate = (flags & 4) !== 0;
      const { parent, name } = await parentAndName(path);
      const existing = await lookup(path);
      if (existing && existing.kind === 'directory') throw new Failure(IS_DIRECTORY);
      if (existing && createNew) throw new Failure(EXISTS);
      if (!existing && !create && !createNew) throw new Failure(NOT_FOUND);
      const fileHandle = existing ? existing.handle : await parent.getFileHandle(name, { create: true });
      files.set(canon(path), fileHandle);
      const entry = await retain(path, fileHandle);
      if (!existing) { touch(path); touchParent(path); }
      if (truncate) { invalidateRead(entry.sync); entry.sync.truncate(0); entry.dirty = true; touch(path); }
      const handle = nextHandle++; handles.set(handle, path); identity(path);
      out.u32(handle); return;
    }
    case 3: { // close
      const handle = r.u32(); const path = handles.get(handle);
      if (path !== undefined) { handles.delete(handle); await release(path); }
      return;
    }
    case 4: { // read
      const { path, sync } = syncOf(r.u32()); const at = r.u64(); const length = r.u32();
      out.room(length);
      const n = readFile(path, sync, data.subarray(out.length, out.length + length), at);
      const window = lastRead;
      if (r.at < request.length && r.u8() === 1 && n === length && window?.sync === sync &&
          at >= window.begin && at + n < window.end) {
        // Forward the bytes already read by readFile to the waiting worker.
        // It can serve the next SQLite page without another worker round trip.
        const end = Math.min(window.end, at + data.length - out.length);
        data.set(readBuffer.subarray(at - window.begin, end - window.begin), out.length);
        window.next = end;
        out.length += end - at;
      } else {
        out.length += n;
      }
      return;
    }
    case 5: { // write
      const { path, sync } = syncOf(r.u32()); const at = r.u64(); const bytes = r.bytes();
      invalidateRead(sync);
      const n = sync.write(bytes, { at }); access.get(path).dirty = true; touch(path);
      out.u32(n); return;
    }
    case 6: { // fstat
      const { path, sync } = syncOf(r.u32());
      out.u8(1); out.u64(sync.getSize()); out.u64(modified.get(path) ?? 0); out.u64(identity(path)); return;
    }
    case 7: { // truncate
      const { path, sync } = syncOf(r.u32());
      invalidateRead(sync); sync.truncate(r.u64()); access.get(path).dirty = true; touch(path); return;
    }
    case 8: { // flush
      const { path, sync } = syncOf(r.u32()); sync.flush(); access.get(path).dirty = false; return;
    }
    case 9: { // mkdir
      const path = r.str(); const { parent, name } = await parentAndName(path);
      if (await lookup(path)) throw new Failure(EXISTS);
      dirs.set(canon(path), await parent.getDirectoryHandle(name, { create: true })); identity(path); touch(path); touchParent(path); return;
    }
    case 10: { // remove
      const path = r.str(); const { parent, name } = await parentAndName(path);
      const entry = await lookup(path);
      if (!entry) throw new Failure(NOT_FOUND);
      if (entry.kind === 'file' && access.has(path)) await detach(path);
      await parent.removeEntry(name); ids.delete(path); modified.delete(path); forget(path); touchParent(path); return;
    }
    case 11: { // rename
      const from = r.str(); const to = r.str(); const noReplace = r.u8() !== 0;
      const source = await lookup(from);
      if (!source) throw new Failure(NOT_FOUND);
      if (from === to) return;
      const target = await lookup(to);
      if (target && noReplace) throw new Failure(EXISTS);
      if (target && target.kind !== source.kind) throw new Failure(target.kind === 'directory' ? IS_DIRECTORY : NOT_DIRECTORY);
      // Paths of open files below a moved directory would go stale.
      if (source.kind === 'directory' && (openUnder(from) || (target && openUnder(to)))) throw new Failure(BUSY);
      const { parent, name } = await parentAndName(to);
      // OPFS replaces an existing file in the move itself. A directory target
      // must be empty, as on Unix, and is removed first.
      if (target && target.kind === 'directory') { await parent.removeEntry(name); forget(to); }
      if (target && target.kind === 'file' && access.has(to)) await detach(to);
      // A moved file cannot keep its access handle; reopen it under the new name.
      const open = access.get(from);
      if (open) {
        if (open.dirty) open.sync.flush();
        invalidateRead(open.sync);
        open.sync.close(); access.delete(from);
      }
      try {
        await source.handle.move(parent, name);
      } catch (error) {
        if (open) access.set(from, { sync: await source.handle.createSyncAccessHandle(), refs: open.refs, dirty: false });
        throw error;
      }
      if (open) access.set(to, { sync: await (await parent.getFileHandle(name)).createSyncAccessHandle(), refs: open.refs, dirty: false });
      if (target) { ids.delete(to); modified.delete(to); forget(to); }
      repath(from, to);
      touchParent(from); touchParent(to);
      return;
    }
    case 12: { // list
      const path = r.str(); const entry = await lookup(path);
      if (!entry) throw new Failure(NOT_FOUND);
      if (entry.kind !== 'directory') throw new Failure(NOT_DIRECTORY);
      const names = [];
      for await (const [name, handle] of entry.handle.entries()) {
        if (parts(path).length === 0 && name === TRASH) continue;
        names.push([name, handle.kind === 'directory' ? 2 : 1]);
      }
      names.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
      out.u32(names.length);
      for (const [name, kind] of names) { out.u8(kind); out.bytes(new TextEncoder().encode(name)); }
      return;
    }
    case 13: { // lock
      const path = r.str();
      if (locked.has(path)) throw new Failure(BUSY);
      const { parent, name } = await parentAndName(path);
      const fileHandle = await parent.getFileHandle(name, { create: true });
      await retain(path, fileHandle);
      locked.add(path); const lock = nextLock++; locks.set(lock, path);
      out.u32(lock); return;
    }
    case 14: { // unlock
      const lock = r.u32(); const path = locks.get(lock);
      if (path !== undefined) { locks.delete(lock); locked.delete(path); await release(path); }
      return;
    }
    case 15: { // available
      const { quota, usage } = await navigator.storage.estimate();
      if (typeof quota !== 'number' || typeof usage !== 'number') throw new Failure(IO);
      out.u64(Math.max(0, quota - usage)); return;
    }
    default: throw new Failure(INVALID);
  }
}

export function roundtableFsServe(shared, port) {
  flag = new Int32Array(shared, 0, 2); data = new Uint8Array(shared, 8);
  port.onmessage = async (message) => {
    const out = new Writer();
    let status = OK;
    try {
      // Best effort: a failed sweep leaves files for the next start.
      started ??= clearTrash().catch(() => {});
      await started;
      await run(new Uint8Array(message.data), out);
    } catch (error) { status = statusOf(error); out.length = 1; }
    data[0] = status;
    Atomics.store(flag, 1, out.length);
    Atomics.store(flag, 0, 1);
    Atomics.notify(flag, 0);
  };
}
