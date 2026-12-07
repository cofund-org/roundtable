import assert from 'node:assert/strict';
import test from 'node:test';
import { roundtableFsInstall, roundtableFsCall } from '../../../crates/roundtable/js/bridge.js';
import { roundtableFsServe } from '../../../crates/roundtable/js/helper.js';

test('consecutive database reads share a window and mutations through either descriptor invalidate it', async t => {
  const bytes = Uint8Array.from({ length: 32 * 1024 }, (_, i) => (i + (i >> 12)) & 255);
  let size = bytes.length, physical = 0, rejectLarge = false;
  const file = { createSyncAccessHandle: () => ({
    read(view, { at }) {
      physical++;
      if (rejectLarge && view.length > 4096) throw new Error('cannot read ahead');
      const data = bytes.subarray(at, Math.min(at + view.length, size));
      view.set(data);
      return data.length;
    },
    write(view, { at }) { bytes.set(view, at); size = Math.max(size, at + view.length); return view.length; },
    truncate(length) { size = length; },
    getSize() { return size; },
    flush() {}, close() {},
  }) };
  const root = {
    getDirectoryHandle() { throw new DOMException('missing', 'NotFoundError'); },
    getFileHandle() { return file; },
  };
  const old = Object.getOwnPropertyDescriptor(navigator, 'storage');
  Object.defineProperty(navigator, 'storage', { configurable: true, value: { getDirectory: async () => root } });
  t.after(() => old ? Object.defineProperty(navigator, 'storage', old) : Reflect.deleteProperty(navigator, 'storage'));

  const shared = new SharedArrayBuffer(64 * 1024), port = {};
  roundtableFsServe(shared, port);
  const flag = new Int32Array(shared, 0, 2), reply = Buffer.from(shared, 8);
  const u32 = n => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b; };
  const u64 = n => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b; };
  async function call(op, ...parts) {
    await port.onmessage({ data: Buffer.concat([Buffer.from([op]), ...parts]) });
    assert.equal(reply[0], 0);
    return Buffer.from(reply.subarray(1, Atomics.load(flag, 1)));
  }
  const name = Buffer.from('/member.db');
  const open = async flags => (await call(2, u32(name.length), name, Buffer.from([flags]))).readUInt32LE();
  const read = (h, start) => call(4, u32(h), u64(start), u32(4096));

  const a = await open(0), b = await open(0);
  for (const start of [0, 4096, 8192]) {
    assert.deepEqual(await read(a, start), Buffer.from(bytes.subarray(start, start + 4096)));
  }
  assert.equal(physical, 2);
  await read(a, 0);
  const prefetched = await call(4, u32(a), u64(4096), u32(4096), Buffer.of(1));
  assert.ok(prefetched.length > 4096);
  assert.deepEqual(prefetched, Buffer.from(bytes.subarray(4096, 4096 + prefetched.length)));
  await call(5, u32(b), u64(8192), u32(1), Buffer.from([123]));
  assert.equal((await read(a, 8192))[0], 123);
  await read(a, 0);
  await read(a, 4096);
  await call(7, u32(b), u64(8200));
  assert.equal((await read(a, 8192)).length, 8);
  await read(a, 0);
  rejectLarge = true;
  assert.equal((await read(a, 4096)).length, 4096);
  const c = await open(4); // truncate on open
  assert.equal((await read(a, 4096)).length, 0);
  for (const handle of [a, b, c]) await call(3, u32(handle));
});

test('caller uses only complete cached reads on the original handle and drops them before mutations', () => {
  const shared = new SharedArrayBuffer(128);
  const flag = new Int32Array(shared, 0, 2), data = new Uint8Array(shared, 8);
  let calls = 0, reply;
  const port = { postMessage(request) {
    calls++;
    if (request[0] === 4) assert.equal(request[17], 1);
    data.set(reply);
    Atomics.store(flag, 1, reply.length);
    Atomics.store(flag, 0, 1);
  } };
  const read = (handle, offset, length) => {
    const request = Buffer.alloc(17);
    request[0] = 4;
    request.writeUInt32LE(handle, 1);
    request.writeBigUInt64LE(BigInt(offset), 5);
    request.writeUInt32LE(length, 13);
    return [...roundtableFsCall(request)];
  };
  roundtableFsInstall(shared, port);
  reply = [0, 10, 11, 12, 13];
  assert.deepEqual(read(1, 0, 2), [0, 10, 11]);
  assert.deepEqual(read(1, 2, 2), [0, 12, 13]);
  assert.equal(calls, 1);
  reply = [0, 20]; // A short read or an older helper supplies no additional bytes.
  assert.deepEqual(read(2, 2, 2), [0, 20]);
  assert.equal(calls, 2);
  for (const op of [2, 3, 5, 7, 10, 11]) {
    reply = [0, 1, 2, 3, 4];
    assert.deepEqual(read(1, 100, 2), [0, 1, 2]);
    reply = [9]; // Even failure can follow a partial filesystem effect.
    roundtableFsCall(Uint8Array.of(op));
    reply = [0, 77];
    assert.deepEqual(read(1, 102, 2), [0, 77]);
  }
  reply = [0, 1, 2, 3, 4];
  read(1, 0, 1);
  roundtableFsInstall(shared, port);
  reply = [8];
  assert.deepEqual(read(1, 1, 1), [8]);
});

test('caller reuses only directory and open-handle metadata and observes attempted mutations', () => {
  const shared = new SharedArrayBuffer(128), flag = new Int32Array(shared, 0, 2);
  const data = new Uint8Array(shared, 8);
  let calls = 0, kind = 2, revision = 1;
  roundtableFsInstall(shared, { postMessage(request) {
    calls++;
    data.fill(0); data[1] = kind; data[2] = revision;
    Atomics.store(flag, 1, 26); Atomics.store(flag, 0, 1);
  } });
  const directory = Uint8Array.of(1, 2, 0, 0, 0, 47, 100);
  const handle = Uint8Array.of(6, 1, 0, 0, 0);
  const stat = request => roundtableFsCall(request)[2];
  assert.equal(stat(directory), 1);
  assert.equal(stat(directory), 1);
  assert.equal(calls, 1);
  // Read-only open and close keep directory identity. Creation invalidates it.
  stat(Uint8Array.of(2, 1, 0, 0, 0, 47, 0));
  stat(Uint8Array.of(3));
  assert.equal(stat(directory), 1);
  assert.equal(calls, 3);
  revision++; stat(Uint8Array.of(2, 1, 0, 0, 0, 47, 1));
  assert.equal(stat(directory), 2);
  kind = 1;
  assert.equal(stat(handle), 2);
  const observed = calls;
  assert.equal(stat(handle), 2);
  assert.equal(calls, observed);
  revision++; stat(Uint8Array.of(5));
  assert.equal(stat(handle), 3);
  revision++; stat(Uint8Array.of(11));
  // The same name now resolves to a file, whose path stats must stay live.
  assert.equal(stat(directory), 4);
  revision++;
  assert.equal(stat(directory), 5);
});
