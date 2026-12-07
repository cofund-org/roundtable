// The calling worker's side of the network bridge: send one request to the
// helper worker and wait, synchronously, for its answer in the shared buffer.
// The same layout as the file bridge: Int32 [0] is the state (0 waiting,
// 1 answered), Int32 [1] is the answer's length; the answer starts at byte 8.
let state = null;

export function roundtableNetInstall(shared, port) {
  state = { flag: new Int32Array(shared, 0, 2), data: new Uint8Array(shared, 8), port };
}

export function roundtableNetCall(request) {
  if (state === null) return new Uint8Array([10]);
  const { flag, data, port } = state;
  Atomics.store(flag, 0, 0);
  // The request is a view into WebAssembly memory; send a copy.
  port.postMessage(request.slice());
  // The previous reply can notify after the next request has started.
  while (Atomics.load(flag, 0) === 0) Atomics.wait(flag, 0, 0);
  return data.slice(0, Atomics.load(flag, 1));
}
