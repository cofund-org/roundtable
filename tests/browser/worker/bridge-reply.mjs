import assert from 'node:assert/strict';
import test from 'node:test';
import { Worker, isMainThread, parentPort, workerData } from 'node:worker_threads';
import { roundtableFsCall, roundtableFsInstall } from '../../../crates/roundtable/js/bridge.js';
import { roundtableNetCall, roundtableNetInstall } from '../../../web/engine/js/bridge.js';

// A helper publishes its answer and then notifies. The caller can see the
// published answer and start the next request before that notification arrives.
if (isMainThread) {
  for (const [name, install, call] of [
    ['file', roundtableFsInstall, roundtableFsCall],
    ['network', roundtableNetInstall, roundtableNetCall],
  ]) {
    test(`${name} waits for the current reply after a late notification`, async t => {
      const shared = new SharedArrayBuffer(32);
      const order = new Int32Array(new SharedArrayBuffer(8));
      const helper = new Worker(new URL(import.meta.url), { workerData: { shared, order } });
      t.after(() => helper.terminate());
      install(shared, {
        postMessage(request) {
          helper.postMessage(request);
          if (request[0] === 1) {
            // Let the first answer become ready before entering the bridge wait.
            assert.notEqual(Atomics.wait(order, 0, 0, 5000), 'timed-out');
          }
        },
      });
      assert.deepEqual(call(Uint8Array.of(1)), Uint8Array.of(0));
      const second = call(Uint8Array.of(2));
      Atomics.store(order, 1, 1);
      Atomics.notify(order, 1);
      assert.deepEqual(second, Uint8Array.of(0, 4, 0, 0, 0));
    });
  }
} else {
  const { shared, order } = workerData;
  const flag = new Int32Array(shared, 0, 2);
  const data = new Uint8Array(shared, 8);
  parentPort.on('message', request => {
    if (request[0] === 1) {
      data[0] = 0;
      Atomics.store(flag, 1, 1);
      Atomics.store(flag, 0, 1);
      Atomics.store(order, 0, 1);
      Atomics.notify(order, 0);
      return;
    }
    // Deliver the preceding reply's notification to the next request. Wait
    // until the caller has either returned or checked the flag and waited again.
    for (let wake = 0; wake < 2; wake++) {
      while (!Atomics.load(order, 1) && Atomics.notify(flag, 0, 1) === 0) {
        Atomics.wait(order, 1, 0, 1);
      }
    }
    data.set([0, 4, 0, 0, 0]);
    Atomics.store(flag, 1, 5);
    Atomics.store(flag, 0, 1);
    Atomics.notify(flag, 0);
  });
}
