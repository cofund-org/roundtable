import assert from 'node:assert/strict';
import test from 'node:test';

import {watchWalletResume} from '../../../web/page/src/wasmJsMain/resources/wallet-lifecycle.js';

function setup(t, owner = true) {
  const page = new EventTarget(), doc = new EventTarget(), records = new Map(), probes = [], gates = [];
  let boots = 0, failures = 0;
  const monitor = watchWalletResume({
    page,
    doc,
    storage: {
      getItem: k => records.get(k),
      setItem: (k, v) => records.set(k, v),
      removeItem: k => records.delete(k)
    },
    probe: id => probes.push(id),
    reopen: () => boots++,
    fail: () => failures++,
    gate: b => gates.push(b),
    owns: () => owner,
    delay: 100
  });
  const show = () => page.dispatchEvent(Object.assign(new Event('pageshow'), {persisted: true}));
  t.after(() => monitor.stopped());
  return {
    probes,
    gates,
    monitor,
    show,
    doc,
    get boots() {
      return boots
    },
    get failures() {
      return failures
    }
  };
}
test('resuming accepts both current worker replies and ignores stale ones', t => {
  const f = setup(t);
  f.show();
  const first = f.probes[0];
  f.show();
  const second = f.probes[1];
  f.monitor.reply('host', first);
  f.monitor.reply('files', second);
  assert.equal(f.gates.at(-1), true);
  f.monitor.reply('host', second);
  assert.equal(f.gates.at(-1), false);
  assert.equal(f.boots, 0);
});
test('hidden document time never counts as a missed reply and recovery is bounded', t => {
  t.mock.timers.enable({apis: ['setTimeout']});
  const f = setup(t);
  f.show();
  f.doc.hidden = true;
  f.doc.dispatchEvent(new Event('visibilitychange'));
  t.mock.timers.tick(1000);
  assert.equal(f.boots, 0);
  f.doc.hidden = false;
  f.doc.dispatchEvent(new Event('visibilitychange'));
  t.mock.timers.tick(101);
  t.mock.timers.tick(101);
  assert.equal(f.boots, 1);
  f.show();
  t.mock.timers.tick(101);
  t.mock.timers.tick(101);
  assert.equal(f.boots, 1);
  assert.equal(f.failures, 1);
});
test('a waiting tab never probes or starts a second wallet', t => {
  const f = setup(t, false);
  f.show();
  assert.deepEqual(f.probes, []);
  assert.equal(f.boots, 0);
});
