import assert from 'node:assert/strict';
import test from 'node:test';

const port = '../../../web/page/src/wasmJsMain/resources/host-port.js';

for (const prepared of [true, false]) {
  test(`compile alongside the page, preparation succeeds = ${prepared}`, async t => {
    const workers = [];
    class Worker {
      constructor(url) { this.url = url; this.messages = []; workers.push(this); }
      postMessage(data) { this.messages.push(data); }
      terminate() { this.closed = true; }
    }
    let held = true;
    const locks = {
      query: async () => ({ held: held ? [{ name: 'roundtable-wallet' }] : [] }),
      request: async (_name, _options, acquired) => acquired({ name: 'roundtable-wallet' }),
    };
    const globals = { Worker, navigator: { locks }, location: { search: '' }, document: Object.assign(new EventTarget(), { hidden: false }), crossOriginIsolated: true };
    for (const [name, value] of Object.entries(globals)) {
      const old = Object.getOwnPropertyDescriptor(globalThis, name);
      Object.defineProperty(globalThis, name, { configurable: true, value });
      t.after(() => old ? Object.defineProperty(globalThis, name, old) : Reflect.deleteProperty(globalThis, name));
    }
    const { prepareVisibleWallet, startHost } = await import(`${port}?case=${prepared}`);
    await prepareVisibleWallet();
    assert.equal(workers.length, 0);
    held = false;
    await prepareVisibleWallet();
    const [warm] = workers;
    assert.deepEqual(warm.messages, [{ prepareHost: true }]);
    const send = startHost({}, assert.fail, assert.fail, assert.fail);
    send('queued action');
    assert.deepEqual(warm.messages, [{ prepareHost: true }]);
    warm.onmessage({ data: prepared ? { prepared: true } : { preparationFailed: true } });
    await new Promise(resolve => setImmediate(resolve));
    const hosts = workers.filter(w => w.url === 'app-worker.js');
    assert.equal(hosts.length, prepared ? 1 : 2);
    assert.equal(!!warm.closed, !prepared);
    assert.equal(workers.filter(w => w.url === 'helper-worker.js').length, 1);
    const messages = hosts.at(-1).messages;
    assert.ok(messages.at(-2).fsPort instanceof MessagePort);
    assert.equal(messages.at(-1), 'queued action');
  });
}
