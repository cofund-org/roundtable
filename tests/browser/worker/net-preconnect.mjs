import assert from 'node:assert/strict';
import test from 'node:test';
import { roundtableNetServe } from '../../../web/engine/js/helper.js';

const endpoint = 'wss://electrum.example/';
const relay = 'wss://relay.example/';
const OK = 0, REFUSED = 3;

function serve(t, prepareUrl) {
  const connections = [];
  class Socket {
    static OPEN = 1;
    static CLOSING = 2;

    constructor(url) {
      this.url = new URL(url).href;
      this.readyState = 0;
      connections.push(this);
    }

    connect() { this.readyState = 1; this.onopen?.(); }
    close() { this.readyState = 3; this.onclose?.(); }
  }
  const original = globalThis.WebSocket;
  globalThis.WebSocket = Socket;
  t.after(() => { globalThis.WebSocket = original; });
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const shared = new SharedArrayBuffer(64);
  const flag = new Int32Array(shared, 0, 2);
  const reply = new Uint8Array(shared, 8);
  const port = {};
  roundtableNetServe(shared, port, prepareUrl);
  return {
    connections,
    open(url) {
      const bytes = new TextEncoder().encode(url);
      const request = new Uint8Array(9 + bytes.length);
      const header = new DataView(request.buffer);
      request[0] = 1;
      header.setUint32(1, 5000, true);
      header.setUint32(5, bytes.length, true);
      request.set(bytes, 9);
      Atomics.store(flag, 0, 0);
      port.onmessage({ data: request });
    },
    status: () => Atomics.load(flag, 0) ? reply[0] : null,
  };
}

test('an ordinary start connects only on a native open', t => {
  const net = serve(t);
  assert.equal(net.connections.length, 0);
  net.open(endpoint);
  assert.equal(net.status(), null);
  net.connections[0].connect();
  assert.equal(net.status(), OK);
});

for (const alreadyOpen of [false, true]) {
  test('a matching prepared socket is claimed once, already open = ' + alreadyOpen, t => {
    const net = serve(t, endpoint);
    const [prepared] = net.connections;
    if (alreadyOpen) prepared.connect();
    net.open('wss://electrum.example:443');
    if (!alreadyOpen) {
      assert.equal(net.status(), null);
      prepared.connect();
    }
    assert.equal(net.status(), OK);
    assert.equal(net.connections.length, 1);
    t.mock.timers.tick(10000);
    assert.equal(prepared.readyState, 1);
    net.open(endpoint);
    assert.equal(net.connections.length, 2);
    net.connections[1].connect();
    assert.equal(net.status(), OK);
  });
}

test('opening a relay leaves the unclaimed Electrum connection to expire', t => {
  const net = serve(t, endpoint);
  net.open(relay);
  assert.equal(net.connections[1].url, relay);
  net.connections[1].connect();
  assert.equal(net.status(), OK);
  t.mock.timers.tick(10000);
  assert.equal(net.connections[0].readyState, 3);
  net.open(endpoint);
  assert.equal(net.connections.length, 3);
  net.connections[2].connect();
  assert.equal(net.status(), OK);
});

for (const unsolicited of [false, true]) {
  test('a failed preconnection reports refusal once, unsolicited frame = ' + unsolicited, t => {
    const net = serve(t, endpoint);
    const [prepared] = net.connections;
    if (unsolicited) {
      prepared.connect();
      prepared.onmessage({ data: 'unsolicited' });
    } else {
      prepared.close();
    }
    net.open(endpoint);
    assert.equal(net.status(), REFUSED);
    assert.equal(net.connections.length, 1);
    net.open(endpoint);
    assert.equal(net.status(), null);
    net.connections[1].connect();
    assert.equal(net.status(), OK);
  });
}
