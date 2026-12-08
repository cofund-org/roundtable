import assert from 'node:assert/strict';
import test from 'node:test';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { pinText, walletBuild, walletFiles, walletPin } from '../scripts/pin-wallet.mjs';

const page = (build) => `<!doctype html><meta name="roundtable-build" content="${build}"><title>RoundTable</title>`;

/** A folder like the one scripts/build-web makes, with the given files. */
function wallet(t, files) {
  const folder = mkdtempSync(join(tmpdir(), 'roundtable-pin-'));
  t.after(() => rmSync(folder, { recursive: true, force: true }));
  for (const [path, content] of Object.entries(files)) {
    mkdirSync(dirname(join(folder, path)), { recursive: true });
    writeFileSync(join(folder, path), content);
  }
  return folder;
}

const sha256 = (content) => createHash('sha256').update(content).digest('hex');

test('a pin names the build, where it is published and every file the site serves', (t) => {
  const folder = wallet(t, {
    'index.html': page('0123456789abcdef'),
    'roundtable.wasm': 'ui',
    'programs/aa.br': 'program',
    'fonts/inter_variable.ttf': 'font',
    'app-worker.js': 'worker',
    // The host's settings for the wallet's own address, and what a deploy tool leaves behind.
    'vercel.json': '{}',
    '.vercel/project.json': '{"projectId":"prj_secret"}',
  });
  const pin = walletPin(folder, 'https://roundtable-wallet-0123456789abcdef-abc123-team.vercel.app');
  assert.equal(pin.build, '0123456789abcdef');
  assert.equal(pin.deployment, 'https://roundtable-wallet-0123456789abcdef-abc123-team.vercel.app');
  assert.equal(pin.publicBaseUrl, 'https://roundtable-wallet-0123456789abcdef.vercel.app/');
  assert.deepEqual(Object.keys(pin.files), ['app-worker.js', 'fonts/inter_variable.ttf', 'index.html', 'programs/aa.br', 'roundtable.wasm']);
  assert.equal(pin.files['programs/aa.br'], sha256('program'));
  assert.equal(pin.files['index.html'], sha256(page('0123456789abcdef')));
  assert.ok(!pinText(pin).includes('prj_secret'));
  assert.deepEqual(Object.keys(pin), ['build', 'deployment', 'publicBaseUrl', 'files']);
  assert.ok(pinText(pin).endsWith('}\n'));
});

test('the committed pin is in the form the script writes, so a new one changes only what differs', () => {
  const committed = readFileSync(new URL('../wallet-release.json', import.meta.url), 'utf8');
  const pin = JSON.parse(committed);
  assert.equal(pinText(pin), committed);
  assert.deepEqual(Object.keys(pin.files), Object.keys(pin.files).toSorted((a, b) => (a < b ? -1 : a > b ? 1 : 0)));
  assert.match(pin.build, /^[0-9a-f]{16}$/);
  assert.ok(pin.publicBaseUrl.startsWith('https://') && pin.publicBaseUrl.endsWith('/'));
  assert.match(pin.files['index.html'], /^[0-9a-f]{64}$/);
});

test('a pin made by CI says which commit the wallet was built from', (t) => {
  const folder = wallet(t, { 'index.html': page('0123456789abcdef') });
  const commit = 'b062b37'.padEnd(40, '0');
  const pin = walletPin(folder, 'https://wallet.example', undefined, commit);
  assert.equal(pin.source, commit);
  assert.deepEqual(Object.keys(pin), ['build', 'source', 'deployment', 'publicBaseUrl', 'files']);
  // A pin made by hand has no source, and CI then publishes rather than trust it.
  assert.ok(!('source' in walletPin(folder, 'https://wallet.example')));
  for (const bad of ['main', 'b062b37', '', commit.toUpperCase().replace(/0/g, 'A')]) {
    assert.throws(() => walletPin(folder, 'https://wallet.example', undefined, bad), /full commit identifier/, bad);
  }
});

test('a folder that is not a release build is not pinned', (t) => {
  // A development build's page says so in place of a build identifier.
  assert.throws(() => walletBuild(wallet(t, { 'index.html': page('development') })), /not a release build/);
  assert.throws(() => walletBuild(wallet(t, { 'index.html': '<title>RoundTable</title>' })), /not a release build/);
  assert.throws(() => walletFiles(wallet(t, { 'vercel.json': '{}' })), /no wallet files/);
});

test('only a plain https address is written into a pin', (t) => {
  const folder = wallet(t, { 'index.html': page('0123456789abcdef') });
  for (const bad of ['http://wallet.example', 'https://user:secret@wallet.example', 'https://wallet.example/?token=1', 'wallet.example']) {
    assert.throws(() => walletPin(folder, bad), /deployment URL/, bad);
  }
  // The packager resolves each file against the base, so a base that is not a folder would drop its last part.
  assert.throws(() => walletPin(folder, 'https://wallet.example', 'https://files.example/wallet'), /must end in a slash/);
  assert.equal(walletPin(folder, 'https://wallet.example/', 'https://files.example/wallet/').publicBaseUrl, 'https://files.example/wallet/');
  assert.equal(walletPin(folder, 'https://wallet.example/').deployment, 'https://wallet.example');
});
