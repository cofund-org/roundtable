import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtemp, mkdir, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { brotliDecompressSync } from 'node:zlib';
import test from 'node:test';

test('install verified program bytes, repair a corrupt entry, and fall back on ordinary static hosts', async t => {
  const web = new URL('../../../web/page/', import.meta.url);
  const folder = await realpath(await mkdtemp(path.join(tmpdir(), 'roundtable-programs-')));
  t.after(() => rm(folder, { recursive: true, force: true }));
  await mkdir(path.join(folder, 'pkg'));
  await writeFile(path.join(folder, 'package.json'), '{"type":"module"}');
  const module = path.join(folder, 'wallet-programs.js');
  await writeFile(module, await readFile(new URL('src/wasmJsMain/resources/wallet-programs.js', web)));
  const names = ['roundtable', 'skiko', 'roundtablehost', 'pkg/roundtable_engine'];
  for (const name of names) {
    const rust = name.includes('/');
    await writeFile(path.join(folder, name + (rust ? '_bg.wasm' : '.wasm')), 'program ' + name);
    await writeFile(path.join(folder, name + (rust ? '.js' : '.mjs')), 'export const load = url => fetch(url);');
  }
  execFileSync(process.execPath, [fileURLToPath(new URL('hosting/install-programs.mjs', web)), folder]);

  const installed = new Map(), requests = [];
  let encoded = true, allowCache = true;
  const cache = { match: async url => installed.get(url)?.clone(), put: async (url, response) => {
    installed.set(url, response);
  } };
  t.mock.method(globalThis, 'fetch', async (input, options) => {
    const url = new URL(input);
    requests.push([path.basename(url.pathname), options?.method ?? 'GET', options?.cache]);
    if (options?.cache === 'only-if-cached') return new Response(null, { status: 504 });
    if (options?.method === 'HEAD') return new Response(null, { headers: encoded ?
      { 'Content-Encoding': 'br', 'Content-Type': 'application/wasm' } : {} });
    const bytes = await readFile(url);
    const body = url.pathname.endsWith('.br') ? brotliDecompressSync(bytes) : bytes;
    assert.ok(options.integrity.startsWith('sha256-'));
    return new Response(body, { headers: { 'Content-Type': 'application/wasm' } });
  });
  const previous = Object.getOwnPropertyDescriptor(globalThis, 'caches');
  Object.defineProperty(globalThis, 'caches', { configurable: true, value: {
    open: async () => { if (!allowCache) throw Error('storage denied'); return cache; },
  } });
  t.after(() => previous ? Object.defineProperty(globalThis, 'caches', previous) : delete globalThis.caches);
  const api = await import(pathToFileURL(module));
  const url = name => pathToFileURL(path.join(folder, name + '.wasm')).href;
  const get = async (loader, name) => (await loader.fetchWalletProgram(url(name))).text();
  assert.equal(await api.rendererProgramsAvailable(), false);
  for (const name of ['roundtable', 'skiko']) assert.equal(await get(api, name), 'program ' + name);
  for (let i = 0; i < 50 && installed.size < 2; i++) await new Promise(r => setTimeout(r, 2));
  assert.equal(await api.rendererProgramsAvailable(), true);
  requests.length = 0;
  assert.equal(await get(api, 'roundtable'), 'program roundtable');
  assert.deepEqual(requests, []);
  const key = url('roundtable'), headers = installed.get(key).headers;
  installed.set(key, new Response('x'.repeat('program roundtable'.length), { headers }));
  assert.equal(await get(api, 'roundtable'), 'program roundtable');
  assert.ok(requests.some(([name]) => name.endsWith('.br')));
  installed.set(key, new Response('previous build', { headers: { 'X-Program-Digest': 'older' } }));
  requests.length = 0;
  assert.equal(await api.rendererProgramsAvailable(), false);
  assert.equal(await get(api, 'skiko'), 'program skiko');
  assert.equal(requests.length, 0);
  assert.equal(await get(api, 'roundtable'), 'program roundtable');
  assert.ok(requests.some(([name]) => name.endsWith('.br')));
  encoded = false; allowCache = false; requests.length = 0;
  const restricted = await import(pathToFileURL(module).href + '?restricted');
  assert.equal(await restricted.rendererProgramsAvailable(), false);
  assert.equal(await get(restricted, 'roundtablehost'), 'program roundtablehost');
  assert.equal(requests.at(-1)[0], 'roundtablehost.wasm');
});
