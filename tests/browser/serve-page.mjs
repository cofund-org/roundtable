// The staged browser app, served for a person to try by hand in their own browser.
// Each person gets a local site of their own (its own address, so its own browser storage),
// and a real relay if a helper is given. Nothing is opened or clicked: this only serves.
//   node serve-page.mjs [--port 8611] [--people 2] [--relay-helper <native relay helper>] [--as-hosted] [--dir <folder>]
// With --as-hosted an address is served as it stands, with nothing added: the page then runs
// on its built-in settings (Mutinynet and the public relays), as it does where it is hosted.
// It serves the folder it is in (a staged folder, beside the page's files) or the one named
// with --dir, and prints one address per person.
// An address opened bare is sent on to the same address with the trial's settings: regtest,
// the relay, and `debug` (the page then writes the kind of each action, and how its camera
// scan is doing, to the browser's console; never names, keys, words, addresses or amounts).
import fs from 'node:fs'; import path from 'node:path'; import http from 'node:http'; import readline from 'node:readline';
import { spawn } from 'node:child_process';

const given = (name, otherwise) => { const at = process.argv.indexOf(`--${name}`); return at > 0 ? process.argv[at + 1] : otherwise; };
const dir = path.resolve(given('dir', path.dirname(new URL(import.meta.url).pathname)));
const firstPort = Number(given('port', 8611)), people = Number(given('people', 2)), relayHelper = given('relay-helper', '');
const asHosted = process.argv.includes('--as-hosted');

// The relay: a real one if a helper is given, else an address with nothing behind it (the
// screens open; a table cannot form).
let relay = 'ws://127.0.0.1:9/', helper = null;
if (relayHelper) {
  helper = spawn(relayHelper, [], { stdio: ['pipe', 'pipe', 'inherit'] });
  relay = await new Promise((ok, no) => { readline.createInterface({ input: helper.stdout }).once('line', ok); helper.on('exit', (code) => no(new Error('the relay helper stopped: ' + code))); });
  helper.on('exit', () => { console.log('the relay helper stopped'); process.exit(1); });
}
const settings = 'debug=1&network=regtest&relays=' + encodeURIComponent(relay) + '&formationRelays=' + encodeURIComponent(relay);

const types = { '.html': 'text/html', '.js': 'text/javascript', '.mjs': 'text/javascript', '.wasm': 'application/wasm', '.ttf': 'font/ttf', '.webp': 'image/webp', '.json': 'application/json' };
// The page's workers share memory, which a browser allows only to a page set apart like this.
const apart = { 'cross-origin-opener-policy': 'same-origin', 'cross-origin-embedder-policy': 'require-corp', 'cache-control': 'no-store' };
const servers = [];
for (let person = 0; person < people; person++) {
  const serve = (request, response) => {
    const [pathname, query = ''] = request.url.split('?');
    if (!asHosted && (pathname === '/' || pathname === '/index.html') && !/(^|&)network=/.test(query)) { response.writeHead(302, { location: '/?' + settings, ...apart }); return response.end(); }
    const file = path.resolve(dir, decodeURIComponent(pathname.slice(1)) || 'index.html');
    if (!file.startsWith(dir + path.sep) || !fs.existsSync(file) || !fs.statSync(file).isFile()) { response.writeHead(404, apart); return response.end(); }
    const packed = asHosted && /^\/programs\/[0-9a-f]{64}\.br$/.test(pathname);
    const headers = packed ? { 'content-type': 'application/wasm', 'content-encoding': 'br' } :
      { 'content-type': types[path.extname(file)] || 'application/octet-stream' };
    response.writeHead(200, { ...headers, ...apart });
    response.end(request.method === 'HEAD' ? undefined : fs.readFileSync(file));
  };
  // This computer only, by either of its own addresses (a browser may try `localhost` as either).
  const server = http.createServer(serve), other = http.createServer(serve);
  await new Promise((ok, no) => { server.once('error', no); server.listen(firstPort + person, '127.0.0.1', ok); });
  await new Promise((ok) => { other.once('error', ok); other.listen(firstPort + person, '::1', ok); });
  servers.push(server, other);
  console.log(`person ${person + 1}: http://localhost:${firstPort + person}/`);
}
console.log('relay: ' + relay);
const stop = () => { for (const server of servers) server.close(); if (helper) helper.stdin.end(); process.exit(0); };
process.on('SIGINT', stop); process.on('SIGTERM', stop);
