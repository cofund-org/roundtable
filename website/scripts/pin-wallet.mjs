// Write the pin for a wallet build: which build the site serves, where its files are published,
// and the hash of each file.
//
//   node scripts/pin-wallet.mjs <wallet folder> <deployment URL> [public base URL] [--source=<commit>]
//
// The wallet folder is what scripts/build-web makes. The deployment URL is the address the host
// gave that upload. The public base URL is where the packager downloads the files from; left
// out, it is the build's own address, https://roundtable-wallet-<build>.vercel.app/. The source
// is the commit the wallet was built from, which CI records so that it can tell whether a later
// commit changed the wallet (scripts/wallet-changed-since).
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

/** The build a wallet folder holds, as scripts/build-web wrote it into the page. */
export function walletBuild(folder) {
  const page = readFileSync(join(folder, 'index.html'), 'utf8');
  const build = /<meta name="roundtable-build" content="([^"]*)"/.exec(page)?.[1];
  if (!/^[0-9a-f]{16}$/.test(build ?? '')) {
    throw new Error(`${folder} is not a release build of the wallet (its build is ${JSON.stringify(build ?? null)}). Make one with scripts/build-web.`);
  }
  return build;
}

/**
 * The files the site serves under /wallet/, with the SHA-256 of each. The host's own settings
 * (vercel.json) and anything a deploy tool left behind (.vercel/) are not part of the wallet.
 */
export function walletFiles(folder) {
  const files = readdirSync(folder, { recursive: true })
    .map((path) => path.split('\\').join('/'))
    .filter((path) => path !== 'vercel.json' && !path.split('/').some((part) => part.startsWith('.')))
    .filter((path) => statSync(join(folder, path)).isFile())
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  if (files.length === 0) throw new Error(`${folder} holds no wallet files.`);
  return Object.fromEntries(files.map((path) => [path, createHash('sha256').update(readFileSync(join(folder, path))).digest('hex')]));
}

/** An https address with nothing after its path, which ends in a slash where it is a folder. */
function address(name, value, folder) {
  let url;
  try { url = new URL(value); } catch { throw new Error(`The ${name} is not an address: ${value}`); }
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash) {
    throw new Error(`The ${name} must be a plain https address: ${value}`);
  }
  if (folder && !url.pathname.endsWith('/')) throw new Error(`The ${name} must end in a slash: ${value}`);
  return folder ? url.href : url.href.replace(/\/$/, '');
}

/** The pin for the wallet in `folder`, as the object website/wallet-release.json holds. */
export function walletPin(folder, deployment, publicBaseUrl, source) {
  const build = walletBuild(folder);
  if (source !== undefined && !/^[0-9a-f]{40}$/.test(source)) throw new Error(`The source must be a full commit identifier: ${source}`);
  return {
    build,
    ...(source === undefined ? {} : { source }),
    deployment: address('deployment URL', deployment, false),
    publicBaseUrl: address('public base URL', publicBaseUrl ?? `https://roundtable-wallet-${build}.vercel.app/`, true),
    files: walletFiles(folder),
  };
}

export const pinText = (pin) => JSON.stringify(pin, null, 2) + '\n';

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const given = process.argv.slice(2);
  const source = given.find((word) => word.startsWith('--source='))?.slice('--source='.length);
  const [folder, deployment, publicBaseUrl] = given.filter((word) => !word.startsWith('--'));
  if (!folder || !deployment) {
    console.error('usage: node scripts/pin-wallet.mjs <wallet folder> <deployment URL> [public base URL] [--source=<commit>]');
    process.exit(2);
  }
  const pin = walletPin(resolve(folder), deployment, publicBaseUrl, source);
  writeFileSync(fileURLToPath(new URL('../wallet-release.json', import.meta.url)), pinText(pin));
  console.log(`Pinned wallet build ${pin.build}: ${Object.keys(pin.files).length} files from ${pin.publicBaseUrl}`);
}
