import { createHash } from 'node:crypto';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const cachedWallet = join(root, '.wallet-release');
const localWallet = process.argv[2] ? resolve(process.argv[2]) : cachedWallet;
const useLocalWallet = Boolean(process.argv[2]) || existsSync(cachedWallet);
const lock = JSON.parse(readFileSync(join(root, 'wallet-release.json'), 'utf8'));
const release = join(root, 'release');
mkdirSync(release, { recursive: true });
const stage = mkdtempSync(join(release, '.stage-'));
const next = join(stage, 'public');

try {
  mkdirSync(next);
  for (const path of docsFiles()) {
    const target = join(next, path.slice('dist/'.length));
    mkdirSync(dirname(target), { recursive: true });
    copyFileSync(join(root, path), target);
  }
  for (const [path, expected] of Object.entries(lock.files)) {
    const target = join(next, 'wallet', path);
    mkdirSync(dirname(target), { recursive: true });
    if (useLocalWallet) {
      copyFileSync(join(localWallet, path), target);
    } else {
      // The hashes cover the stored .br files, so download their encoded bytes.
      const url = new URL(path, lock.publicBaseUrl);
      execFileSync('curl', ['--fail', '--silent', '--show-error', '--location',
        '--proto', '=https', '--proto-redir', '=https', '--max-time', '60',
        '--retry', '2', '--output', target, url.href]);
    }
    if (createHash('sha256').update(readFileSync(target)).digest('hex') !== expected) {
      throw new Error(`Wallet file ${path} did not match pinned build ${lock.build}. Supply the matching release directory.`);
    }
  }
  rmSync(join(release, 'public'), { recursive: true, force: true });
  renameSync(next, join(release, 'public'));
} finally {
  rmSync(stage, { recursive: true, force: true });
}

/**
 * The tracked files under dist/. A host that builds from a checkout without
 * Git metadata (Vercel) has only tracked files, so it takes all of dist/.
 */
function docsFiles() {
  if (existsSync(join(root, '..', '.git'))) {
    const tracked = execFileSync('git', ['ls-files', '-z', '--', 'dist'], { cwd: root, encoding: 'utf8' });
    return tracked.split('\0').filter(Boolean);
  }
  return readdirSync(join(root, 'dist'), { recursive: true })
    .map((path) => join('dist', path))
    .filter((path) => statSync(join(root, path)).isFile());
}

console.log('Packaged landing page and wallet build ' + lock.build + ' in release/public/.');
