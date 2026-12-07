import { createHash } from 'node:crypto';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync } from 'node:fs';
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
const next = mkdtempSync(join(release, '.stage-'));

try {
  const tracked = execFileSync('git', ['ls-files', '-z', '--', 'dist'], { cwd: root, encoding: 'utf8' });
  for (const path of tracked.split('\0').filter(Boolean)) {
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
  copyFileSync(join(root, 'vercel.json'), join(release, 'vercel.json'));
} finally {
  rmSync(next, { recursive: true, force: true });
}
console.log('Packaged landing page and wallet build ' + lock.build + ' in release/.');
