// Prepare losslessly compressed copies and bind the release loaders to their exact programs.
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { brotliCompressSync, constants } from 'node:zlib';

const folder = process.argv[2];
const programs = {};
mkdirSync(path.join(folder, 'programs'), { recursive: true });

for (const [name, loader] of [
  ['roundtable.wasm', 'roundtable.mjs'],
  ['skiko.wasm', 'skiko.mjs'],
  ['roundtablehost.wasm', 'roundtablehost.mjs'],
  ['pkg/roundtable_engine_bg.wasm', 'pkg/roundtable_engine.js'],
]) {
  const bytes = readFileSync(path.join(folder, name));
  const hash = createHash('sha256').update(bytes).digest();
  const packed = 'programs/' + hash.toString('hex') + '.br';
  writeFileSync(path.join(folder, packed), brotliCompressSync(bytes, {
    params: { [constants.BROTLI_PARAM_QUALITY]: 10 },
  }));
  programs[name] = { sha256: hash.toString('base64'), size: bytes.length, packed };

  const target = path.join(folder, loader);
  const helper = loader.includes('/') ? '../wallet-programs.js' : './wallet-programs.js';
  const statement = 'import { fetchWalletProgram } from "' + helper + '";\n';
  const source = readFileSync(target, 'utf8');
  if (!source.split('\n').includes(statement.trimEnd())) {
    const patched = source.replace(/(?<![\w$.])fetch\(/g, 'fetchWalletProgram(');
    if (patched === source) throw Error('Missing browser fetch in ' + loader);
    writeFileSync(target, statement + patched);
  }
}

const module = path.join(folder, 'wallet-programs.js');
const marker = 'const releasePrograms = {};';
const source = readFileSync(module, 'utf8');
if (source.split(marker).length !== 2) throw Error('Expected the unbound wallet program manifest');
writeFileSync(module, source.replace(marker, 'const releasePrograms = ' + JSON.stringify(programs) + ';'));

