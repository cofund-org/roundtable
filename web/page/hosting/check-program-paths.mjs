// A Wasm name section is optional. Panic and linkage messages in data segments
// can still contain local paths, including in the compressed programs served to browsers.
import { readFile, readdir, realpath } from "node:fs/promises";
import { homedir } from "node:os";
import path from "node:path";
import { brotliDecompressSync } from "node:zlib";

const [folder, ...supplied] = process.argv.slice(2);
const prefixes = new Set();
for (const location of [homedir(), ...supplied]) {
  if (!location) continue;
  for (const name of [path.resolve(location), await realpath(location).catch(() => null)]) {
    if (name && name !== path.parse(name).root) prefixes.add(name + path.sep);
  }
}
const files = [
  "roundtable.wasm", "roundtablehost.wasm", "skiko.wasm", "qr-reader.wasm",
  "pkg/roundtable_engine_bg.wasm",
  ...(await readdir(path.join(folder,"programs"))).filter(f=>f.endsWith(".br")).map(f=>"programs/"+f),
];
for (const name of files) {
  const onDisk = await readFile(path.join(folder,name));
  const bytes = name.endsWith(".br") ? brotliDecompressSync(onDisk) : onDisk;
  for(const prefix of prefixes) {
    if(bytes.includes(prefix)) throw Error(name + " contains a local build path: " + prefix);
  }
}
console.log("Checked source paths in " + files.length + " distributed programs and copies.");
