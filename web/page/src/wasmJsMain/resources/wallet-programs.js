// The release packager fills this map after stripping the binaries. Development
// builds use the compiler's regular network loader.
const releasePrograms = {};
const byURL = new Map(Object.entries(releasePrograms).map(([path, program]) =>
  [new URL(path, import.meta.url).href, program]));
const cacheName = 'roundtable-programs-v1:' + new URL('.', import.meta.url).pathname;
let storage;
function programCache() {
  return storage ??= Promise.resolve().then(() => globalThis.caches?.open(cacheName)).catch(() => null);
}

async function fingerprint(bytes) {
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return btoa(String.fromCharCode(...new Uint8Array(digest)));
}

function wasmResponse(body, program) {
  return new Response(body, { headers: {
    'Content-Type': 'application/wasm', 'X-Program-Digest': program.sha256,
  } });
}

// The store contains only these release binaries. A cache match is a scheduling
// hint until the bytes match the digest in this page's release.
export async function rendererProgramsAvailable() {
  if (!byURL.size) return false;
  const cache = await programCache();
  if (!cache) return false;
  return (await Promise.all(['roundtable.wasm', 'skiko.wasm'].map(async path => {
    const url = new URL(path, import.meta.url).href;
    const saved = await cache.match(url);
    const matches = saved?.headers.get('X-Program-Digest') === byURL.get(url).sha256;
    saved?.body?.cancel().catch(() => {});
    return matches;
  }))).every(Boolean);
}

let encodedDelivery;
async function networkProgram(input, init, program) {
  const options = { ...init, integrity: 'sha256-' + program.sha256 };
  // Adopt matching ordinary HTTP-cache entries on the first visit after an
  // upgrade. This probe cannot send a network request.
  try {
    const existing = await fetch(input, { ...options, mode: 'same-origin', cache: 'only-if-cached' });
    if (existing.ok) return existing;
  } catch { /* Missing entry or a previous program version. */ }

  const packed = new URL(program.packed, import.meta.url);
  // A generic static host can serve the original files. Check headers before
  // asking it for a multi-megabyte sidecar that it may treat as opaque bytes.
  encodedDelivery ??= fetch(packed, { method: 'HEAD' }).then(r =>
    r.ok && r.headers.get('Content-Encoding')?.toLowerCase() === 'br' &&
      r.headers.get('Content-Type')?.split(';')[0] === 'application/wasm'
  ).catch(() => false);
  if (await encodedDelivery) {
    try {
      const response = await fetch(packed, options);
      if (response.ok) return response;
    } catch { /* The canonical URL uses the same integrity digest. */ }
  }
  return fetch(input, options);
}

// Keep fetch's normal behavior for alternate wasm-bindgen inputs and the
// renderer's other resources. Only a GET for one of the four release programs
// may use the installed bytes.
export async function fetchWalletProgram(input, init) {
  if (!byURL.size || (typeof input !== 'string' && !(input instanceof URL))) return fetch(input, init);
  const url = new URL(input, import.meta.url).href, program = byURL.get(url);
  if (!program || (init && Object.keys(init).some(k => k !== 'credentials')))
    return fetch(input, init);
  const cache = await programCache();
  if (cache) {
    try {
      const saved = await cache.match(url);
      if (saved?.headers.get('X-Program-Digest') === program.sha256) {
        const bytes = await saved.arrayBuffer();
        if (bytes.byteLength === program.size && await fingerprint(bytes) === program.sha256)
          return wasmResponse(bytes, program);
      }
    } catch { /* The normal HTTP path also works when storage is unavailable. */ }
  }
  // Subresource integrity also covers an HTTP-cache hit during a release change.
  const response = await networkProgram(input, init, program);
  if (cache && response.status === 200 && response.headers.get('Content-Type')?.split(';')[0] === 'application/wasm') {
    // fetch checked the digest before exposing the response. Stream a copy
    // into one slot per program without retaining another full ArrayBuffer.
    // The stored body is decoded, so keep only the program's own headers.
    cache.put(url, wasmResponse(response.clone().body, program)).catch(() => {});
  }
  return response;
}
