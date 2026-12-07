#!/bin/sh
# Make the folder to upload to a web host, from a staged copy of the browser app.
#   make-folder.sh [--release] <staged folder> <folder to make> [private symbols folder]
# A staged folder is also where the test runs happen, and they leave things behind there: a
# test browser's storage (which holds a test wallet's keys), saved recovery files, pictures,
# the test tools themselves, and a test certificate. So nothing is copied unless it is named
# here: only the files the app loads. The host's settings (vercel.json) are added last.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
release=false
if [ "${1:-}" = --release ]; then release=true; shift; fi
from=${1:?the staged folder}; to=${2:?the folder to make}
[ -f "$from/index.html" ] || { echo "$from is not a staged copy of the app" >&2; exit 1; }
ui="$from"
host="$from"
if [ "$release" = true ]; then
  linked=build/compileSync/wasmJs/main/productionExecutable/optimized
  ui="$here/../$linked"
  host="$here/../../host/$linked"
  for module in "$ui/roundtable.wasm" "$host/roundtablehost.wasm"; do
    raw="${module%/optimized/*}/kotlin/${module##*/}"
    if [ ! -s "$module" ] || [ "$raw" -nt "$module" ]; then
      echo "Build :web:wasmJsProductionExecutableCompileSync and :host:wasmJsProductionExecutableCompileSync before packaging a release ($module)." >&2
      exit 1
    fi
  done
fi
[ ! -e "$to" ] || [ -z "$(ls -A "$to")" ] || { echo "$to is not empty" >&2; exit 1; }
if [ -n "${3:-}" ]; then
  python3 - "$to" "$3" <<'PY'
from pathlib import Path
import sys

upload, symbols = (Path(name).resolve() for name in sys.argv[1:])
if symbols == upload or upload in symbols.parents:
    sys.exit("symbols folder must be outside the upload folder")
PY
fi
mkdir -p "$to/fonts" "$to/pkg"
# The page and what it loads. Kotlin/Wasm (2.3.20 on) splits a program's loader into the
# module itself (.mjs), what it imports (.import-object.mjs) and the string helpers for a
# browser without WebAssembly's own (.js-builtins.mjs).
for name in index.html page-failure.js wallet-return.js wallet-bootstrap.js wallet-preview.js host-port.js qr-scan.js qr-reader.wasm js-joda-unused.mjs skiko.mjs skiko.wasm; do
  cp "$from/$name" "$to/$name"
done
for ext in mjs import-object.mjs js-builtins.mjs wasm; do
  cp "$ui/roundtable.$ext" "$to/"
  cp "$host/roundtablehost.$ext" "$to/"
done
cp "$from"/fonts/*.ttf "$to/fonts/"
# The notices that go with the fonts, the QR reader and the project's own code.
mkdir -p "$to/licenses"; cp "$from"/licenses/* "$to/licenses/"
# A glob copies what is there; these must be. The emoji font is the one the page can start
# without, so an upload that lacks it would look fine and show emoji as boxes.
for name in inter_variable instrument_sans_variable jetbrains_mono_regular jetbrains_mono_medium jetbrains_mono_bold noto_color_emoji; do
  [ -f "$to/fonts/$name.ttf" ] || { echo "missing font: fonts/$name.ttf" >&2; exit 1; }
done
for name in Inter-OFL.txt InstrumentSans-OFL.txt JetBrainsMono.txt NotoColorEmoji-OFL.txt Rust-dependencies.txt Browser-renderer.txt occupied-tab-cat.txt LICENSE-APACHE LICENSE-MIT THIRD_PARTY_LICENSES.md \
            qr-reader-rqrr-0.10.1-MIT.txt qr-reader-rqrr-0.10.1-ISC.txt qr-reader-g2p-1.2.2-MIT.txt \
            qr-reader-lru-0.16.4-MIT.txt qr-reader-allocator-api2-0.2.21-MIT.txt; do
  [ -f "$to/licenses/$name" ] || { echo "missing notice: licenses/$name" >&2; exit 1; }
done
# The wallet's host and engine, which run in the page's workers.
for name in app-worker.js engine-calls.js helper-worker.js fs-helper.js net-helper.js; do
  cp "$from/$name" "$to/$name"
done
cp "$from/pkg/roundtable_engine.js" "$from/pkg/roundtable_engine_bg.wasm" "$to/pkg/"
(cd "$from/pkg" && find snippets -name '*.js' -type f) | while read -r snippet; do
  mkdir -p "$to/pkg/$(dirname "$snippet")"; cp "$from/pkg/$snippet" "$to/pkg/$snippet"
done
# Preserve the compiler-generated startup, options and fallbacks. The UI,
# renderer, host and engine can each update Chrome's native-code cache.
cp "$here/../src/wasmJsMain/resources/occupied-tab-cat.webp" "$here/../src/wasmJsMain/resources/occupied-tab-cat.js" "$to/"
cp "$from/welcome-mark-grain.png" "$from/roundtable-waiting-cat.png" "$to/"
cp "$here/wasm-stream.js" "$to/wasm-stream.js"
cp "$here/../src/wasmJsMain/resources/wallet-programs.js" "$here/../src/wasmJsMain/resources/wallet-view-history.js" "$here/../src/wasmJsMain/resources/wallet-lifecycle.js" "$to/"
for loader in roundtable.mjs skiko.mjs roundtablehost.mjs pkg/roundtable_engine.js; do
  case $loader in pkg/*) helper=../wasm-stream.js;; *) helper=./wasm-stream.js;; esac
  if grep -Fqx "import { instantiateWalletWasm } from \"$helper\";" "$to/$loader"; then continue; fi
  awk -v helper="$helper" '
    NR == 1 { print "import { instantiateWalletWasm } from \"" helper "\";" }
    { count += gsub(/WebAssembly\.instantiateStreaming\(/, "instantiateWalletWasm("); print }
    END { if (count != 1) exit 1 }
  ' "$to/$loader" > "$to/$loader.tmp" || { echo "expected one streaming loader in $loader" >&2; exit 1; }
  mv "$to/$loader.tmp" "$to/$loader"
done
# Strip only deployment copies. The staged Wasm retains its function names.
python3 "$here/strip-wasm-names.py" "$to/roundtable.wasm" "$to/roundtablehost.wasm" "$to/pkg/roundtable_engine_bg.wasm"
if [ "$release" = true ]; then
  # Kotlin/Wasm JS interop fragments are emitted into these modules after Kotlin
  # compilation; a malformed fragment otherwise fails only at the first browser import.
  node --check "$to/roundtable.import-object.mjs"
  node --check "$to/roundtablehost.import-object.mjs"
  node "$here/install-programs.mjs" "$to"
fi
# Identify the exact browser programs in a fatal report, including an uncommitted local build.
build=$(cd "$to" && find . -type f \( -name '*.js' -o -name '*.mjs' -o -name '*.wasm' -o -name 'roundtable-waiting-cat.png' -o -name 'index.html' \) |
  LC_ALL=C sort | while IFS= read -r program; do shasum -a 256 "$program"; done |
  shasum -a 256 | cut -c1-16)
sed "s/name=\"roundtable-build\" content=\"development\"/name=\"roundtable-build\" content=\"$build\"/" "$to/index.html" > "$to/index.tmp"
mv "$to/index.tmp" "$to/index.html"
cp "$here/vercel.json" "$to/vercel.json"
if [ -n "${3:-}" ]; then
  mkdir -p "$3"
  symbols=$(cd "$3" && pwd -P)
  mkdir -p "$symbols/$build"
  for module in "$ui/roundtable.wasm" "$host/roundtablehost.wasm" "$from/pkg/roundtable_engine_bg.wasm"; do
    gzip -c "$module" > "$symbols/$build/${module##*/}.gz"
    if [ -f "$module.map" ]; then
      gzip -c "$module.map" > "$symbols/$build/${module##*/}.map.gz"
    fi
  done
fi
# A page that was built for a test network other than the one it is hosted for would be a
# surprise: say which one this is.
kilobytes=$(du -sk "$to" | cut -f1)
echo "made $to: $(find "$to" -type f | wc -l | tr -d ' ') files, $((kilobytes / 1024)) MB; largest: $(find "$to" -type f -exec ls -l {} + | sort -k5 -n -r | head -1 | awk '{printf "%s, %d MB", $NF, $5 / 1048576}')"
[ "$kilobytes" -lt 97000 ] || echo "warning: over 95 MB; Vercel's free plan takes at most 100 MB in one upload" >&2
