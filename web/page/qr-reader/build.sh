#!/bin/sh
# Build the page's QR reader and put it where the page is served from, as qr-reader.wasm.
#   build.sh <directory the page is served from>
# Uses the repository's pinned Rust toolchain and this package's own lock file. The module
# must import nothing; the page starts it with no imports, so one that did would not start.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
target=${CARGO_TARGET_DIR:-$here/target}
cargo build --manifest-path "$here/Cargo.toml" --locked --release --target wasm32-unknown-unknown --lib
cp "$target/wasm32-unknown-unknown/release/roundtable_qr_reader.wasm" "$1/qr-reader.wasm"
