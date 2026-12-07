# RoundTable

RoundTable lets each participant in a Bitcoin multisig wallet act as a local coordinator. An invitation gives the participants a shared rendezvous for encrypted Nostr events. Each wallet reconstructs proposals from relay history, checks them against its own Bitcoin view and records its own approval. A relay can store and deliver an artifact without knowing the spending keys or deciding whether it is valid.

The browser research preview supports script multisig, MuSig2 and FROST. Use regtest or the supported test Signets. The preview is experimental and intended for test funds.

## Build and serve

Use JDK 17, Node.js 22.13 or later, Python 3, rustup, LLVM clang and llvm-ar. Gradle runs through the checked-in wrapper. From the repository root:

```sh
rustup target add wasm32-unknown-unknown
cargo +stable install --locked wasm-bindgen-cli --version 0.2.127
export CC_wasm32_unknown_unknown="$(command -v clang)"
export AR_wasm32_unknown_unknown="$(command -v llvm-ar)"
./scripts/build-web
./scripts/serve-web
```

On macOS with Homebrew LLVM, put `$(brew --prefix llvm)/bin` first on PATH before setting the compiler variables. Open `http://localhost:8611`. The server supplies the content types and cross-origin isolation headers required by the workers. The build writes the static bundle into an empty `dist/` directory. Pass a different output directory as the first argument to both scripts to keep multiple builds.

The [documentation website](website/) serves the landing page, protocol guide and a pinned reference wallet at `/wallet/`. See the [website build and deployment instructions](website/README.md).

## Run the tests

```sh
./scripts/check-dependencies
cargo test --locked -p roundtable-core
cargo test --locked -p roundtable --features test-support --lib table::negotiation::frost::tests
cargo test --locked --manifest-path web/engine/Cargo.toml --tests
node --test tests/browser/worker/*.mjs
```

For browser payments, install Bitcoin Core 31.0, electrs 0.11.1, nostr-rs-relay at revision `b5c1f642`, Chrome, and Tesseract with English recognition data. Put the three service executables on PATH or set `ROUNDTABLE_BITCOIND`, `ROUNDTABLE_ELECTRS`, and `ROUNDTABLE_RELAY` to their executable paths. Set `CHROME` to the Chrome executable on Linux. Run:

```sh
./scripts/test-wallets dist
```

This starts private regtest services and separate browser profiles, funds each table, reloads a co-signer with a proposal pending and checks the confirmation with Bitcoin Core. Script multisig drives the displayed payment controls and checks that an interrupted scan retains the published balance and refuses a new payment. FROST forms a 2-of-3 table and takes the third participant offline. Each flow restores the founder from its recovery words and exported table file in a fresh profile and checks the confirmed transaction. The test prints its transaction ID. To run one flow, append `SCRIPT_MULTISIG`, `MUSIG2`, or `FROST`.

Read [the protocol](docs/protocol.md), [Tally](docs/tally.md), [the architecture](docs/architecture.md), and [the preview limits](docs/preview-limits.md). RoundTable is released under the [MIT License](LICENSE). Notices for adapted code and bundled dependencies are in [the license inventory](THIRD_PARTY_LICENSES.md).
