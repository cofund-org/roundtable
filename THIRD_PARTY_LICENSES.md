# Browser preview notices

The Compose scaffold, navigation and theme draw on Padawan Wallet under Apache License 2.0. The source revision used for the adaptation was `4e69c1c9f4c92e545550ab5f430135bfd59e7de6`. [Padawan Wallet](https://github.com/thunderbiscuit/padawan-wallet)

The browser engine and QR reader use the Rust packages pinned by their respective Cargo lockfiles. The bundle includes the dependency inventory and the upstream license texts in `licenses/Rust-dependencies.txt`. These include the Bitcoin Development Kit, rust-bitcoin, rust-nostr, MuSig2 and ChillDKG. The QR finder in `web/page/qr-reader` follows the method and several routines of the ZXing detector, which is under Apache License 2.0. [ZXing](https://github.com/zxing/zxing)

`crates/roundtable-shrincs` vendors the SHRINCS implementation of `bdk_shrincs` 0.1.0 (`crates/shrincs` of `shrincsnet/bdk-dev`, commit `88a2202a87c4cce92db474c5c0c4997ada2d4cab`), which is under the MIT or Apache License 2.0; RoundTable uses it under the MIT License. Its test data includes the SHRINCS verification vectors of the Shrincsnet node (`shrincsnet/bitcoin-dev`, MIT). [bdk-dev](https://github.com/shrincsnet/bdk-dev)

The page and wallet worker use Kotlin/Wasm, kotlinx.coroutines, kotlinx.serialization, Compose Multiplatform and the Skiko renderer. Kotlin, the kotlinx libraries, Compose and Skiko use Apache License 2.0. The renderer includes Skia and third-party components. The bundle contains the resolved Kotlin component list, license texts from its klibs, the Skiko notice, and the Skia renderer dependency notices in `licenses/Browser-renderer.txt`. Additional source notices for the Kotlin runtime are in `licenses/Kotlin-runtime.txt`. Skiko 0.150.2 selects the JetBrains Skia release `m150-a3f509bf52`.

Inter 3.019, Instrument Sans, and Noto Color Emoji 2.057 use the SIL Open Font License. JetBrains Mono 1.0.3 uses Apache License 2.0. The font and QR decoder notices accompany the bundle. The project's MIT License text (`licenses/LICENSE`) and the Apache License 2.0 text for the components named here (`licenses/Apache-2.0.txt`) are in the same directory.

The duplicate-tab cat illustration is original artwork by the RoundTable maintainer, who authorized redistribution under the project license. Its credit travels with the image in `licenses/occupied-tab-cat.txt`.
