# roundtable-shrincs

SHRINCS signatures for RoundTable's experimental Post-quantum wallet type.

The `fxmss`, `hash`, `stateless` and `wots` modules are vendored unchanged from `bdk_shrincs` 0.1.0 (`crates/shrincs` of `shrincsnet/bdk-dev`, branch `feat/p2mr`, commit `88a2202a87c4cce92db474c5c0c4997ada2d4cab`, MIT OR Apache-2.0), a transcription of the SHRINCS reference implementation. RoundTable adds a cache of the public stateful tree (`cache`), signing with it (`sign_with_cache`) and provably stateless keys (`keygen_stateless_only`).

`tests/data/node_shrincs_vectors.json` is `src/test/data/shrincs_vectors.json` of `shrincsnet/bitcoin-dev` at `d8b78453` (MIT): the verification vectors of the Shrincsnet node.

Unaudited and not constant-time. Test coins only.
