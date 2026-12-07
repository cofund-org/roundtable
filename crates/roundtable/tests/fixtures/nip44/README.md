# Independent and legacy NIP-44 fixtures

`nip44.vectors.json` is the exact official fixture published at
https://github.com/paulmillr/nip44/blob/main/nip44.vectors.json, retrieved on
14 September 2026. Its SHA-256 is
`269ed0f69e4c192512cc779e78c555090cebc7c785b609e338a62afc3ce25040`,
the checksum specified by https://github.com/nostr-protocol/nips/blob/master/44.md.
The source repository supplies no separate license notice in the vector file;
this record preserves provenance and makes no additional licensing claim.

`legacy/` freezes the local MDK crypto implementation immediately before this
migration (MDK's MIT OR Apache-2.0 licensing). The original bytes are checked
against `legacy-source-sha256.json`. Its historical introductory comments are
retained for source identity, including the old inaccurate vector-coverage
claim; they are not current documentation. It is included only in tests, never
as a runtime fallback. This lets new builds test old readers as well as old
ciphertext without trusting two copies of the replacement library.

`legacy-envelope.json` was captured by the original implementation before the
adapter replacement: table root `[0x11;32]`, wallet `[0x33;32]`, test signer seed
0x55, TestEntropy(1), creation time 1799999940, 500-byte synthetic PSBT carrier.
The envelope test checks its public key and conversation key, and that the new
library reads both of its layers to the same bytes the old one does. Its
message is a proposal kind that has since been retired (a proposal without an
origin stamp), so the test no longer compares whole event bytes; instead it
re-encrypts each layer of a newly built wrap under the old implementation, with
that layer's own nonce, and requires identical bytes.

All keys and messages here are public synthetic test material. Existing user
wallets, files and custody keys were not read or copied.
