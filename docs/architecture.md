# Architecture

RoundTable is a protocol and a wallet-local coordinator. The browser wallet is a reference client. Each participant runs a separate instance and stores its own custody, transaction graph, accepted proposals and outgoing work.

| Path | Responsibility |
| --- | --- |
| `crates/roundtable-core/src/` | Wire values, codecs, negotiation checks, reducers, limits and Tally rules |
| `crates/roundtable-core/src/spend_verification/` | Descriptor and previous-output admission, public signature checks, public MuSig2 and FROST sessions, aggregation |
| `crates/roundtable/src/table/member.rs` | Local member identity and its Nostr seal signer |
| `crates/roundtable/src/crypto/stream.rs` | Stream and publisher keys, including the outer relay-event signer |
| `crates/roundtable/src/envelope/build.rs` | Build the member seal, encrypt it, and call the publisher signer on the outer event |
| `crates/roundtable/src/wallet_signer.rs` | Wallet capabilities for ownership proofs, threshold signing and the private participant in FROST formation |
| `web/engine/src/wallet/signers/` | BDK P2WSH signing, MuSig2, FROST and private ChillDKG participant transitions |
| `web/engine/src/wallet/db.rs` | BDK changeset persistence through the application's SQLite connection |
| `web/engine/src/storage/` | Browser SQLite VFS |
| `web/engine/src/wallet/session/` | Browser wallet commands, custody, scan jobs, review and recovery |
| `web/host/`, `web/contract/`, `web/page/`, `web/src/` | Wallet worker, typed page messages, browser entry point and shared Compose screens |

## A wallet approves a transaction

The coordinator reconstructs an immutable review, checks the current chain evidence for each input and durably reserves the exact transaction before requesting a signature. For script multisig it gives the BDK adapter the admitted PSBT, wallet identity, signer assignment and previous outputs. The adapter checks those assignments against its own descriptor wallet. BDK signs with finalization disabled. The adapter returns the local ECDSA cells. The coordinator independently verifies each signature against the expected public key and sighash, merges the cells into the retained PSBT, then persists the artifact and encrypted outbox entry before relay delivery.

MuSig2 and FROST have several signing messages per transaction. RoundTable coordinates the signer subset and public nonce offers, persists consumption and retry state, and verifies the public result. An opaque wallet nonce exposes its public commitment and a consuming signing operation. The private keys, shares and upstream signing calls live in the browser wallet. During FROST formation each wallet runs its own private DKG participant and can independently perform the public coordinator computations.

## Chain state and the displayed balance

BDK tracks the agreed descriptors, transactions and UTXOs. Electrum requests run on the wallet worker through a WebSocket helper. The app persists changes to indexed SQLite records in the same transaction as the wallet revision and scan metadata. Earliest observed wall time and the logical order of mempool observations and evictions have separate records.

A finished scan publishes the wallet ID, network, covered block, observation time, BDK balance buckets and recent activity together after checking the originating ticket, current route and committed wallet revision. The display can show that last complete view while a new scan runs. The first open shows an unknown balance until a scan has completed. Payment preparation checks the sync ticket. Approval and broadcast each check current chain evidence and wallet freshness at their own point of authorization.
