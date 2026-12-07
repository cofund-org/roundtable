# Architecture

RoundTable is a Bitcoin multisig coordination protocol carried over encrypted Nostr events, and a wallet-local coordinator that implements it. The browser wallet in this repository is the reference client: Rust compiled to WebAssembly under a Kotlin/Wasm Compose interface. Each participant runs a separate instance and holds its own custody, history and outgoing work. There is no server-side coordinator. Relays store and deliver ciphertext, a chain backend (an Electrum server) answers chain queries, and a static origin serves the code.

This document describes how the reference client is built: the components that run in the browser, the code layers and their dependency rules, storage, where each secret lives, four end-to-end flows, and how the code is built and tested. It does not describe wire formats or protocol rules, which are in [the protocol](protocol.md), or the nonce bookkeeping of MuSig2 and FROST tables, which is in [Tally](tally.md). The limits of the research preview are in [preview limits](preview-limits.md).

## Components

```mermaid
flowchart LR
  subgraph page["Page main thread"]
    ui["Compose UI"]
    qr["QR reader"]
  end
  subgraph app["App worker"]
    host["Kotlin host"]
    engine["Rust engine"]
    rt["roundtable crate"]
    core["roundtable-core crate"]
  end
  subgraph helper["Helper worker"]
    files["OPFS file access"]
    sockets["Electrum sockets"]
  end
  subgraph browser["Browser storage"]
    storage["Origin private storage"]
  end
  subgraph outside["Outside the browser"]
    origin["Static origin"]
    relays["Nostr relays"]
    electrum["Electrum server"]
  end

  origin -->|"page, programs, worker scripts"| ui
  qr -->|"decoded text"| ui
  ui <-->|"page messages, JSON text"| host
  host <-->|"app envelope, version 30"| engine
  engine --> rt
  rt --> core
  rt <-->|"WebSocket"| relays
  rt -->|"blocking file calls"| files
  engine -->|"blocking Electrum calls"| sockets
  files <--> storage
  sockets <-->|"WebSocket"| electrum
```

The page main thread runs the Compose screens (`web/src`, compiled by `web/page` to `roundtable.wasm` with the Skiko renderer) and the JavaScript in `web/page/src/wasmJsMain/resources/`. It starts both workers, shows the file chooser, offers downloads, writes to the clipboard, draws invitation QR codes, and runs the camera with the QR reader. The QR reader is a separate Rust crate (`web/page/qr-reader`) built to a WebAssembly module that is instantiated with no imports, so it can reach nothing on the page. The page holds no keys and no durable wallet state. It keeps in memory the latest copy of each value the host publishes and sends back what the person does, and it keeps navigation bookkeeping in `sessionStorage`, such as a bookmark of the proposal that was on screen. Recovery words, invitation bytes and chosen files do pass through it.

The app worker (`web/engine/worker/app-worker.js`) loads two WebAssembly programs into one thread. The Kotlin host (`web/host`) owns the wallet's folders, the catalog of tables, the workspace of open tables, the scheduling of relay and chain work, and the view model the screens are drawn from. The Rust engine (`web/engine`) owns the BDK wallet, the signers, custody derivation, the Electrum client and the SQLite storage layer, and links the `roundtable` and `roundtable-core` crates, which hold the coordinator and the protocol values. The host's own files go through the engine: its file classes are browser versions of the JVM ones, implemented over engine calls, so one owner holds all of a wallet's storage. The host works on its tables only while the page reports that a person can see it.

The helper worker (`web/engine/worker/helper-worker.js`) is plain JavaScript. `fs-helper.js` performs the origin private file system (OPFS) calls and `net-helper.js` owns the Electrum WebSockets. It exists because the engine is synchronous code: OPFS opens, creates, lists, renames and deletes only through promises, and a WebSocket delivers only through events, and the calling thread can wait for neither. The helper runs no wallet logic, but every file byte, including the custody record, and every Electrum message passes through it.

Three parties are outside the browser. Nostr relays are reached over the browser's own WebSocket, opened inside the app worker by `crates/roundtable/src/socket/transport_browser.rs`. The chain backend is reached through the helper worker. The static origin serves the page, the programs and the worker scripts, and must send the cross-origin isolation headers (`web/page/hosting/vercel.json`). The page's content security policy allows connections only to the origin and to WebSocket endpoints.

The components talk over three interfaces.

- Page and host. The page message contract is `RoundtableHostToPage` and `RoundtablePageToHost` in `web/contract/src/commonMain/kotlin/org/roundtable/RoundtablePageWire.kt`, sent as JSON text with `postMessage`. The host sends each view-model value when it changes, plus the chores only a page can do. The page sends actions, visibility, file results and QR results. Both ends come from one build; the format is a convenience and nothing is trusted across it.
- Host and engine. Both run in the app worker, so the host calls the engine directly and synchronously (`web/engine/worker/engine-calls.js`). Requests and replies use the app envelope defined in `crates/roundtable-core/src/app/bridge/envelope.rs`, with a Kotlin codec in `web/contract`: bounded JSON carrying a version (currently 30), a channel, a message number and a body, at most 16 KiB for a request and 2 MiB for a reply. A call starts an engine job and returns its number, and the host polls for the reply. What the envelope cannot carry (open sessions, live reviews, custody, files, recovery words) crosses beside it as a number or a handle (`web/engine/src/app_calls.rs`, `web/engine/src/wallet/host_handles.rs`).
- App worker and helper worker. Each file or Electrum call is posted to the helper on a `MessagePort`, and the app worker blocks in `Atomics.wait` on a `SharedArrayBuffer` until the helper writes the answer (`crates/roundtable/js/bridge.js`, `web/engine/js/`). Shared memory requires a cross-origin isolated page, and the page refuses to start without it.

The engine has no threads. It is built for `wasm32-unknown-unknown` without shared memory. Work that would run on a thread in a native build is queued and runs when its owner waits for it or after the current call returns (`web/engine/src/wallet/native_task.rs`), the journal writer runs inline (`crates/roundtable/src/platform/worker.rs`), and the relay hub runs as local tasks on the worker's event loop (`crates/roundtable/src/socket/hub/rt.rs`). While the app worker waits for a file or Electrum answer its event loop does not run, so relay messages that arrive in that time are queued by the browser until the call returns.

## Layers and their rules

Dependencies point one way: `web/engine` depends on `roundtable`, which depends on `roundtable-core`. On the Kotlin side `web/page` depends on `web/src`, and both `web/src` and `web/host` depend on `web/contract`. `web/src` is the source set of the root Gradle project in `web/`, not a module of its own. `web/fixtures` holds sample screen values for previews and depends on that root project.

| Path | Owns | Notable dependencies | Deliberately kept out |
| --- | --- | --- | --- |
| `crates/roundtable-core` | Wire values and canonical encodings, limits, negotiation checks, record reducers, public spend verification, the app envelope and command values, runtime accounting primitives, Tally values and record folds | `bitcoin`, `miniscript`, `nostr` for NIP-44, `musig2`, `chilldkg-rs`, `k256`, `minicbor`, `serde` | Storage, networking, clocks and private signing. Its secp256k1 context is verification-only. No `rusqlite`, `tokio` or BDK. `unsafe` is forbidden. |
| `crates/roundtable` | The coordinator: formation (`table/negotiation`), the formed member (`table/member`), envelope build and open, the key schedule, relay transport (`socket`), the durable store (`store`), the file bridge and operating-system shim (`browser_files`, `platform`), the wallet capability traits (`wallet_signer.rs`) | `roundtable-core`, `rusqlite` with bundled SQLite, `tungstenite`, `nostr`, `bitcoin`; `web-sys` WebSocket on `wasm32`; `tokio-tungstenite` and `rustls` in native builds | BDK and any Electrum client. It holds the coordination and publisher keys but reaches Bitcoin keys, FROST shares and secret nonces only through trait objects. `unsafe` is forbidden. |
| `web/engine` | The WebAssembly entry point: envelope dispatch and jobs, the BDK wallet and its persistence, the P2WSH, MuSig2, FROST and ChillDKG signers, custody derivation, the Electrum client and scans, the SQLite VFS, the nonce-use marker, the network bridge | `roundtable`, `roundtable-core`, `bdk_wallet`, `bdk_chain`, `bdk_core`, `electrum-client`, `electrum_streaming_client`, `musig2`, `chilldkg-rs`, `rusqlite`, `sqlite-wasm-rs`, `rsqlite-vfs`, `wasm-bindgen` | It builds only for `wasm32` and is its own Cargo workspace with its own lock file. `bdk_electrum` is excluded by `scripts/check-dependencies`. Bitcoin private keys and BDK live only here, and so does the `unsafe` that registering a SQLite VFS needs. |
| `web/host` | The Kotlin host program: workspace, table catalog, sessions, view model, work scheduling, custody file handling, the page bridge | `web/contract` only | Compose. Files go through engine calls. |
| `web/contract` | The data contract: page messages, screen state values, the Kotlin envelope codec | `kotlinx-serialization-json`, `kotlinx-coroutines-core` | Compose |
| `web/page` | The browser entry point: `index.html`, the JavaScript that starts workers and handles files, camera and tab ownership, page state, the QR reader crate, the hosting scripts | `web/src`, `web/fixtures` | Keys and durable wallet state |
| `web/src` | The shared Compose screens | `web/contract`, Compose Material 3 and Foundation | Wallet logic. Screens draw contract values and emit actions. |

The two library crates are split by effect. `roundtable-core` cannot read a clock, a file, a socket or a secret key, so everything in it is a value, a codec, a check or a reduction over records that a caller passes in. `roundtable` and `web/engine` supply the effects. Several module names therefore appear in both crates: `crypto`, `motion`, `network`, `runtime` and `store` exist in each, and core's `negotiation` has a counterpart in `crates/roundtable/src/table/negotiation`. The core module holds the portable half and the `roundtable` module of the same name holds the half with effects. Some `roundtable` files only re-export the core types (for example `motion/nonce_window.rs` and `store/blob_format.rs`), `runtime.rs` re-exports core's runtime modules and adds a clock adapter, and `roundtable::app` is core's `app`. A change to an encoding, a limit or a validity rule belongs in core. A change that touches a file, a socket, a key or the order of writes belongs in `roundtable` or the engine.

Both library crates also build natively, which is how their tests run. The relay hub then uses a two-thread `tokio` runtime and the journal writer is a thread.

## Storage

All persistent state is in the origin private file system. The page asks the browser to keep the origin's storage, but the browser decides. Deleting site data deletes keys and local progress.

Rust code reaches OPFS through `crates/roundtable/src/browser_files`, which sends each call to the helper worker. `crates/roundtable/src/platform/browser.rs` presents those calls under the names the store uses from the standard library and `rustix`, so the store code is the same in the browser and in native tests. SQLite runs through a custom VFS (`web/engine/src/storage`) registered as the default, so each database and its write-ahead log are ordinary OPFS files under their real paths. SQLite's locks and WAL index live in worker memory.

The host keeps its files under `/roundtable/<network>/`: custody files in `secret-vault/`, the table catalog in `table-catalog/`, the tables themselves under `runtime/`, and two staging folders, `invitation-imports/` and `restore-staging/`, for files the person has chosen. The nonce-use marker is in `/roundtable-nonce-markers/`, beside the application data and not inside it. Each table has a folder of its own with these stores. Most of the names are defined in `web/engine/src/wallet/session/table_home.rs`.

| Store | Files | Holds |
| --- | --- | --- |
| Session context | `member-context.v3` | Identity, relay lists, invitation and names, encrypted under a custody-derived key |
| Formation store | `formation.db`, `formation.latchlog`, `formation.lease`, `formation-signing/` | Negotiation state and the member's final formation decision |
| Member store | `member-v3.db`, `member-v3.latchlog`, `member-v3.lease`, `member-v3-signing/` | Proposals, approvals, the outbox, relay cursors, Tally records |
| Wallet database | One file, named for the wallet type: `wallet-v3.sqlite3` for script multisig, `wallet-v3-musig2.sqlite3` for MuSig2 or `wallet-v3-frost.sqlite3` for FROST | The BDK wallet: public descriptors, chain data, scan coverage, the published balance |
| Command journal | `command-outcomes-v1/` | One encrypted record per invoked command, at most 4,096 records |

A restored table also has `restore-recipe.v3`. A `wallet-registry` file binds the table to a `wallet-policies` store shared by the installation.

Nothing commits atomically across these stores. Each is crash-safe on its own, and code that spans two of them orders its writes and checks again. A command record is reserved before the command runs and reads as "may have started" after a crash. A finished scan is adopted only if the wallet revision it observed is still current.

### Anatomy of a coordinator store

The formation store and the member store have the same four parts, named by `StoreLayout` in `crates/roundtable/src/table/seams.rs` and implemented in `crates/roundtable/src/store`.

1. Lease (`<name>.lease`, `lease.rs`). An exclusive lock taken before any other file is read and never released early. There is one writer per store because two writers could each sign a different transaction over the same coins. In the browser the lock is an OPFS access handle that the helper worker holds open and another tab cannot take.
2. SQLite database (`<name>.db`, `sqlite.rs`). WAL mode, exclusive locking, `synchronous=FULL` and automatic checkpoints off, all checked again at the start of every ordering. There is one schema version and there are no migrations: a database written under another version is refused and has to be deleted.
3. Protected journal (`<name>.latchlog`, `log.rs`). An append-only file of frames. Each frame carries a sequence number, the digest of its predecessor and its own digest, which is bound to an identity minted for this store. A payload is at most 4,096 bytes and a journal file at most 64 MiB. A long journal rotates into an immutable checkpoint file and a new tail (`journal_checkpoint.rs`). Each rotation is a new generation, so on disk the journal is several files that share the `<name>.latchlog` prefix.
4. Blobs (`<name>-signing/`, `signing_blobs.rs`). Immutable files for bounded signing evidence such as manifests, approvals and the encrypted nonce-domain secret. A file is written into a slot, synced, then renamed to the hex digest of its contents. Records refer to it by a `BlobRef` that carries the digest. The quota is 256 MiB and 8,192 files.

### Which part is authoritative

The journal is the authority for facts that must never roll back: exact approvals, final decisions and nonce claims. The database is working state, committed together with a record of how long the journal was at that commit. That record is a low-water mark. On open, a journal longer than the mark is normal, because an approval is journaled before the database commit that follows it, and the surplus entries are replayed. A journal shorter than the mark means the journal has lost entries the database committed against, and the store refuses to open. A missing journal, a journal from another store and a complete frame with a bad digest are also refusals. The one repair is a final frame that is provably incomplete, which is truncated (`open.rs`).

The database is more than a cache of the journal. PSBT bytes, the exact outbox event bytes, relay cursors and the formation snapshot are stored in it and not in the journal.

### Write-ordering rules

Durable steps in the coordinator follow five orderings, named F0 to F4 in `crates/roundtable/src/store/orderings.rs`. The common rule is that the journal is written before the database.

- F0. When a member store is first opened, the table's public context is committed before the member takes any part in formation. A later open with a different context is refused.
- F1. The signing intent is journaled before the signer runs. The same step reserves journal space for the matching signed record. Nothing is written to the database.
- F2. After signing, the signed record is appended to the journal, then one database transaction commits the signed PSBT, the outbox row with the exact event bytes, the retained seal and the new journal length.
- F3. An inbound batch is committed in one database transaction: merged proposals, the set of events already seen, relay acknowledgments for owed events, and the cursor. The courier's cursor advances only after that commit.
- F4. A broadcast attempt is recorded before the transaction is handed to the chain backend, so an unanswered broadcast reads as possibly sent.

A write whose outcome is uncertain makes the open store unusable (`LedgerError::ReopenRequired`), and its owner must drop it and open it again. SQLite WAL checkpoints run as a separate maintenance step and never inside an ordering.

### How one tab comes to own a wallet

Ownership is enforced at three levels. The page takes the Web Lock `roundtable-wallet` before it hands the workers their storage ports and holds it until the page goes away. A second tab reports that the wallet is open elsewhere, touches no storage, and reloads when the lock is released (`web/page/src/wasmJsMain/resources/host-port.js`). The host takes the lease of the table catalog when it constructs the workspace, so a second host on the same origin and network fails to start even in a browser without Web Locks. Each coordinator store then takes its own lease as it opens, the command journal has its own lease file, and marker operations take the marker folder's lock.

## Secrets

A member's own keys for a table are all derived from one custody record. The record is 96 bytes and carries the entropy of twelve English BIP-39 words (`web/engine/src/wallet/session/seeded_custody.rs`). In this preview the custody record is an unencrypted file in the origin's private storage (`web/host/src/browser/kotlin/org/roundtable/BrowserPreviewCustody.kt`). Nothing protects it beyond the browser's separation of sites.

| Secret | Where it lives | Stored, and encrypted at rest | Which component can read it |
| --- | --- | --- | --- |
| Recovery words and custody record | A file for each table under `/roundtable/<network>/secret-vault/` | Stored. Not encrypted. | The Kotlin host reads the file and deposits it with the engine for one call. The engine derives from it. The helper worker handles the file bytes. The page main thread sees the words when they are shown or typed. |
| Bitcoin signing keys | Derived from custody at open at `m/48'/1'/0'/2'`. Held in engine memory: a BDK keymap for script multisig, the account key for MuSig2. | Not stored | The engine only. `roundtable` sees a `WalletAccount` trait object. |
| FROST share | Recomputed at open from the DKG host key, itself derived from custody, and the table's public recovery data. Held in engine memory behind `FrostWallet`. | Not stored as a share. During key generation the participant's second-round state leaves the engine only as ciphertext under a key derived from the host key. | The engine only |
| Signing nonces | Opaque objects in engine memory that expose a public half and one consuming signing call. A co-signer's Tally nonces are derived again when needed from the coordination key and a nonce-domain secret. | Nonces are never stored. The nonce-domain secret is stored as a blob, encrypted under a key derived from the coordination key. | The engine holds nonce objects. `roundtable` derives the seeds. |
| Coordination key | Derived from custody. Held in memory by the participant and the member (`SealKey`). | Not stored | The engine and `roundtable` |
| Publisher key | Derived from the coordination key and the identifier of the table's signed intent. Held in memory. | Not stored | `roundtable` |
| Table root | 32 random bytes made by the founder. Each seat receives it encrypted to its coordination key. Kept in the negotiation snapshot in the formation store's database. | Stored. Not encrypted. | `roundtable`. The helper worker handles the file bytes. |
| Formation secret and invitation secrets | Random values made by the founder. An invitee receives the formation secret and its own invitation secret in the invitation. Kept in the negotiation snapshot. A restored table keeps none. | Stored. Not encrypted in the snapshot. | `roundtable`. The page main thread sees invitation bytes when it draws or scans QR codes. |

The engine also derives from custody the keys that encrypt `member-context.v3`, the recovery file of script multisig and MuSig2 tables and the command journal, and the key that authenticates the restore recipe. None of them is stored.

### The nonce-use marker

A MuSig2 or FROST member must never use a secret nonce twice. The member store's journal records which nonce positions are used. The marker is a second record of the same fact, kept where a copy or restore of one table's folder does not reach: one small file per nonce stream in `/roundtable-nonce-markers/`, holding a decimal number that the marker never lowers (`web/engine/src/stored_marker.rs`, `web/engine/src/marker.rs`). Its contract is `NonceMarker` in `crates/roundtable/src/table/nonce_marker.rs`. A claim reconciles marker and journal, moves the marker with a compare-and-swap, and only then appends the journal record. The marker also binds one manifest digest per proposer stream, and ties each local history to a random root kept only in the marker folder. Without an installed marker, nonce streams refuse to open.

The marker detects a table folder that was rolled back, copied or restored on its own, a missing marker, and a marker that disagrees with the journal. These are found before signing. It cannot detect anything that puts the whole browser profile back to an older copy, because the marker folder goes back with it. In that case the only remaining evidence of used positions is the member's checkpoints on the relays. See [Tally](tally.md) and [preview limits](preview-limits.md).

## Flows

Paths below are relative to `crates/roundtable/src` unless they start with another top-level directory.

### An inbound relay event

1. Socket. A relay frame arrives on the browser WebSocket in the app worker (`socket/transport_browser.rs`). The relay hub (`socket/hub`) queues it for its owner. Hub code never holds signing keys and never enters wallet or database locks. Nothing is processed yet.
2. Turn. The Kotlin host asks the engine for a relay turn with a `Relay` envelope request. The engine's relay job (`web/engine/src/wallet/session/relay_delivery.rs`) calls `Member::drive_once` or one of its bounded variants in `table/member.rs`.
3. Outer checks. The courier (`socket/courier.rs`) services each relay in turn under one budget. `socket/event.rs` admits an event only if its size, shape, kind, timestamp window, recomputed identifier, signature and author pass, cheapest checks first. The courier proposes a new cursor but does not store it.
4. Opening. `table/pump.rs` opens each admitted event with `envelope/open.rs`, which verifies the signed inner seal, decrypts its contents, checks the wallet and epoch binding and decodes the padded payload. A turn opens at most 64 events and at most 16 from one publisher.
5. Judgment. The pump checks that the seal's author is a member entitled to send this payload on this stream, resolves the transaction's inputs through this wallet's own view, verifies each incoming signature against that view (`motion/merge.rs` and core's `spend_verification`), and merges what verifies. A received artifact can advance a proposal. It is never treated as this member's approval.
6. Commit. Ordering F3 (`Ledger::commit_inbound` in `store/orderings.rs`) writes the batch in one transaction, and only then is the courier told that the cursor is committed.
7. Reply. The job finishes with a `Relay` response that carries a snapshot of the table. The host collects it by polling.
8. Screen. The host's view model publishes changed values, `BrowserPageBridge` in `web/host` sends each one as a `RoundtableHostToPage` message, and `PageState` in `web/page` keeps the latest of each for the Compose screens.

### A wallet approves a transaction

The first four steps are the same for every wallet kind.

1. The page sends the person's action in an `Act` message. The host sends an `Execute` request that names the command and refers to the live review held in the engine. The review is never taken from the request.
2. The engine admits the command and reserves its record in the encrypted command journal before entering it (`web/engine/src/wallet/session/command_outcomes`). After a crash the record reads as "may have started" and never authorizes replaying the whole command.
3. The engine reads fresh chain evidence for the reviewed inputs from the chain backend and requires a completed wallet sync (`execution/protocol/signing.rs` under the same folder).
4. The engine calls `Member::approve_with_wallet` in `table/member/spending.rs`. The coordinator derives the review again from its stored proposal and the wallet's own input evidence and requires it to equal the review the person saw.

For script multisig the call continues in the same turn.

5. The coordinator requires a fresh chain observation in which the transaction is unconfirmed and its inputs are unspent and actionable, then journals the exact authorization (F1).
6. It gives the engine's BDK adapter the PSBT, the wallet identity, its seat and, for each input, the signing task and the public key it expects. The adapter (`web/engine/src/wallet/signers/p2wsh.rs`) checks the wallet identity, seat and transaction id, checks each input against BDK's own UTXO view, signs with finalization disabled and returns the ECDSA signatures.
7. The coordinator verifies each returned signature against the expected public key and sighash, inserts it into the PSBT, merges, builds the encrypted event and commits F2.
8. The event is queued in the courier. No relay I/O happens until the next relay turn. The outbox row stays owed until every relay in the table's list has acknowledged the event, and a republish sends the same bytes.

For MuSig2 and FROST the same call takes the fixed-session branch, and the script signing closure is not called.

5. One member fixes the signing session in a manifest: the signer groups and the co-signer nonce positions each group uses. That member is the session's proposer and need not be the member who proposed the payment. Every other member approves a manifest it holds (`table/member/fixed_session.rs`).
6. The member's consent is journaled as an exact authorization. The approve command completes when that consent is durably saved, which can be before any partial signature exists.
7. Signing continues over later relay turns (`table/member/tally/signing.rs`, `table/tally_exchange.rs`, `table/tally_signing.rs`). A co-signer opens an exchange with every relay in the table's Tally policy, reads its own latest checkpoint back, reconciles the nonce-use marker with the journal, binds and claims the nonce positions the manifest assigns to it, and publishes a checkpoint that names them. It waits until every relay has accepted that checkpoint and returned it on a second read. Only then does it enter the wallet's signer, one component at a time.
8. Private keys, shares and secret nonces stay in the engine (`web/engine/src/wallet/signers`) behind the traits in `wallet_signer.rs`. The coordinator verifies and saves the public result and queues the approval message through the outbox.

A relay that does not answer blocks step 7, because the exchange needs every relay in the policy.

Broadcast is the same for all kinds. When this device holds a complete transaction, the engine takes fresh chain evidence, the coordinator records the attempt (F4) and hands the transaction back, and the engine sends it through the chain backend outside the member lock and records the answer (`web/engine/src/wallet/session/relay_delivery.rs`, `Member::begin_broadcast_dispatch` in `table/member/spending.rs`).

### Chain state and the displayed balance

1. BDK tracks the agreed descriptors, transactions and UTXOs. The wallet database pins the network, the wallet identity and both descriptors, and they are compared at every open (`web/engine/src/wallet/mod.rs`).
2. Electrum requests run in the app worker through the helper worker's WebSocket. The engine has its own bounded Electrum dispatcher (`web/engine/src/electrum`) with separate connection roles for evidence and for bulk scans.
3. The persistence adapter (`web/engine/src/wallet/db.rs`) writes BDK changes to indexed tables in the same transaction as the wallet's mutation revision and scan metadata. The first-seen wall time of a transaction (`rt_seen`) is recorded separately from its last-seen and last-evicted values (`wallet_observation`), whose high-water mark is `rt_clock`.
4. A scan starts by taking a ticket from the wallet freshness record. When it finishes, its view is adopted only if the wallet revision still equals the one the scan observed. Freshness becomes `Complete` only if the ticket and execution generation still match and the Electrum route has not changed (`web/engine/src/wallet/session/wallet_scan.rs` and `wallet_freshness.rs` beside it).
5. The published view (`published_wallet`) holds the revision, completion time, confirmed and pending amounts, recent activity and the scan's facts: wallet identity, network, covered block and BDK balance buckets. It is written only for the current revision. The display can show the last published view while a new scan runs. Before the first completed scan there is no published view and freshness is `NeverSynced`.
6. Freshness is display state and grants nothing. Payment preparation captures the ticket and checks it again when it binds the payment. Approval and broadcast each take their own fresh chain evidence and require a completed sync.

### Restoring a wallet from recovery words and the table recovery file

1. The person chooses the table recovery file and types the recovery words. The host keeps the chosen file in a staging folder that is emptied at every start.
2. The host asks the engine to turn the words into a custody record, which requires exactly twelve English BIP-39 words. It deposits the record and the file as handles and starts a `SessionLifecycle` restore request.
3. The engine validates before it writes (`web/engine/src/wallet/session/restore.rs`). A script multisig or MuSig2 file is decrypted with a custody-derived key and decoded as the table's public agreement. The seat is the roster entry whose coordination key matches the one derived from the words, and the coordinator checks that seat's publisher key and account key and decrypts the table root from the agreement. A FROST file is not encrypted. It is verified as a signed agreement, and the seat's share is recomputed from the custody-derived DKG host key and the public recovery data in the file.
4. The table's folder must hold no earlier history: no session context, no formation or member store files and no journal generations. The recovery file carries no proposals, approvals or nonce state.
5. The engine writes an authenticated restore recipe (`restore-recipe.v3`) first. It then restores the formation store, publishes the session context, opens the member store and opens the session, in the step order defined by `crates/roundtable-core/src/runtime/installation.rs`.
6. If the restore is interrupted, the host reads how far it got. A restore that may have started is reopened from its recipe and is not repeated.
7. The restored member starts with empty stores. Anything else it later holds arrives through the relay and chain flows above. For chain history the envelope has a `Recovery` scan with a stop gap of 20, 1,000 or 10,000.

Both the words and the file are needed. The roster and the relay lists come from the file.

## Build and test

The toolchain is Rust 1.85.0 (`rust-toolchain.toml`), JDK 17, Node.js 22.13 or later, Python 3, clang with llvm-ar, and `wasm-bindgen-cli` 0.2.127. The scripts in `scripts/` do the following.

- `build-web [output]` builds the engine for `wasm32-unknown-unknown` in release mode with local path prefixes remapped, runs `wasm-bindgen`, instantiates the result under Node to catch unresolved imports, builds the QR reader, runs the Gradle tasks for the page and the host, stages the worker scripts (the two `helper.js` files become `fs-helper.js` and `net-helper.js`), and calls `web/page/hosting/make-folder.sh --release`, which copies only named files into an empty output folder and adds `vercel.json`.
- `serve-web [dir]` serves a built folder on port 8611 through `tests/browser/serve-page.mjs`.
- `check-dependencies` reads `cargo metadata` for the root workspace, the engine and the QR reader. It requires every package that is not a path dependency to come from the public crate registry and, for the engine, pins the versions of the wallet, Electrum, Nostr, MuSig2, ChillDKG and SQLite crates and asserts that `bdk_electrum` is absent.
- `test-wallets [bundle] [SCRIPT_MULTISIG|MUSIG2|FROST] [quorum]` builds the regtest fixture runner (`tests/fixtures/runner`) and runs `tests/browser/payment.mjs` once per wallet kind against a built bundle.

| Tier | Where | Command | Run by CI |
| --- | --- | --- | --- |
| Core unit tests | `crates/roundtable-core` | `cargo test --locked -p roundtable-core` | Yes |
| Coordinator tests | `crates/roundtable` | `cargo test --locked -p roundtable --features test-support --lib` with a module filter | Only the module `table::negotiation::frost::tests` |
| Engine tests | `web/engine/tests`, native tests that include browser-only sources by path: marker rules, the BDK persistence adapter, a ChillDKG participant vector | `cargo test --locked --manifest-path web/engine/Cargo.toml --tests` | Yes |
| Worker tests | `tests/browser/worker` | `node --test tests/browser/worker/*.mjs` | Yes |
| Kotlin tests | Test source sets of `web/contract`, `web/src` and `web/page` | No script or workflow runs a Gradle test task | No |
| QR reader tests | `web/page/qr-reader` | Cargo in that crate | No |
| Browser payments | `scripts/test-wallets`, with Bitcoin Core, electrs, a Nostr relay, Chrome and Tesseract as described in the README | `./scripts/test-wallets dist` | No |
| Website tests | `website/tests`: the landing page's scripts, and that the documentation pages match `docs/` | `node --test tests/*.test.mjs` from `website/` | Yes |

CI has two workflows. `.github/workflows/browser.yml` runs on every push and pull request that changes anything other than `website/` and the website workflow file. It runs `check-dependencies`, the three `cargo test` commands above, the Node worker tests and `build-web`. `.github/workflows/website.yml` runs the website tests when `website/` or `docs/` changes. Neither runs a formatter or lint step, Gradle tests or browser payments. The end-to-end payment flows, including reload, restore and all three wallet kinds, are run only locally.

## Where things are

| Path | Responsibility |
| --- | --- |
| `crates/roundtable-core/src/negotiation/` | Formation messages, canonical codec, selection rules, FROST transcript validation, the public recovery agreement |
| `crates/roundtable-core/src/motion/` | Signing protocol values: nonce windows, manifests and approvals (`sign_protocol.rs`), signing layout, and the Tally values (`tally_*.rs`) |
| `crates/roundtable-core/src/spend_verification/` | Descriptor and previous-output admission, public signature checks, public MuSig2 and FROST sessions, aggregation |
| `crates/roundtable-core/src/store/` | Record types and state folds for journal records, including Tally's. No storage. |
| `crates/roundtable-core/src/runtime/` | Effect, lane, stage and installation accounting, and the nonce allocation, claim, evidence and retirement sequences |
| `crates/roundtable-core/src/app/` | Command values, snapshots, file framing, and the app envelope (`bridge/envelope.rs`) |
| `crates/roundtable/src/crypto/stream.rs` | Stream keys for the table and formation streams, the publisher key type and the outer relay-event signer |
| `crates/roundtable/src/envelope/` | Build the member seal, encrypt it and sign the outer event (`build.rs`); open and verify (`open.rs`); payload encoding (`payload.rs`) |
| `crates/roundtable/src/socket/` | Relay transport: hub (`hub/`), browser WebSocket (`transport_browser.rs`), courier, outbox, event admission |
| `crates/roundtable/src/store/` | Lease, SQLite schema and open rules, protected journal and its checkpoints, blobs, the F0 to F4 orderings |
| `crates/roundtable/src/table/negotiation/` | Formation: the participant, its session snapshot, the formation lanes and table root delivery (`carrier.rs`), FROST formation |
| `crates/roundtable/src/table/member.rs`, `table/member/` | The formed member: its coordination key and seal signer, the drive loop, spending (`spending.rs`), fixed sessions, Tally (`tally/`) |
| `crates/roundtable/src/table/pump.rs` | One inbound turn: open, judge, merge, commit |
| `crates/roundtable/src/table/tally_exchange.rs`, `tally_signing.rs`, `tally_delivery.rs`, `tally_chain.rs` | Tally's live protocol: relay exchange, signing gate, delivery, chain view |
| `crates/roundtable/src/table/nonce_marker.rs` | The nonce-use marker contract |
| `crates/roundtable/src/wallet_signer.rs` | Wallet capability traits for MuSig2 and FROST signing and for the private participant in FROST formation |
| `crates/roundtable/src/browser_files/`, `crates/roundtable/src/platform/browser.rs`, `crates/roundtable/js/` | The file bridge to the helper worker and the operating-system shim over it |
| `web/engine/src/app_calls.rs`, `host_calls.rs` | Entry points for envelope requests and for the host's own services |
| `web/engine/src/wallet/session/` | Table sessions: commands, custody (`seeded_custody.rs`), scan jobs, review, recovery (`recovery.rs`, `restore.rs`), the table folder layout (`table_home.rs`) |
| `web/engine/src/wallet/signers/` | BDK P2WSH signing, MuSig2, FROST and private ChillDKG participant transitions |
| `web/engine/src/wallet/db.rs` | BDK changeset persistence in the wallet's own SQLite database |
| `web/engine/src/electrum/`, `wallet/electrum_transport/`, `browser_net/` | Electrum dispatcher, connection roles, the blocking socket bridge |
| `web/engine/src/storage/` | SQLite VFS over the file bridge |
| `web/engine/src/stored_marker.rs`, `marker.rs` | The browser's nonce-use marker |
| `web/engine/worker/`, `web/engine/js/` | Worker scripts and both sides of the network bridge |
| `web/host/src/common/`, `web/host/src/browser/` | The host's shared code (workspace, catalog, scheduler) and its browser adapters (file classes, engine jobs, page bridge, preview custody) |
| `web/contract/src/commonMain/` | Page messages, screen state values, the Kotlin envelope codec |
| `web/page/` | Browser entry point, page JavaScript, page state, QR reader, hosting scripts |
| `web/src/` | Shared Compose screens |
| `tests/`, `scripts/` | Browser harness and regtest fixtures; build, serve, dependency check and wallet test scripts |
| `website/` | The documentation website: the landing page, the developer pages built from `docs/`, and the packager that adds a pinned wallet build |

## Words with more than one meaning

| Word | Meanings in the code |
| --- | --- |
| motion | The code name for a proposal: one proposed spend, identified by its unsigned transaction id. Engine and screen code call the same thing a payment. |
| lane | A `CommitLane` in `crates/roundtable-core/src/runtime/lane.rs`, a dispatcher slot for one history or wallet store. The journal completion lane in `crates/roundtable/src/store/journal_worker.rs`, a reserved writer. A `Lane` in `crates/roundtable/src/socket/lane.rs`, one relay connection. The setup and control lanes of formation transport. A `Lane` in the host's `RoundtableWorkScheduler.kt`, an admission queue for relay or chain work. |
| proposer | The member who first proposed a payment (`proposer_slot` in a proposal's header). Also the member who fixes one key-path signing session in a manifest, who can be a different member. |
| worker | A browser Web Worker: the app worker or the helper worker. In Rust comments, a unit of background work that is a thread in a native build and a queued or inline effect in the browser. |
| host | The Kotlin host program in `web/host`. In the Rust crates' comments, whatever application embeds the library and supplies storage, time and the marker. The FROST DKG host key, a per-table key derived from custody. |
| native | In engine and host code, the Rust engine's own jobs and effects, even in the browser (`native_task.rs`, `NativeSession`). In the `roundtable` crate's comments, a build that is not for `wasm32`. |
| session | An open table in the engine (`BrowserTableSession`). The formation `Session` in `table/negotiation/session.rs`. A key-path signing session fixed by one manifest. The public `Session` values for MuSig2 and FROST in core's `spend_verification`. |
| checkpoint | A Tally checkpoint that a member publishes to relays. A generation of the protected journal. A SQLite WAL checkpoint. A BDK chain checkpoint (`wallet_checkpoint`). |
| slot | A seat index (`my_slot`, `proposer_slot`). The relay address of one member's Tally checkpoint (`CheckpointSlot`). A preallocated file under a store's `slots/` folder. |
| recovery | Restoring a wallet from recovery words and the table recovery file. Re-reading relay history (`socket/recovery_schedule.rs`). The first phase of a Tally exchange. A `recovered` authorization, which records that this key signed before and is not consent. |
| journal | The protected journal of a coordinator store, also called the latch log. The encrypted command journal in the engine. SQLite's own rollback journal file. |
| seal | The inner signed event of an envelope. `SealKey`, the code name of the coordination key. A formation that has ended at a seat is "sealed". `recovery::seal` encrypts a recovery file. |
