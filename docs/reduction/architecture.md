# Where the 40,000-line target would have to come from

The integrated release at `b37564a` measures 87,162 production Rust lines in the coordinator. The original working budgets leave the largest gaps in the table and storage modules. Counts use the same syntax-tree method across revisions.

| Coordinator area | Current lines | Working budget | Remaining difference |
| --- | ---: | ---: | ---: |
| Table and member coordination | 34,242 | 16,000 | 18,242 |
| Durable storage and projections | 33,620 | 14,000 | 19,620 |
| Relay and WebSocket transport | 12,781 | 6,500 | 6,281 |
| Public motion checks and remaining modules | 6,519 | 3,500 | 3,019 |
| **Total** | **87,162** | **40,000** | **47,162** |

## Supported versions

This is the first release. Only current producers and consumers, including those used on restore, define the supported formats. A format version or domain tag that protects the current protocol still serves a purpose. A decoder, data conversion or API adapter whose only caller is an older development version can be removed. Tests for current same-version recovery, canonical encoding, interrupted decisions and exact nonce-use evidence remain part of qualification.

The current formation writer seals an agreed configuration in the same commit as its final evidence. The integrated build removed the reopen-time repair that truncated an old formation history at an earlier certificate, reconstructed a seal and filtered its pending carriers. A protected decision or FROST certificate surviving an interrupted current write still drives recovery. Receipt proofs remain durable and authenticated; their in-memory index is built from the proofs when the wallet opens. Closure receipts follow the same ownership rule: the protected record supplies the ID. A checkpoint does not promote identities or sequence numbers from SQLite. [Formation source changes](../../build/reduction/a7b7887/rollback.json) · [Notice injection and rollback](../../build/reduction/8c4d0fe/notice-test.log)

## Retire the alternate threshold backend

The first isolated compiler probe removed the older nonce-offer publication and selection paths and required the protected Tally policy at their boundary. A wider probe also removed synchronous fallback paths for producing proposer and co-signer results. It preserved the selected Tally flow’s consent preparation, private execution, verified approval publication and own-use recording. Both probes compiled the release Wasm engine. Across the wider experiment, 573 lines disappeared from the changed function bodies, and 42 more functions totaling 972 lines became compiler-dead on the browser target. The wider result includes the narrower probe. A real deletion needs a browser run and a migration of applicable tests before any of these 1,545 lines can be claimed.

Of 110 test definitions in the three old fixed-session scenario files, 88 directly or indirectly used at least one of six legacy offer methods through a same-file helper. Fifty-six called a method directly. The scan followed unique local function names and recorded source locations. It leaves cross-file helpers, trait dispatch and same-name ambiguity for source review. Some cases verify behavior the preview still needs, including recovery of independent proposal roots and safe handling of exhausted windows. Move those assertions to real Tally members. Retire cases whose sole contract is the old offer format. Keep the common allocator, host-marker ordering, FROST custody and signature verification throughout. [Legacy call inventory](../../build/reduction/b3ae9fa/legacy-fixture-uses.json) · [Compiler probe](../../build/reduction/b3ae9fa/legacy-private-scope.json)

A dedicated native build of the guarded probe at `0b67ce6` ran all 88 cases identified by the source inventory. Eighty-five failed under their normal invocation. All three opt-in cases also failed when explicitly enabled, including the multi-input Bitcoin Core case. The old-offer positive control refused the operation as expected. Nine cases first failed in the helper that built a completed FROST payment and eight in a shared relay fixture. The useful migration unit is often one real Tally setup shared by several policy, delivery or recovery assertions. Five migrated cases in `95a6214` and `b7fa50a` now pass with the older protocol disabled. The independent legacy publisher and synchronous private paths remain subjects for removal. The automatic legacy warmup was removed in `40b1c02`. [Build identity, outcomes and first assertion sites](../../build/reduction/0b67ce6/fixture-impact.json)

## Which signing widths the browser actually admits

Creation and invitation admission use the same per-wallet quorum check. Opening saved session metadata calls it again, and restore checks the encoded session context before committing a recovery recipe. The software browser therefore admits at most five seats through these paths. The core signing layout also accepts larger n-of-n MuSig2 profiles. A twenty-seat fixture exercises that library contract. It does not establish a twenty-seat browser requirement. [Creation](../../web/engine/src/wallet/session/creation.rs) · [Invitation admission](../../web/engine/src/wallet/session/invitations.rs) · [Session decoder](../../web/engine/src/wallet/session.rs) · [Restore](../../web/engine/src/wallet/session/restore.rs)

For a 32-input payment, the signing layout below counts public nonce references from other seats across all eligible groups containing the proposer. MuSig2 has one group. FROST chooses the remaining threshold minus one seats from the remaining roster. These are possible full-group layouts, before the wallet considers which members have available supply. [Signing layout](../../crates/roundtable-core/src/motion/signing_layout.rs)

| Table | Groups | Non-proposer nonce references |
| --- | ---: | ---: |
| MuSig2 2-of-2 | 1 | 32 |
| MuSig2 3-of-3 | 1 | 64 |
| MuSig2 5-of-5 | 1 | 128 |
| FROST 2-of-2 | 1 | 32 |
| FROST 2-of-3 | 2 | 64 |
| FROST 3-of-5 | 6 | 384 |

The supported 3-of-5 FROST wallet still needs bounded multi-group verification. A proposed removal of paging or fragmentation needs evidence at six groups and 32 inputs, alongside offline co-signers and late contributions. Lowering the seat limit alone gives no measured source reduction.

## One authority for a persisted fact

The operating wallet has an exclusive SQLite projection and a separately bound protected journal. A SQLite transaction commits a received proposal, its checked public evidence, relay obligations and the matching receive progress together. A private decision or nonce entry must retain its original identity after an ambiguous write or a restart. The two stores serve different purposes, but several paths still maintain the same fact in both.

The inbound-batch change preserved the transaction boundary while removing seven wrapper interfaces. The signing-evidence change traced a second SQL table all the way to the protected evidence for the same transaction. The global SQL scan, per-input mirror writes and fresh table could then be removed together. The ledger-revision watermark still detects rollback. For the reverse outpoint index, compare every indexed outpoint with current admitted PSBTs for multi-input payments, replacements, private draft discard, settlement and reopen before making the index rebuildable. [Payment persistence audit](../../build/payment-persistence-audit/audit.md) · [Inbound transaction](../../crates/roundtable/src/store/orderings.rs)

The bounded replay candidate traces an outbox page through the store into the courier. The payment query already restricted proposals to active, due rows, but each event ID led to two new SQL statements to load the envelope and determine its publication purpose. A materialized, size-limited list of due IDs can fetch the exact bytes and optional pending maintenance generation in one statement. The 64-row comparison exercised exact receipts, ordering, exclusion of resident IDs, maintenance expiry, oversized unpaid rows and malformed route hashes. The separate check of whether a resident payment may still publish remains important. [SQL comparison](../../build/reduction/ecb75be/page-comparison.json)

The first Tally supply handoff consists of two signed events. Separate relays acknowledging different members of the pair used to credit one logical offer. A real receiver lacked any usable positions until it had both the offer and its checkpoint. The candidate queries both exact receipt sets under the current ordered routes in one batch, including event-specific durable acknowledgments after the outgoing rows are cleared. Restart coverage exercises both arrival orders. [Receipt regression](../../build/reduction/91bb30e/exact-supply-handoff-before.log) · [Receiver test](../../build/reduction/91bb30e/offer-head-peer-check.log)

## Admission receipts across a live commit and database recovery

A new authenticated proposal formerly encoded its evidence bundle three times and decoded its threshold manifest six times before returning the protected ticket. Restarting with that ticket decoded the same manifest four times. The admission candidate derives the protected ticket and physical file from one validated bundle, using the same core blob encoder as installation. On reading the file it checks canonical CBOR, PSBT and input evidence, the exact inner seal, the protected digest and the manifest identity. Only the admission module can construct the resulting receipt. Repeating an in-memory check of those same immutable fields had been the only way to enter a second capacity-recovery branch.

The SQLite transaction still checks the live proposal, retained seal, memo, member, source and preserved signature cells before inserting its receipt. Reopen checks the same material and also validates the existing receipt row. It may reconstruct missing material from the protected object. Conflicting metadata or an altered original fails verification. These checks do not grant consent or enter a signer. On the measured reference and candidate, the four canonical script and fixed-session bundles with and without a prior local proposal had identical bytes. The direct tests inject missing rows, altered seals and conflicting motion data. [Measurement](../../build/reduction/5ca5c4c/comparison.json) · [Source totals](../../build/reduction/68d53ce/line-counts.json) · [Crash and recovery corpus](../../build/reduction/68d53ce/native.json)

## Removing the pre-Tally backend

At `5192fb0` the standalone browser release builds after physically removing legacy offer ranking and promotion, the synchronous private signing permit, and the legacy proposer publication path. The common nonce allocator and current wallet signing, consent and public verification remain. This candidate saves 1,524 coordinator production lines on its own parent. Its 308 native compiler diagnostics name 142 fixture functions. Some construct only the retired protocol. Others still test crash recovery, exact signer consent, nonce-use evidence, and large public-verification jobs that the current protocol also needs. Port those assertions through an executable current fixture before integrating the deletion. [Fixture inventory by file and function](../../build/reduction/5192fb0/native-fixture-inventory.json)

The next cut at `b4852d8` removes the synchronous approval repair and proposer preparation reached only through fallback branches. Its combination with the integrated receipt correction measures 86,631 coordinator lines. On a separate diagnostic checkout, each unported test helper records its identity and stops immediately on entry. Each affected function lives exclusively in test code, and the per-file production line maps match exactly. A passing probe result requires that the original test ran without reaching a replaced body. This exposed one indirect dependency from two current public verification tests on the old test signer helper. The migrated helper calls the same one-use wallet signing primitive as before. A separate current approval-recovery case timed out in fixture storage on the shared device and passed with the same fences on a disposable RAM volume. The ordinary native test build remains the integration criterion. [Current compiler inventory](../../build/reduction/c3389fe/native-fixture-inventory.json) · [Diagnostic inventory](../../build/reduction/324f937/diagnostic-only-test-bodies.json) · [Recovery rerun](../../build/reduction/324f937/staged-recovery-ram.log)

## Separate a browser write from authority to continue

On the production Wasm target, dispatching the platform worker request runs the operation synchronously and leaves its result in a one-result slot. The file bridge can wait for a separate JavaScript helper. A wallet can still disappear between the durable write and adoption of the result. Native fixtures also exercise a real background writer. This makes the adoption boundary a viable target for shared implementation across store jobs. Cancellation before entry, cancellation after an invoked write, loss of a completion receipt, changed owner, and reopen with the same signed record have different outcomes and must remain observable.

The two preparation roles now share append validation and reservation. The next comparison should exercise allocation, evidence-of-use and approval publication with the same event trace for write requested, write completed, original-owner check, adoption, private entry and publication. Keep the original slot and deadline with the operation. Consolidate a stage only when the same trace still produces the same stored record, private-entry count and accepted network output. [Platform worker](../../crates/roundtable/src/platform/worker.rs) · [Protected write worker](../../crates/roundtable/src/store/journal_worker.rs) · [Preparation comparison](duplication.md)

Five diagnostic native scenarios traced which live resources coexisted during assertion-bearing signing, owner loss and receipt recovery. The exchange remained live alongside a reconciled or reserved vector. The private attempt could coexist with a durable entry receipt or with an observed domain. Confirmation also appeared alone. A replacement for these option fields must represent those combinations and keep the exact owner and deadline through adoption. Sampling at poll and observation boundaries cannot establish all legal internal states. [Ownership observations](../../build/reduction/3d9ba18/signing-ownership.json)

## Scope of the evidence

The browser-configured source count, visibility experiment and duplication scan test three different hypotheses. Their estimates overlap. The signed-policy and funding checks establish that supported software wallets still operate after each qualified deletion. The [rollback index](index.md) records measured source changes and links the individual verification results. The remaining budget is a design target, and its feasibility still depends on substantially smaller replacements for live behavior.


## Transaction signing history

At `882cd89` each transaction with current authorization contributed three checkpoint entries. One stored the full authorization, a second stored its most recent journal record, and a third repeated its outpoints with the furthest state reached. Every current approval producer already supplies the exact transaction and the review that authorized it. The two threshold authorization records also replay through this same authorization reducer.

At `6ae9afa` there is one entry per authorized transaction. It retains the current review and inputs alongside the furthest signing state reached. After a release and a fresh review, the wallet can owe a new completion receipt while still remembering the prior signature. A retry rechecks the capacity reserved for that receipt. Settlement removes the entry. The 32-input regression reopens this state after compaction, checks the original coins and rejects both a changed input and a checkpoint claiming less progress than the current review. [Signing history](../../crates/roundtable/src/store/proposal_journal.rs) · [Current candidate tests](../../build/reduction/42c3d8e/native.json)

The formation store has two rows with distinct write frequencies. One holds signed evidence and the other holds the delivery schedule. The current writer commits both in one SQLite transaction. The candidate creates both tables with the rest of the database and reads the pair in one query. A wallet with neither row can begin formation. A missing half refuses reopen. Delivery retries still avoid rewriting the evidence. The FROST fault test rolls back both current SQLite rows and verifies that the protected certificate restores the seal. [Formation results](../../build/reduction/f500a9f/native.json)


A native comparison replayed the same approvals, signatures, releases and fresh approvals on the old and new journal. With 65 transactions of 32 inputs each, the canonical checkpoint fell from 710,485 to 261,661 bytes. Both versions reopened every original outpoint, retained the release evidence and reserved exactly 89,505 bytes for the pending signed receipts. A single 32-input transaction fell from 9,557 to 4,541 bytes. These are encoded checkpoint sizes for synthetic histories. [Measured sizes and reserves](../../build/reduction/6ae9afa/checkpoint-comparison.json)


## Wallet profiles and the public Bitcoin projection

The webapp creates and restores HD P2WSH, MuSig2 Tally and FROST Tally. At `6a0b202` the protocol admits those same profiles. P2WSH and MuSig2 use their operating wallet descriptors for the negotiation projection. FROST retains its distinct group-formation and recovery checks. All five standard recipient script categories remain available, including P2TR. The public account wire layout no longer has a fixed-key variant or fields for counting fixed-key peers.

A comparison between `83aa0cc` and `5496204` covered all six P2WSH and MuSig2 quorum choices, both key orders, both branches and indices 0, 1 and 42. All 72 output and witness script pairs matched. Serialized sizing PSBTs matched byte-for-byte in all 24 cases, including 32-input payments and Taproot recipient support. P2WSH descriptor spelling and expression order now follow the operating wallet. The descriptor length was the same in every case. The browser payment receipts cover the integrated HD projection at `6a0b202`. [Comparison measurements](../../build/reduction/5496204/public-policy-comparison.json) · [Current-profile payments](../../build/reduction/6a0b202/regtest.json)

The combined threshold candidate removes the persisted boolean that formerly authorized selection of an older signing executor. Entry through either current local preparation or public recovery checks the current manifest version. Replayed acts still bind the exact protected allocation, configuration, owner and signed manifest. Recovered public evidence still has to account for claims before its result can be released. Its source count and diagnostic run are recorded separately from verified releases. [Focused public and private checks](../../build/reduction/96b3a52/focused-runtime.json) · [Open fixture inventory](../../build/reduction/96b3a52/native-fixture-inventory.json)


## Current signer and public recovery fixtures

The private host records consumed nonce bits independently of the journal. A host-side write can succeed before the journal records the exact allocation owner and transcript. At `1f4968b` the physical crash fixture uses the same staged claim and reconciliation workers as the wallet. It stops a child after each host write and after each journal receipt. The three-input MuSig2 case uses one window. The FROST case crosses a 32-position window into a second four-position window. An unmatched host write becomes unavailable on reopen. Only an already-recorded claim can resume its original context. Reopening after compaction retained the same result.

The publication fixture starts with an already-signed real Tally approval and stops at four durable boundaries for each scheme. Retry retained the original seal when it was present, produced exactly one delivery obligation, and preserved window state, signature bytes and signing-file count after a checkpointed reopen. The complementary public-recovery matrix stops at three points from both prepared and unprepared snapshots and compares the exact original inputs and consent. These runs use isolated test homes, actual local workers and Bitcoin cryptography. The unported test bodies were explicitly fenced in the diagnostic build. [Physical crash cases](../../build/reduction/1f4968b/native.json) · [Public recovery cases](../../build/reduction/72a6801/recovery-cases.json)
