# Where the coordinator code lives

Scope: the standalone RoundTable browser preview. The baseline for this map is `7353273`. Counts are production Rust source lines. Groups use directory and file names, so a row can contain several responsibilities. The shared protocol crate, wallet engine, Kotlin and dependencies are outside this table.

| Coordinator source group | Lines | What to investigate |
| --- | ---: | --- |
| Table member, excluding its Tally files | 13,703 | Member construction, formation, proposal review, dispatch, decline and reopen. Separate the old direct member's formation branches from the negotiated owner's obligations. |
| Table member Tally files | 7,521 | Outgoing nonce supply, policy changes, private entry and public completion continuations. Compare supply, policy and approval turns by their observed effects. |
| Table negotiation | 6,632 | Invitations, admission, refusal, operating configuration, FROST DKG, completion and public archive restore. |
| Other table modules | 12,167 | The incoming message pump, fixed signing/proposing, notices, relay transfer and lifetime management. Trace ingestion separately from private authorization. |
| Store files named Tally | 5,524 | Checkpoints, inventory, projection, notice and session evidence. Identify which lookups verify current storage and which cache public data. |
| Store files named fixed, proposer or nonce, outside the Tally group | 8,834 | File and journal reservation, exact claim, verified output and publication. Measure duplicated step orchestration while preserving ownership of pending work. |
| Remaining store | 22,398 | Proposal journal, SQLite, recovery, admission budgets, delivery and replay. Distinguish authoritative facts from projections and performance indexes. |
| Socket hub | 4,127 | Shared connections, limits, subscriptions, scheduling and backpressure. |
| Socket outside hub | 9,258 | Courier, incremental history, event intake, outbox and transport. Measure the overlap between relay-level retry and payment-specific progress. |
| WebSocket utilities | 831 | URL boundaries, deadlines and native DNS. |
| Motion | 3,287 | Proposal admission, checked operands, signature verification and aggregation contexts. |
| Remaining coordinator modules | 3,605 | Platform adapters, addressing, envelopes, clocks, crypto and wallet traits. |
| **Total** | **97,887** | **Net reduction needed to reach 40,000: 57,887.** |

The baseline syntax-tree recount identifies 3,811 coordinator functions/methods in production code. A method-name search alone is insufficient for traits, macros, callbacks and exported APIs. The independent [source counter](../../tools/reduction/count_rust.py) reproduces the 97,887 baseline exactly without a list of historical exceptions. It follows Rust modules (including inline parents and explicit paths), handles test and test-support conditions, and reports any source files it cannot classify. Compare the same script on both revisions.

## Design budget

These are working budgets to guide experiments. They do not describe verified removable lines.

| Area | Starting lines | Working budget |
| --- | ---: | ---: |
| Table | 40,023 | 16,000 |
| Store | 36,756 | 14,000 |
| Socket and WebSocket | 14,216 | 6,500 |
| Motion and remaining modules | 6,892 | 3,500 |
| **Total** | **97,887** | **40,000** |

## Evidence and experiments

1. **Eliminate abandoned writers and consumers.** Search from creation, transport, incoming proposals, approval, decline, retries, broadcast and recovery. Confirm each unused read/write with its callers and retry behavior. The first completed example is the discarded deferred-control timestamp. [Rollback index](index.md)
2. **Consolidate duplicate public transaction validation.** The MuSig2 and FROST admission implementations independently deserialized the PSBT, checked transaction identity and unique inputs, resolved local coins, checked signatures, canonicalized metadata and verified the final witness. The FROST byte-size guard and the two wallet policies' review methods differ. A shared implementation must preserve those differences. Their broadcast candidate drivers also have near-identical prepare/revalidate/handoff sequences. Preserve three-second expiry, history identity, pause and lifecycle generations, re-observation and the durable-before-send handoff. [Key-path checks](../../crates/roundtable/src/motion/key_path.rs)
3. **Remove a whole formation implementation by tracing constructors.** `Member::negotiate` installs `Some(Owner)`. In the baseline the only `negotiation: None` member initializer is in `tests/support/member_setup.rs`. Several member and engine methods still select relay publication or notice handling for the direct, unnegotiated owner. This is an opportunity to remove an entire mode. First move representative tests that exercise *present-day payments* onto negotiated setup, including reopen and cancellation. Follow storage handoff, retained public service and incoming legacy wire admission separately. A single supported constructor does not establish that every function named formation is obsolete. [Negotiated owner](../../crates/roundtable/src/table/member/negotiated.rs) · [Direct fixture](../../crates/roundtable/tests/support/member_setup.rs)
4. **Reduce the number of independently resumed payment operations.** Trace the table's Tally approval, policy and supply turns side by side with their store workers. A shared sequence needs one owner, a bounded poll, durable evidence of ambiguous writes, and verification at adoption. Distinguish jobs that can repeat a read from jobs that may enter a private signer once. Prototype behind a differential trace of emitted writes, publications and signer invocations. Preserve funding/chain freshness, current peer observations and public completion after owner loss. [Tally member](../../crates/roundtable/src/table/member/tally.rs) · [Approval and completion](../../crates/roundtable/src/table/member/tally/signing.rs)
5. **Reduce persistence and transport together.** Start from the exact signed object, locally authorized obligation, relay-set identity, acknowledgements, and safe-to-advance receive cursor. Consolidate producers and consumers of the same fact, then delete the redundant state. A logical message and a specific encrypted relay event have different acknowledgement semantics. Keep retry under resource pressure, multi-relay partial failure, unavailable history and restart coverage. [Payment audit](../../build/payment-persistence-audit/audit.md)

A smaller file count or a smaller release binary is not a source-size result. Each experiment records net production code in the coordinator and collateral changes in core and engine. Implementations that need the original decisions duplicated somewhere else are poor candidates. Revisit the allocation above as tested replacements provide actual costs.

## Reproduce the counts

The optional audit script requires Python 3.11+, `tree-sitter==0.27.0` and `tree-sitter-rust==0.24.2`. From the repository root run:

```sh
python3 tools/reduction/count_rust.py crates/roundtable crates/roundtable-core web/engine
```

Add `--json` for per-file counts. Counts span possible production configurations across targets. They measure source maintenance and do not estimate runtime coverage. Flag any unlinked source for inspection before accepting a reduction. At the starting commit the counter measured 97,887 coordinator, 25,981 core and 45,907 engine lines with zero unresolved files. After `0292c45` the counts are 97,765, 25,981 and 45,659 respectively.

## Proposal behavior to retain

The engine has six recorded commands in [the app contract](../../crates/roundtable-core/src/app.rs). A successful payment covers only prepare and approve. Exercise each path through the wallet that actually offers it.

| Behavior | Evidence required before collapsing the owning state |
| --- | --- |
| Prepare payment and replacement | Local inputs really belong to the table, amount and change match, and replacement review binds the intended parent. A replacement requires a fresh approval. Exercise overlapping input sets. |
| Approve | Script uses BDK, threshold wallets bind a signer set and nonce state. A stale review, absent participant, consumed nonce or stale chain cannot become approval on retry. |
| Decline | Distinguish discarding an unshared draft from issuing an authenticated refusal. Reopen with that refusal pending; a late valid chain spend is still displayed. |
| Resume | Resume the original local intent or eligible public work. A saved operation must not cross a later pause or make a new private signer entry. |
| Republish | Reuse the authenticated original, record a new wrap only when permitted, and attribute acknowledgements to the correct relay set. |
| Arrival, confirmation and restore | Deduplicate received artifacts, preserve deferred intake and cursor order, and recover the same wallet and confirmed balance in an independent profile. Discovery of an on-chain payment conveys no new local consent. |

There are nine current wallet/quorum combinations. The [qualification record](verification.md) distinguishes full regtest workflows from store/native regressions. Additional command combinations remain open until they have equivalent end-to-end or differential evidence.

### First structural removal: direct formation and its parallel notice service

There are **5,760 gross coordinator lines** in the member root, formation, member formation delivery, member cancellation, delivery, notice, invitation, store formation delivery and store cancellation files combined. This includes required functionality. The retireable fraction needs a measured replacement. The browser owner simplification is already recorded in the rollback index; its 248-line saving belongs to the engine.

The production constructor writes `Some(Owner)`. The previous fixture was still able to construct `None`, send direct JOIN/ROSTER messages and reopen the old wallet without a negotiated participant. This made genuinely live proposal tests depend on retired formation code. Migrate those tests onto real negotiation or portable restore using fresh stores and private fixture keys. Preserve the assertions for authenticated input, refusal, overlap, repair, pause/resume, late chain evidence and restart. Retire tests purely about obsolete wire formats only when rejection at untrusted entry points has its own coverage.

For the browser, registration and reconciliation return the same complete result after the participant is reconciled. Retirement transfers the stopped participant before the destination can drive its public messages. Keep that ordering across crashes and check the FROST conflict path. For the coordinator, inspect both ordinary drive and the retained Tally receive worker before deleting the direct formation branch in the receive loop. Preserve the negotiated projection into current member status, verified roster, certified wallet policy and original refusal evidence.

A code search at the baseline found 62 `Group::new` occurrences across ten source files. That is a search inventory, not a test-coverage count. Group tests by behavior and move each operating-wallet family in a separate commit. Once the last live caller is gone, remove the parallel owner and its transitive implementations together; moving them behind test configuration would leave their maintenance burden in the repository.

### Registry ownership and startup

The web host enumerates every catalog entry, including retired and pending installations, on startup to gather public agreements for `browser_reconcile_wallet_registry`. Its consumer resolves fingerprints written by the older registry. P2WSH still **writes** such a fingerprint and a resolution on current activation. MuSig2 writes the canonical ranged-policy claim. FROST checks both its script identity and verified recovery material in a separate protected claim. Removing the startup scan alone would leave a crash between the P2WSH writes capable of blocking a later MuSig2 activation.

The candidate cut is to give P2WSH one atomic canonical claim, retain MuSig2's aggregate-key identity and FROST's final-proof checks, then remove the historical resolution writer, startup enumeration and its host bridge. Test idempotent reopen and restore for the original owner, aliases for identical wallet scripts from another table, and a storage failure after the protected claim but before the local projection. Older ambiguous owners must fail closed if encountered. Browser recovery with an independently verified public agreement remains a separate live feature.

## Measured checkpoint `9f99c13`

The standalone coordinator contains 95,102 production Rust lines in 282 production source files. The counter resolved every source file. The original module budgets still apply.

| Source area | Baseline | Current | Removed |
| --- | ---: | ---: | ---: |
| Table | 40,023 | 37,777 | 2,246 |
| Store | 36,756 | 36,341 | 415 |
| Socket and WebSocket | 14,216 | 14,216 | 0 |
| Motion and remaining modules | 6,892 | 6,768 | 124 |
| **Total** | **97,887** | **95,102** | **2,785** |

Table and store together account for 74,118 lines. The largest remaining individual modules are fixed signing sessions (3,100), the relay courier (2,604), storage admission (2,557), socket hub service (2,168), the member root (2,102), Tally signing (2,087), storage orderings (2,057) and the proposal store (2,056). These are module sizes. Each includes behavior exercised by the preview. The remaining target gap is 55,102 lines.

## Relay history readers after `9a96e55`

The coordinator now has 36,957 lines in table code, 35,731 in storage, 13,385 in socket code, 831 in WebSocket helpers and 6,757 in all remaining areas. Total production Rust is 93,661. Runtime storage and table handling together account for 72,688 lines.

There are two implementations for reading older Nostr relay events. A formed wallet passes the verified member publisher roster into `Courier::new`. Two or more authors select `IncrementalRecovery`. Every advertised wallet has at least two distinct publishers. Setup, control and memberless refusal have a single author per route, but both formation constructors explicitly install scoped incremental readers before polling. The initial operating member also constructs a placeholder courier. Its constructor documents that setup and control I/O belong to the participant until activation replaces it. The Tally checkpoint reader builds its own tagged filter and must retain its checkpoint-specific rules. [Wallet courier](../../crates/roundtable/src/table/member.rs) · [Participant lanes](../../crates/roundtable/src/table/negotiation/participant.rs) · [Refusal reader](../../crates/roundtable/src/table/negotiation/refusal.rs) · [Courier selection](../../crates/roundtable/src/socket/courier.rs)

The older backfill module contains 191 production lines and the current-sweep module 545. The 2,604-line courier dispatches to both architectures. The earlier Wasm traces entered the older sweep's receive and interrupt hooks on all three wallets. Neither hook establishes that the sweep had an active request. Its scheduling, completion and commit functions recorded zero entries, as did the older backfill constructor. A diagnostic release tied to the current source can fail immediately when asked to drive either fallback. Qualify it with all three wallet types, refusal, reload and independent recovery. Before replacing the fallback in native direct and test callers, match bounded pages, equal timestamps, durable cursor commits, restart and relay request budgets against the active incremental reader. [Historical instrumented entries](../../build/roundtable-wasm-functions.csv)

The current-page walker was subsequently removed in `a36790e`. Only its 545-line implementation and consumers specific to it were removed from the two older readers. The archival backfill still serves the native direct fixture. No active incremental recovery code was moved between crates or counted as a saving. The resulting net reduction was 717 coordinator lines. [Verification](verification.md#relay-current-page-walker-a36790e)

## Measured checkpoint `c079059`

| Coordinator source area | Baseline | Current | Removed |
| --- | ---: | ---: | ---: |
| Table | 40,023 | 36,931 | 3,092 |
| Store | 36,756 | 35,731 | 1,025 |
| Socket and WebSocket | 14,216 | 13,528 | 688 |
| Motion and remaining modules | 6,892 | 6,755 | 137 |
| **Total** | **97,887** | **92,945** | **4,942** |

The target gap is 52,945 production lines. Table and store account for 72,662 lines. The script-spending tests have now been taken off the direct constructor. The remaining synthetic threshold constructors in `musig2_spend.rs`, `frost_session_tests.rs` and `frost_relay_tests.rs` still select legacy setup by constructing and mutating a direct member. Trace those fixtures' policy, custody, genesis and restore inputs separately from tests intentionally covering a retired wire mode. Removing an old test fixture must not remove a live Tally or proposal invariant. The previous zero-entry trace for anonymous relay backfill is insufficient by itself to remove the direct fixtures' archival paging.

## Measured checkpoint `a34261c`

| Coordinator source area | Starting lines | Current lines | Net removed |
| --- | ---: | ---: | ---: |
| Table | 40,023 | 35,242 | 4,781 |
| Store | 36,756 | 35,107 | 1,649 |
| Socket and WebSocket | 14,216 | 13,527 | 689 |
| Motion and remaining modules | 6,892 | 6,614 | 278 |
| **Total** | **97,887** | **90,490** | **7,397** |

The single formation protocol saves a net 2,455 coordinator lines across the fixture change and deletion. Core measures 25,138 and the web engine 43,864. Across the three Rust components the counter classified 280, 123 and 134 production files respectively, with zero unresolved files. The coordinator is 50,490 lines above the working target. Table and store still account for 70,349 lines. The old direct fixture is gone. The remaining archival relay reader needs a fresh constructor and recovery audit. The Tally supply and approval paths need a side-by-side trace of owned work, private entry and durable evidence before consolidating their state.

## Measured checkpoint `f4ef470`

The standalone coordinator now measures **89,686 production Rust lines** across 279 files. It has 8,201 fewer lines than the 97,887 baseline and is 49,686 lines above the working target. The shared protocol crate measures 25,138 lines in 123 files and the web engine 43,864 in 134. The syntax-tree counter found zero unresolved files. The reductions since the single-formation checkpoint are 628 lines in relay recovery, 61 in shared journal preparation and 115 in the inbound ledger transaction. [Rollback index](index.md) · [Source ownership and duplicated paths](duplication.md)

## Measured checkpoint `6f54f85`

| Production Rust component | Starting LOC | Current LOC | Removed | Current files |
| --- | ---: | ---: | ---: | ---: |
| Coordinator | 97,887 | 89,557 | 8,330 | 279 |
| Core | 25,981 | 24,642 | 1,339 | 122 |
| Web engine | 45,907 | 43,864 | 2,043 | 134 |
| **Total** | **169,775** | **158,063** | **11,712** | **535** |

The counter classified every source file. These are genuine net changes across the three components. The core decrease since the journal checkpoint is 496 lines. The coordinator needs another 49,557 lines of reduction to reach the working target. [Remaining disjoint design budgets](architecture.md)
