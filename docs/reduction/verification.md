# Coordinator reduction verification

## Taproot admission checkpoint `47d235f`

The release Rust/Wasm engine was rebuilt. The checkpoint packager verified the previous bundle's 59 SHA-256 hashes, reused its unchanged optimized Kotlin UI, host and renderer, regenerated the wasm-bindgen bindings, built the release program manifest and checked all nine distributed programs/copies for local paths. This checkpoint used the packaged preview's reference flows and disposable profiles. A full rebuild including Kotlin is a separate final qualification.

Each table received 500,000 sats, paid 20,000 sats, reloaded a co-signer with a pending proposal and restored the founder from its words and saved table file. Script used the rendered controls and checked refusal during an interrupted scan. MuSig2 and FROST used the worker actions. FROST paid with the third member offline.

| Wallet | Quorum | Fee (sats) | Confirmed balance (sats) | Regtest txid |
| --- | --- | ---: | ---: | --- |
| SCRIPT_MULTISIG | 2 of 2 | 361 | 479639 | `9f9c713d2f48d69f004686d0f56bb4abdc301f568fb035c58f7b049d40dc133c` |
| MUSIG2 | 2 of 2 | 285 | 479715 | `437904f0b4da7a499fbec2ba18c6ce33d3a2b2c3c5ae3c9c770aef208c705486` |
| FROST | 2 of 3 | 285 | 479715 | `5c6a80a7eef5bb57d2217cb48e23c95a77d1d14c33e524b4f56d238fad19b1c6` |

### Additional supported quorums

The expanded fixture (`c70dddd`) tested the other six supported configurations against the same `47d235f` bundle. Wallet creation used the specified quorum, every active signer approved and matched the confirmed balance, and each founder restored. Members outside the required signing set were offline during payment. These six additional runs used worker actions. To repeat a particular case, use e.g. `ROUNDTABLE_UI_PAYMENT=0 ./scripts/test-wallets dist MUSIG2 THREE_OF_THREE` against the intended bundle.

| Wallet | Quorum | Active signers | Offline members | Confirmed balance (sats) | Regtest txid |
| --- | --- | ---: | ---: | ---: | --- |
| FROST | THREE_OF_FIVE | 3 | 2 | 479715 | `420ad7a81978a1a7d2ab5e754a5cbf78b5633193c3723c471c698558532d7171` |
| FROST | TWO_OF_TWO | 2 | 0 | 479715 | `64d287628f9cd603659f424e352fb1ba3bdb1d51583009d5a31bbd9f8a3f24e5` |
| MUSIG2 | FIVE_OF_FIVE | 5 | 0 | 479715 | `5519f7d145fe13420a1bbfa52d1c6926ba3a7e38e8d9cadc24713e68f420f287` |
| MUSIG2 | THREE_OF_THREE | 3 | 0 | 479715 | `f4c1212c6cd79e245769288a484227b4220800be9bf123f7f1e9a4d80ea4db91` |
| SCRIPT_MULTISIG | THREE_OF_FIVE | 3 | 2 | 479551 | `4a34ecb19bf74329176d4e1e36943953fcb38ebdff50d0e3f82e4489caca3989` |
| SCRIPT_MULTISIG | TWO_OF_THREE | 2 | 1 | 479622 | `e530653d304ee519d5a010eb1b1f1135024bca751ba03ea55e0e370799f5b246` |

## Browser invitation ownership checkpoint `0292c45`

Register and reconcile now use the negotiated participant directly. The reference and changed bundles both propagated refusal of a script invitation before acceptance, and refusal of FROST formation after all seats joined. Founder and invitee reloaded independently and retained the same refused table fingerprint without opening a wallet. The changed bundle also ran these three confirmed payments using the normal worker actions, a pending co-signer reload and fresh founder restore. The Rust release engine was rebuilt and packaged with the same verified Kotlin outputs as above.

| Wallet | Quorum | Confirmed balance (sats) | Regtest txid |
| --- | --- | ---: | --- |
| SCRIPT_MULTISIG | TWO_OF_TWO | 479639 | `76542e9e26340679f9b1c08269b6aaf68af19502a3782382a96258ef451787bb` |
| MUSIG2 | TWO_OF_TWO | 479715 | `8ca52cb08b981ea122633af1f240c9393632fd86f4e50b7c53d57a2feaa0661a` |
| FROST | TWO_OF_THREE | 479715 | `effa3b39df17dd71adcc0952af5209a804e9b8c2abe8b02ff68672073701051f` |

The optional command fixtures, dependency checks, 337 core tests, 14 engine integration tests and 33 JavaScript worker tests were also checked. The complete native test suite and a fresh Kotlin compilation remain open qualification items. The local tested checkpoint is [the static bundle](../../build/reduction/0292c45/web), with [its inventory](../../build/reduction/0292c45/sha256.json) and [raw regtest receipts](../../build/reduction/0292c45/regtest.json). From the standalone repo, run `./scripts/serve-web build/reduction/0292c45/web` to serve this version. The original software-only build is available at `dist/`.

## Invitation decision store and coordinator cutoff

The browser release at `b7918c8` stores the negotiated subset of the same version-6 decision encoding. The unused direct-sender slots retain their canonical empty values. A previous build can reopen a new negotiated record. Older direct-mode records are rejected. Opening a store still authenticates an existing retired scheduler file. The current participant continues to own refusal delivery, retries and the transfer of a stopped FROST session.

The browser refusal experiment switched the served bundle on the same origin immediately before both participants reloaded. It compared the refused context on both sides and checked the loaded build ID.

- notice-upgrade: `81864c781d7f5ba4` to `47ace23faf4dde7a`.

- notice-downgrade: `47ace23faf4dde7a` to `81864c781d7f5ba4`.

FROST refusal after enrollment also survived reload. All three representative wallets confirmed and restored on this engine.

| Wallet | Confirmed balance (sats) | Regtest txid |
| --- | ---: | --- |
| SCRIPT_MULTISIG | 479,639 | `a17d67b4a99c0fc5c11e7cce5a59d8195c9ef97580794a985065d1cbe4cdf96a` |
| MUSIG2 | 479,715 | `36aa333edb5e3be500ec8188246da611b1709b901435ab3210454e3bca1c7a01` |
| FROST | 479,715 | `adb956148094d52ff2ffd953e1ffe65611ffbb888b2a249199783e1b5f297ec3` |

### Removing the direct notice carrier at `92d13e4`

Current tables create a negotiating participant. Its signed refusal, control subscriptions, retained delivery owner and recovery lease are independent of the retired seat-grant rejection packet and marker. The old member also instantiated a second courier for that packet. The change deletes that courier and the direct evidence/receipt reducer, event codecs and SQLite sender. The negotiated control stream still appears in relay diagnostics and the independent sleep-aware clock still bounds delivery work. A PSBT decline remains an authenticated proposal action. The change leaves Tally supply notices and proposal signing records in place.

Fresh stores omit `notice_authority`, `notice_completion`, `notice_delivery`, `notice_attempts` and `notice_cursor`. Existing tables are left on disk. The older SQLite initializer recreates its empty tables when reopened. Two new negotiated tests cover a refusal that crosses its journal boundary immediately before a forced SQL failure and an offline refusing seat on a 2-of-3 setup. The cold store exposes the same signed decision in the first case. In the second case a spending quorum cannot activate a wallet lacking every formation decision.

Thirty tests solely about the retired sender, receipt format or transport are retired. Four shared clock tests moved with the clock. The atomic direct certificate test still proves rollback and a subsequent successful retry. The retired-wire test now checks both former notice tags as well as former signing tags. Current-protocol coverage includes exact refusal redelivery after retirement, expiry through clock rollback, cold recovery, missing enrollment and refusal propagation. The whole native suite compiled with test support. Native and browser qualification in this record are scoped runs.

The pending-payment switch test opened the co-signer's existing database on another build, reviewed the same txid, signed, confirmed in Bitcoin Core and restored the founder. Each run asserted the actual build identity after reload.

| Direction | Wallet | Source build | Reopened build | Regtest txid |
| --- | --- | --- | --- | --- |
| 92-upgrade-payment | MUSIG2 | `81864c781d7f5ba4` | `1a7b7e9f179599aa` | `495e18b6d712498176c9dd89d7a555da34a16a1d2c46449ad94f0bcc0f27f32d` |
| 92-rollback-payment | FROST | `1a7b7e9f179599aa` | `81864c781d7f5ba4` | `4c191cae4d105dcfc2d1e08e18ae22b5d836688acf2f299915bf32844b6c1333` |

### Refusing a payment after the coordinator cut

On 2-of-2 script, MuSig2 and FROST wallets, the founder prepared and signed, the peer reopened its pending review and explicitly declined. Both wallets verified closure. The peer then reopened again, showed no local signature and could not approve. Bitcoin Core had no mempool transaction. Run `ROUNDTABLE_PROPOSAL_SCENARIO=decline ROUNDTABLE_UI_PAYMENT=0 ./scripts/test-wallets <bundle> FROST TWO_OF_TWO` to repeat a case. The success-path suite runs independently.

| Wallet | Declined payment txid |
| --- | --- |
| SCRIPT_MULTISIG | `d15236b6561bef3cacb916686577f747e6efea9f380e94afc88cf36641d00e49` |
| MUSIG2 | `98e9b88aa415a58e70f68553f5234e09b05e8614ccc8d649e37f34d0f87b8890` |
| FROST | `56f4bb25ed87b79cce9a8f6162f76a1a73c76c2645662ec8b1598211a1c14922` |

### All supported quorums after removing the direct refusal transport

These nine independent payments were run entirely on `92d13e4`. Every active signer approved the same transaction and checked its confirmed balance. Co-signer reload and fresh founder restore passed for every row. The two-of-two script case used rendered payment controls. The remaining cases used the normal browser worker actions. The mutable branch also ran the same-origin upgrade/rollback tests above and separate formation and payment refusal cases.

| Wallet | Quorum | Offline members during payment | Fee (sats) | Balance (sats) | Regtest txid |
| --- | --- | ---: | ---: | ---: | --- |
| FROST | THREE_OF_FIVE | 2 | 285 | 479,715 | `a78a50d3e0bca5dfd306dd570323a7a5f43ece8f644445fb1fb5b37861ae6e80` |
| FROST | TWO_OF_THREE | 1 | 285 | 479,715 | `57b38a27f0026cf7856775e30b94fa8a49eff92fd3f6f54b6f4f27c5e82dc0fb` |
| FROST | TWO_OF_TWO | 0 | 285 | 479,715 | `d22f4e2342137536b3cdb3b1639f124f4856526cc6d4e3159a5e1778a3924ffe` |
| MUSIG2 | FIVE_OF_FIVE | 0 | 285 | 479,715 | `5c4af972e6cf596a023b3ec2328464e4a5f2b5b985e7158d088c02b8d15c51f8` |
| MUSIG2 | THREE_OF_THREE | 0 | 285 | 479,715 | `7966bf3f84779d8e760c887407cdbf0c5b2f400c5d813231b00ee27ede2ae8e1` |
| MUSIG2 | TWO_OF_TWO | 0 | 285 | 479,715 | `b5be97e75e63e6518187ceb328835ed6aa58b9699c365f01d501fd0d6355ad26` |
| SCRIPT_MULTISIG | THREE_OF_FIVE | 2 | 449 | 479,551 | `c4b8e932c36b3c8e6ea1822cfa1dd5be525aad8cad50b541998682fcaa097492` |
| SCRIPT_MULTISIG | TWO_OF_THREE | 1 | 378 | 479,622 | `2d820d9ac353cd4c1c302d2b46bf7c3a579cb24d83d79083b3fc784aa8815e87` |
| SCRIPT_MULTISIG | TWO_OF_TWO | 0 | 361 | 479,639 | `3cc9cc016ffd4ff3ce750175435536d65b5287897f99d155ac5c3054cc607e63` |

[Runnable checkpoint](../../build/reduction/92d13e4/web) · [Bundle checksums](../../build/reduction/92d13e4/sha256.json) · [Regtest receipts](../../build/reduction/92d13e4/regtest.json). The release engine was rebuilt from this commit and packaged with the same verified, unchanged Kotlin programs.

The older direct fixture had one stale assertion expecting two connections. After updating it to expect its one remaining formation connection, the complete native formation test group passed 78 tests with one opt-in test ignored.

## Immutable Tally policy checkpoint `cfe3a5b`

The sole member method that requested a change in an installed Tally policy was test-only. The production webapp pins its policy on negotiated activation and offers no command to replace it. Wallet relay traffic and checkpoint scope remain separate concepts. The coordinator now checks incoming offers, manifests and checkpoints against the policy actually pinned in that wallet. It no longer schedules a retirement-and-reselection job while the wallet is running. A mode request for a different timing interval is refused. Journal tag 34 and pending or multiple-policy checkpoints are refused rather than reinterpreted. Initial policy selection, nonce retirement, stale-chain handling, local authorization, and public output recovery still apply.

Empty and pinned-policy journal snapshots from the immediately preceding implementation were independently encoded in two native builds and compared byte-for-byte. The empty snapshot was 1,580 bytes and the pinned fixture 4,503 bytes. Their SHA-256 hashes were `32ffff0a4f3300d782b2fbcea143933fd8ad7fcf4f685d9fb0ec7f5ef7200eca` and `c1a7266c8d68094c5229d1ae734a310e95b485d24e3382e65322ecb0f78dbe39`. The journal accepts the original single-policy snapshot only when the encoded policy, recomputed policy identity and checkpoint field agree. New tests reject the two historical transition records, inconsistent checkpoints, foreign-policy offers and foreign-policy checkpoint messages. An actual formed MuSig2 and FROST member both refused reselection and accepted an idempotent request for the original timing.

Selected native coverage included 12 intake tests, eight nonce-claim tests, six proposer-output tests and the live multi-seat Tally payment. The full native workspace compiled with test support; 337 core tests, 14 engine integration tests and 33 worker tests passed. Removed test cases explicitly requested the retired in-place transition, including its old crash fence. Current protected-output, nonce-claim and unknown-policy failure paths keep their regression coverage.

| Transition while a co-signer held a pending proposal | Wallet | Source → reopened build | Confirmed and restored transaction |
| --- | --- | --- | --- |
| pin-upgrade-payment | MUSIG2 | `1a7b7e9f179599aa` → `42862cd5d99f191e` | `ee4da4f74e371e8da7585aad2d7d9f6662df9f88d41a4d6e71278272c96ae23f` |
| pin-downgrade-payment | FROST | `42862cd5d99f191e` → `1a7b7e9f179599aa` | `38af360a126294f7377dfc3975fe58078ae85e742543661adef7a71cce0d9dfe` |

All nine advertised wallet and quorum pairs confirmed a payment in Bitcoin Core regtest, reopened the pending proposal on a signing peer and restored the founder in a fresh browser profile. Three used 2-of-2 wallets to test private draft discard first. The creator reopened after discard and the peer had never adopted the draft. Each pair confirmed a different transaction to a fresh recipient. This exercises the unpublished-draft workflow. Replacement of a previously shared payment requires its own test.

[Runnable release checkpoint](../../build/reduction/cfe3a5b/web) · [59 bundle checksums](../../build/reduction/cfe3a5b/sha256.json) · [Nine wallet/quorum receipts and two mixed-version receipts](../../build/reduction/cfe3a5b/regtest.json). The Rust release engine and bindings were rebuilt for this checkpoint. The Kotlin programs and renderer came from the verified previous build.

Three storage snapshot regressions now open an active negotiated founder. Ten additional operating tests now start from a genuine public 2-of-3 agreement. Each local member supplies its own fixture custody and replays its own fresh or reopened store. Coverage includes delayed inputs, a full intake queue, public completion by an observer, recovery from peer republication, local refusal after changing time or payment bytes, and reopening an older coherent store. The three snapshot, six recovery and four payment deadline tests passed.

## Verified threshold broadcast handoff `e5b07a6`

The browser's relay delivery still enters through `Member::begin_broadcast_dispatch`. The two scheme-specific preparation and handoff APIs were referenced only by that dispatcher and coordinator tests. The shared implementation re-admits the PSBT against the wallet's selected scheme, checks the extracted witness and stored completion, observes every input, and rereads the lifecycle. On handoff it repeats verification against current evidence and compares the complete transaction including witnesses, the history identity, lifecycle generation and dispatch pause generation. It checks the original three-second allowance before revalidation and again before writing the attempt ordinal. It hands the freshly verified transaction to the broadcaster. This removes a third PSBT read and extraction after revalidation. P2WSH still uses its script-specific verification path. There are no wire or storage format changes.

The complete workspace compiled with test support. Three targeted native tests passed. They cover pause between preparation and handoff, expiry across a real three-second wait, no write when fresh input evidence becomes unknown, explicit resume after a confirmed conflict and subsequent reorg, and exactly one backend invocation for an allowed handoff.

The release Rust engine and regenerated bindings ran with the previously verified Kotlin programs in three independent Bitcoin Core regtest payments. MuSig2 2-of-2, FROST 2-of-3 with one member offline, and P2WSH 2-of-2 confirmed, reopened and restored in fresh founder profiles. The P2WSH case also interrupted an Electrum scan and checked that the wallet refused to prepare a payment while displaying its last synced balance. [Runnable checkpoint](../../build/reduction/e5b07a6/web) · [59 file checksums](../../build/reduction/e5b07a6/sha256.json) · [Regtest receipts](../../build/reduction/e5b07a6/regtest.json).

Two further operating regressions now run on separately restored negotiated wallets. In the long test the founder and one peer completed 65 distinct payments, the original senders stopped, and an offline observer returned to a relay exposing only bounded pages of republications. It reopened again after partially recovering, recovered all 65 without a signature or spending authority of its own, and checked the publisher roster throughout. This is a deterministic in-process member test. It took 491 seconds. A second test preserved the original signing intention and relay obligation across maintenance expiry, with one enqueue write barrier and zero idle writes.

### Declining with another viable quorum

The new `partial-decline` browser scenario keeps the table online, obtains a genuine signed proposal, declines from a separate seat and reopens the declining wallet. One remaining signer must observe the correct seat's refusal before approving. On a 2-of-3 P2WSH wallet and a 2-of-3 FROST wallet the other two members confirmed the payment. For FROST the test reads the authenticated public group selected for that exact proposal before choosing which member will decline.

A separate FROST run published only the group with mask 5 (seats 1 and 3). Seat 3 declined. Seat 2 saw the refusal, retained the proposal, and had no eligible group in which to sign. The transaction stayed pending during the observation. A 2-of-3 wallet can have one viable signer pair in a particular payment session. Completion after refusal by a required member of that pair remains unverified. The passing scenario exercises refusal outside a viable group.

### Blocked MuSig2 replacement

The 2-of-2 MuSig2 test funded a wallet, shared an incomplete proposal and advanced its private regtest chain by 580 blocks, past the original nonce window's 576-block lifetime. Both wallets synced. The founder observed the stored session become blocked and used the actual replacement review action with its current fingerprint and revision. Both members independently reviewed the edited transaction and acknowledged the identified original as its only overlap. Bitcoin Core confirmed the payment of 20,000 sats to a new recipient with a fee of 428 sats. A fresh founder restored the wallet with 479,572 sats. The test also queried the original transaction after confirmation. It was absent from the mempool with zero confirmations. A preliminary run that omitted the required overlap acknowledgement did not progress to a published replacement.

Repeat the browser scenarios against a packaged checkpoint:

```sh
ROUNDTABLE_UI_PAYMENT=0 ROUNDTABLE_PROPOSAL_SCENARIO=partial-decline ./scripts/test-wallets dist FROST TWO_OF_THREE
ROUNDTABLE_UI_PAYMENT=0 ROUNDTABLE_PROPOSAL_SCENARIO=replacement ./scripts/test-wallets dist MUSIG2 TWO_OF_TWO
```

## Negotiated snapshot installation `9f99c13`

Creation and restore now build one owned snapshot and write it once at revision zero. Script and MuSig2 retain their ordered claims, candidate and approvals. FROST retains its claims and ceremony artifacts in order and verifies private recovery through its original participant path. An owner still seals and writes the protected decision in the same journal transition. The three previous constructors each cloned a snapshot before populating it, including a full encoded recovery archive on restore. Published agreement formats and the storage serialization fields are unchanged.

A before-and-after native comparison used two independent compiled checkouts and the same public input archives. Thirteen snapshot and protected-decision digest pairs matched, including the revision and encoded length in every comparison. The cases were a freshly created founder, both seats restored from a real two-seat public agreement, and all ten seats across the three FROST recovery vectors. Each case reopened its store and compared the resulting snapshot bytes with its saved snapshot. The combined digest listing has SHA-256 `660ea0f7ec2f2df9694ae87fc298cf14cab773650e27b33e8eafb8bb31f7e000`. The comparison used synthetic custody and public fixtures.

Both 3-of-5 browser wallets also completed the non-terminal decline scenario. The P2WSH and FROST runs used three active signers, and another seat refused, reopened, and contributed no signature. Together with the two 2-of-3 runs and the blocked MuSig2 replacement, this gives five additional confirmed transactions on the shared broadcast checkpoint. [Proposal scenario receipts](../../build/reduction/e5b07a6/proposal-scenarios.json).

The snapshot-construction checkpoint passed 94 native negotiation tests. The sandboxed run passed 91 and could not bind three loopback listeners. All three production-socket tests passed with local relay access. The opt-in vector generator was ignored. The full workspace compiled with test support and 33 worker tests passed. The rebuilt Rust release and bindings ran payments for all three wallet types, each with a pending-proposal reload, Bitcoin Core confirmation and independent founder restore. The Kotlin programs and renderer were reused from the verified build. [Runnable checkpoint](../../build/reduction/9f99c13/web) · [Checksums](../../build/reduction/9f99c13/sha256.json) · [Bitcoin Core receipts](../../build/reduction/9f99c13/regtest.json) · [Snapshot and protected-decision digests](../../build/reduction/9f99c13/formation-snapshot-digests.txt).

## First-release wallet registry `e5fc752`

The previous web host opened or queried every table catalog entry, including pending or retired entries, and collected public agreements on startup. A script wallet also wrote a protected ownership claim, a SQLite copy and a second protected entry to resolve the first. The new P2WSH and MuSig2 paths each write one canonical policy-to-wallet-and-history association. A matching script policy from another table or a new signing history returns the existing owner. Restoring a fresh profile still requires the original wallet's verified agreement and custody. FROST retains its separate binding to the complete verified recovery archive.

The native alias tests check different setup identities, different histories and MuSig2 keys with unused origin or chain-code metadata. A new failure test wrote a real protected claim, dropped its completion receipt, reopened, and checked three callers against the original owner. Looking up the owner left the protected file byte-identical. A checkpoint round trip rejects a second history, retired claim tags 8, 13 and 14, and nonempty historical owner or resolution arrays.

**Rollback.** The script/MuSig2 registry record uses tag 35. Two independently compiled versions each reopened their own P2WSH and MuSig2 registry. Each refused the other version's registry before it could register a second owner. Both refusals left the protected log unchanged. To compare these pre-release versions, use distinct browser profiles. A source revert alone cannot make a new-format populated registry readable by its parent build. Keep each profile with its build and retain all signing and nonce-use state.

The repository's `scripts/build-web` compiled the Rust engine, QR reader, Kotlin page and Kotlin host from a fresh source checkout and completely new Cargo target and Gradle project outputs. The packaging check inspected all nine distributed programs and copies. The first funded 2-of-2 P2WSH browser test used the physical payment UI, reloaded, confirmed, interrupted a real Electrum scan, and restored the founder in a fresh profile.

All nine advertised wallet and quorum pairs confirmed and restored on the clean registry build. One FROST run discarded an unpublished draft, and two script runs completed with another seat's non-terminal refusal. The MuSig2 2-of-2 run confirmed a replacement after advancing 580 regtest blocks. A single large mining request exceeded its fixture deadline on the external test drive. The revised driver verifies each 20-block step and stops on an ambiguous response. [Source-built webapp](../../build/reduction/e5fc752/web) · [Release file checksums](../../build/reduction/e5fc752/sha256.json) · [Nine receipts](../../build/reduction/e5fc752/regtest.json).

## Negotiated formation delivery `9a96e55`

The browser constructs members with a negotiated participant. Only the historical direct member could drive the independent post-formation repair courier. The direct courier minted a second receipt format and kept a packet, retry records and byte-credit reservations in the operating wallet database. The participant already owns verified formation originals, per-seat receipts, retry deadlines and handoff. Removing the extra courier also removes its queries from the operating wallet's maintenance turn and its accounting from the pending publication cap. Old direct receipt payload kind 6 now fails decoding before any fields are interpreted. Current negotiation messages, wallet transport, pending signed transactions and operating wallet fanout continue through their original owners.

The software preview no longer creates the direct repair packet or attempt tables. A regression case starts with neither table, creates a stale packet row, and verifies that wallet maintenance ignores it while retaining the original payment, its signing intent and correct write barriers. A separate test covers shareable seats before, during and after a protected write, including loss of its receipt. That test caught a missing readiness check in the experimental cut. The correction is included in the single indexed commit.

The combined change removed 21 retired test cases for the direct receipt codec, transport/storage scheduling, competition between the two maintenance queues and direct-only status. It added one test and extended existing checks, including the original clock, size limits, transaction rollback, and valid padded rejection of retired wire messages. The full member formation group passed 67 tests with one opt-in timing benchmark ignored. The 65-payment restart and bounded republication case completed in that run. All four storage snapshot tests and twelve operating wallet republication tests passed. Two native negotiation tests initially ran out of their wall-clock budget before entering the injected transport. Both passed individually, including their assertions about durable send accounting and admitting only one connection. The opt-in formation vector generator remained ignored.

Both releases were then exercised on the same origin with a real pending co-signer. A MuSig2 peer upgraded from the registry build to the corrected courier build, and a FROST peer rolled back. Each loaded the expected build after reload, recovered the same pending proposal, signed, confirmed and restored the founder. This comparison uses the same single-claim registry format on both sides. [Corrected release](../../build/reduction/9a96e55/web) · [Release checksums](../../build/reduction/9a96e55/sha256.json) · [Upgrade and rollback receipts](../../build/reduction/9a96e55/mixed-builds.json).

The `relay-outage` fixture stops the pinned Nostr relay, checks that its TCP listener is gone, reopens an unapproved candidate and verifies its identity while offline. It restarts the same process configuration on the same port with the retained database. After the first signer shares a payment it repeats the outage, checks the exact amount, recipient and transaction on the reloaded co-signer, and queries Bitcoin Core before the second approval. A fresh review after restart still requires the second member's authorization. This passed for P2WSH, MuSig2 and FROST at 2-of-2. An early driver reopened the same review twice and submitted an unadmitted UI action. The fixture now uses the review actually opened during the outage. A slow-storage FROST attempt timed out during initial setup before the first relay stop. It completed when rerun with disposable profiles on local scratch.

The corrected release completed all nine advertised wallet/quorum combinations. All three 2-of-2 wallets completed the double relay restart. P2WSH also passed that scenario with physical browser payment controls. Additional runs included surplus members offline on 2-of-3 and 3-of-5 tables, and a non-terminal decline on a 3-of-5 script wallet. A FROST 2-of-3 run on the external scratch disk timed out during opening. The same build and quorum passed when rerun on internal scratch. [Nine payment and restore receipts](../../build/reduction/9a96e55/regtest.json) · [Four real relay-outage receipts](../../build/reduction/9a96e55/outage.json).

## Relay current-page walker `a36790e`

The extra current-page reader could never start a request with the addressing implementations in this repository. With two or more authors the courier chooses incremental recovery. With fewer authors the constructor cleared the older reader's roster unless an addressing implementation opted into a special single-author sweep. No implementation overrode that opt-in. The extra reader was allocated and called on receipt, disconnection and status even when it owned no active subscription. Its application acknowledgement list was therefore always empty. The existing incremental candidates still require application admission and a durable receipt before their frontier advances. The unscoped archival backfill used by direct fixtures remains.

To test the constructor trace, a temporary, separately built browser engine stopped on entry to either unscoped drive function. A native direct-fixture control reached the diagnostic in `drive_current`. With the diagnostic engine, P2WSH, MuSig2 and FROST funded, confirmed and restored in independent browser profiles. Two wallets also received the same invitation refusal and reopened with it. The diagnostic engine was never installed as a release. Five tests specific to the retired walker were removed. The retained socket suite passed 269 tests, including bounded pages, timestamp boundaries, admission deferral, restart, outages and WebSocket handling.

## Wallet-bound signing handles `c079059`

A pre-existing native negative control changed a second account argument at the point of signing and expected rejection. The account had already issued a one-use wallet handle. In production the handle selected the signing key, while the later account argument was inspected only for its scheme. The old control therefore asked the original wallet for a valid partial. The replacement control obtains a handle from a different seat's real wallet backend, with fresh test nonce material. Both MuSig2 and FROST reject it for the selected seat and record one unverified primitive invocation. A handle issued for the other scheme is refused before any private invocation. The new control passed against the original production implementation before the redundant account argument was removed.

The wallet still owns private nonce generation and the single-use sign operation. The coordinator checks the scheme before entering the wallet and independently verifies every returned partial against the public session. Revocation, the protected nonce claim, durable completion and recovery are outside this interface change.

The reader-removal release passed all nine actual wallet/quorum payments and founder restores, including the 5-of-5 MuSig2 spend, 3-of-5 FROST with two offline members, and a 3-of-5 P2WSH spend after a non-terminal decline. The native 65-payment observer recovery also passed on this revision in 519 seconds. Under the same source build pipeline, the Rust engine Wasm decreased from 13,072,883 bytes at the courier checkpoint to 13,053,840 bytes at the reader checkpoint. [Reader-removal release](../../build/reduction/a36790e/web) · [File hashes](../../build/reduction/a36790e/sha256.json) · [Nine wallet receipts](../../build/reduction/a36790e/regtest.json) · [Diagnostic receipts and native control](../../build/reduction/a36790e/diagnostic.json).

The wallet-handle release confirmed and restored all nine advertised wallet/quorum pairs. The MuSig2 replacement started from a blocked original, paid a fresh recipient after both members acknowledged the overlap, and left the parent absent from the mempool and chain. One run initially timed out with the parent blocked and no positive replacement offer. The revised test keeps the selected parent open and refreshes its chain evidence through the real wallet sync action. It still requires the actual eligible offer and both fresh authorities. The 5-of-5 MuSig2 payment and 3-of-5 FROST payment with two members offline also confirmed. [Wallet-handle release](../../build/reduction/c079059/web) · [File hashes](../../build/reduction/c079059/sha256.json) · [Nine confirmed transactions](../../build/reduction/c079059/regtest.json).

The thirteen script-spending unit tests now restore a real 2-of-3 public agreement with the local founder's software custody. Their PSBT input and derivation evidence come from the negotiated policy. The real member driver uses the wallet's installed courier. The tests retain coverage for stale/missing chain facts, wrong or incomplete signatures, double-intent overlap review, late evidence and broadcast failure after local authorization.

### Exhaustive native reference run

2,092 compiled workspace tests were enumerated at `9a96e55`. Each runs in a separate temporary store with network access limited to loopback. The old repository is excluded from reads. The inventory includes ignored tests; those remain ignored. This is a reference run and does not establish a fully passing native workspace. At the first archived progress snapshot, 975 cases passed, six were ignored, and three failed. The stale signer control was corrected and rerun on `c079059`. One shared-authentication test treated a deferred poll as a failure; its reference rerun passed and its explicit deferral handling passed in `5e82081`. The separate retired-proof-owner case exceeded its elapsed window once and passed both unchanged and on the later checkout in isolated reruns. One proposer-output case in a separate targeted group returned a context mismatch during fixture setup. The same case passed independently on both the reference and wallet-handle builds. [Dated native progress snapshot](../../build/reduction/9a96e55/native-progress.json).

## Single formation protocol `a34261c`

The browser creates, joins and restores tables through the authenticated negotiated participant. The retired direct constructor survived through native fixtures that constructed members with a different protocol and subsequently overwrote their keys. The remaining threshold fixtures now initialize the supplied shares and the matching roster together. Tests intended to exercise a real agreement use an actual negotiated table or restore one from a verified public archive.

The deletion removes the second JOIN, ROSTER and APPROVE exchange, its BIP-129 proof and its restoration path. Fresh databases omit eleven direct-protocol tables. Previously created tables remain on disk. The active wallet obtains its roster, decline threshold and resource budget from its operating context. A store regression injects an obsolete 1-of-3 SQL row and checks the real 2-of-2 wallet still closes on its first decline. The wallet's original signed votes, held spending authority, FROST custody checks, nonce state, and repair of outstanding payment deliveries remain under their existing owners.

The implementation commit has 55 fewer Rust test definitions. These include old direct-invitation, delivery, formation-name, roster and constructor cases. The two prior negotiated regressions exercise cold recovery after a protected approval and local seat attribution. Thirteen restored script-spend tests, 38 proposal store tests, three threshold member tests, 335 core unit tests, 14 engine tests and 33 browser worker tests passed. A source comparison on separately built checkouts found identical lengths and SHA-256 digests for the supported invitation, context, payment origin, decline and wallet carrier examples. Retired kinds are refused, including padded examples. [Wire digests](../../build/reduction/a34261c/frame-digests.txt)

The source-built release contains 59 files. The Rust Wasm decreased from 13,053,685 to 12,784,215 bytes. All nine advertised wallet/quorum combinations signed and confirmed a real regtest transaction, reloaded a pending co-signer and restored a fresh founder. The script 2-of-2 run used physical browser controls and interrupted an Electrum scan. The matrix also covers a blocked MuSig2 replacement, a non-terminal script decline and a FROST relay outage. Separate regtest checks formed each of the three wallet types with the wallet relay physically down, and then paid and restored while the formation relay was down. Both a script invitation refusal and a post-enrollment FROST refusal propagated and survived reopening. [Build checksums](../../build/reduction/a34261c/sha256.json) · [Nine wallet receipts](../../build/reduction/a34261c/regtest.json) · [Reference relay routes](../../build/reduction/a34261c/reference-routes.json) · [Changed relay routes](../../build/reduction/a34261c/split-relays.json) · [Refusal receipts](../../build/reduction/a34261c/refusals.json)

A MuSig2 co-signer loaded the changed release with a pending payment created on the wallet-handle release. In the opposite direction a FROST co-signer reopened its pending payment using the older release. Both paid, confirmed and restored from the founder's archive. These runs cover negotiated browser stores in both directions. Direct-protocol invitations from abandoned test fixtures have no supported import path. [Upgrade and rollback receipts](../../build/reduction/a34261c/mixed-builds.json)

The full negotiated formation group passed 93 tests with one ignored vector generator, including all three real local socket formations. A separate payment test injects a transaction failure only when deleting the exact original from the outbox after relay acknowledgement. The member retains the original, rebuilds transport in process, and delivers the identical encrypted event. The locally authorized PSBT, exact authorization and original member seal match their pre-failure values. The operating journal can also acquire legitimate delivery records during these turns.

The exhaustive reference run exposed a native retirement test that failed while locating its child. Rust supplies the actual crate name in the module path. The corrected child selection reached the durable confirmation cut for both wallets. The parent verified writer death and completed the remaining retirement assertions. Other native first-pass failures still require individual comparison.

## Publisher-scoped relay history `b3ae9fa`

Each formation participant and invitation refusal observer binds its setup and control readers to the public intent and the configured relay before network I/O. Operating wallets bind their readers to the authenticated publisher roster and wallet checkpoints. The earlier implementation still had an alternative reader that split timestamp ranges for a single unscoped author. It kept a second retry schedule and proposed a single cursor across relays. Removing it leaves one reader per route whose progress remains owned by application admission. The independent Tally checkpoint read still filters by the author and its exact checkpoint tag.

The tested release has 89,862 coordinator lines in 279 production files. Core and engine counts stayed at 25,138 and 43,864. The Rust Wasm decreased from 12,784,215 to 12,770,754 bytes. The browser confirmed and restored all nine advertised configurations. This includes a blocked MuSig2 replacement, a FROST spend after two relay restarts, and successful 3-of-5 FROST and P2WSH spends after a non-terminal decline. The script 2-of-2 run used physical controls, started on an independent formation relay, interrupted an Electrum scan, and restored with the formation relay down. [Nine payment receipts](../../build/reduction/b3ae9fa/regtest.json) · [Browser bundle](../../build/reduction/b3ae9fa/web) · [59 checksums](../../build/reduction/b3ae9fa/sha256.json)

The socket group passed 267 tests, including finite reads and durable retry after disconnect. Two tests of the removed scheduler were retired. The formation group passed 93 tests with one ignored vector generator. The observer recovered 65 completed payments under a seven-event page cap with the sending wallets offline, including a restart partway through recovery, in 519 seconds. This test also passed on the preceding single-formation release in 524 seconds.

In an initial build the system archiver left 69 SQLite and secp256k1 imports unresolved in the wallet Wasm. The packaging checks passed and the browser failed on startup. The LLVM tools specified in the README produced a module with zero unresolved host-C imports. The new build check executes wasm-bindgen’s synchronous initializer before the Kotlin build. The original failed artifact and the working earlier release served as negative and positive controls.

## Shared journal preparation `393d3dd`

The proposer and approver now use the same code for reserving a payment, reserving capacity, preparing its journal append and adopting the matching worker receipt. Their explicit consent actions, host binding, checked input proof, private entry and completion still follow their distinct paths. Each receipt is checked against the original read revision and requested record. A failed or indeterminate adoption forces a reopen. A reported admission failure after a callback ran still preserves the obligation that callback created.

All nine browser configurations signed, confirmed and restored. The Rust Wasm measured 12,766,328 bytes. Both the previous and changed implementations passed all 16 ordinary approval-preparation cases. Ten optional scale and timing diagnostics remained ignored. The initial proposer groups passed 21 of 23 on the reference and 22 of 23 on the change. Each failure occurred during fixture setup when an advisory nonce supply read reused a chain sample after the fixture had serviced the other wallets. After using the existing fresh-sample helper, all 23 changed-build cases passed in individual stores. Coverage included original command cancellation, ambiguous writes, recovered consent, host failure, private-entry exclusion and writer death. [Release checksums](../../build/reduction/393d3dd/sha256.json) · [Nine browser payments](../../build/reduction/393d3dd/regtest.json) · [Native proposer cases](../../build/reduction/393d3dd/native-proposer.json)

A separate 3-of-5 FROST exercise funded 32 outputs and asked the wallet to pay an amount greater than the value of any 31. Bitcoin Core confirmed the 32-input spend on both the wallet-handle release and the single-reader release. Each recovered the original wallet and a confirmed balance of 21,134 sats after a 3,865-sat fee, with two members offline. In a native 32-input fixture, one supplier needed 248 turns to make all 96 requested nonce positions available. Correcting the pre-proposal test allowance retained all required positions. [Large-payment receipts](../../build/reduction/b3ae9fa/maximum-inputs.json) · [Native reference run snapshot](../../build/reduction/b3ae9fa/native-reference-snapshot.json)

## One inbound transaction `f4ef470`

Seven wrapper methods appended empty argument lists on the way to the same ledger transaction. The relay pump now passes one batch with named fields for sightings, PSBTs, seen events, retry and acknowledgement state, retained originals, scoped recovery, lifecycle controls, input metadata, introducers, receipts and quota charges. The normal pump supplies every field. The fixed-manifest admission path supplies just the facts it has verified. The transaction still merges before committing receive progress, verifies protected journal completion, and retains its reopen behavior after ambiguous persistence.

The coordinator measures 89,686 production lines. The pure protocol crate and web engine remain at 25,138 and 43,864. The candidate passed 38 proposal store cases, 16 ledger-ordering cases, 25 admission cases, 12 republication cases, the lost-acknowledgement test and the mixed-publisher deferred-history test. All nine advertised wallet and quorum combinations paid on regtest, including replacement, relay outage, a non-terminal FROST decline and a split-relay script payment. The peer reloaded its pending proposal and a separate founder restored each wallet. Two earlier five-seat FROST runs exceeded the fixture wait at different stages. The successful rerun used a disposable RAM filesystem and the same production bundle. [Native test counts](../../build/reduction/f4ef470/native.json) · [Nine confirmed transactions](../../build/reduction/f4ef470/regtest.json) · [Release file checksums](../../build/reduction/f4ef470/sha256.json)

### Many-input qualification

The stress driver funds equal outputs and requests more than the value of all but one. It then obtains the actual input count, recipient amount, fee and confirmation from Bitcoin Core. At eight inputs, a 3-of-5 script spend on the shared-preparation release confirmed and restored with two seats offline. At 32 inputs the 3-of-5 FROST wallet passed on the reference and single-reader releases. A 32-input 3-of-3 MuSig2 payment also confirmed and restored on the single-reader build. An earlier attempt stopped waiting after two minutes. An archived reference run still lacked a complete session after six minutes. Sampling the successful single-reader run showed that the wallets initially had contributions for different manifests. Eventually all three verified bits belonged to the first proposer’s single group. Combining signatures across manifests would give an incorrect result.

The 3-of-5 script wallet did not produce a review for 32 inputs on either tested build. Its negotiated operation counts a maximum-size signature entry for every key in every input. For five derivations per input, those PSBT fields alone require 17,440 bytes, above the 16,384-byte protocol ceiling. The observed browser messages described a pending check or unavailable history. They do not identify which check returned first on either run. [Operating verifier](../../crates/roundtable/src/table/negotiation/operating.rs) · [Negotiated limits](../../crates/roundtable-core/src/negotiation/types.rs) · [Actual spends and observations](../../build/reduction/b3ae9fa/large-payment-scenarios.json)

## Transaction-specific signing evidence `702b93c`

Before committing a signed script PSBT, the coordinator used to select every SQLite latch row and merge the result with every protected journal authorization. SQLite also received a row for each signed input. The wallet now checks whether the protected journal still authorizes the exact transaction and input set. Settlement is a terminal refusal at this boundary. Fresh stores omit the SQL mirror and index. The protected `latch_meta` watermark still detects missing or rolled-back journal history. Old mirror rows can remain in existing databases.

The reference check refused an absent authorization and a different input, then exercised signing, settlement, cleanup and reopening. On the revised implementation, a newly created store had no SQL latch. Even after a test inserted a matching obsolete SQL row, F2 refused a signature commit, logged no new fact and queued no event. Another test refused a repeated F2 after settlement, before cleanup. Late public chain observations and the wallet's historical transaction view still use the settlement record.

All nine production browser wallet/quorum combinations paid and restored. The exact revision also signed pending script payments in both directions across `f4ef470`: a co-signer opened an existing store on upgrade and the older program opened a fresh store made by the revised release on downgrade. All 59 files were hash-verified after archival. The release Rust Wasm was 12,754,727 bytes. The first fixture invocation omitted the package-manager binary directory from PATH and stopped at download verification. The corrected runner checked for Node and Tesseract before opening a profile. [Browser receipts](../../build/reduction/702b93c/regtest.json) · [Pending script upgrade and rollback](../../build/reduction/702b93c/mixed-builds.json) · [Release checksums](../../build/reduction/702b93c/sha256.json) · [Initial setup attempts](../../build/reduction/702b93c/setup-attempts.json)


The exhaustive reference run at `9a96e55` completed all 2,092 entries with 2,046 passes, 27 ignored tests and 19 first-pass failures. Each test had a separate temporary store. Later checkpoints corrected specific faulty assertions, exclusive SQLite test connections and pre-proposal scheduling assumptions. All 19 original failures subsequently passed in separate disposable stores on the integrated coordinator test tree `b9826aa`. The complete 2,092-case run was on the reference revision. [Individual failure rechecks](../../build/reduction/9a96e55/native-failure-rechecks.json). A detached trial also drove a synthetic 32-input MuSig2 table for 450 turns after reopening one peer and did not observe every member complete. That fixed-turn diagnostic differs from the successful browser run, which observed one verified three-signer group and a Bitcoin Core confirmation. Keep the distinction when evaluating any future removal of signing continuations. [Reference totals](../../build/reduction/9a96e55/native-first-pass.json) · [Individual first-pass results](../../build/reduction/9a96e55/native-first-pass.jsonl)

## Catalog and hardware projection removal `6f54f85`

The unused independent-signature catalog could prepare a PSBT, derive public signing tasks, accept signatures, merge them and finalize a transaction. The software webapp uses BDK to sign script PSBTs and RoundTable’s operating wallet to coordinate and verify them. Its formation negotiation still uses the catalog’s public policy projection. Removing the alternate transaction path and the unused catalog importer saved 437 core lines. Removing a BIP-388 template that was built during every script-wallet construction saved another 59. The wallet’s two ranged descriptors continued to produce the same external and internal addresses and witness scripts. [Descriptor comparisons](../../build/reduction/6f54f85/script-wallet-vectors.txt) · [Policy projection samples](../../build/reduction/6f54f85/policy-projection-comparison.txt)

At this revision 335 core unit tests, one frozen-record integration case, 14 web-engine cases and 33 browser worker tests passed. All nine browser wallet/quorum combinations confirmed a payment, reopened the co-signer’s pending proposal and restored a founder in a fresh profile. One physical-control attempt missed the Review button and another could not recognize the light recipient placeholder. Inspection of the rendered Send form identified the visible Paste action beside the editable field. The final test waited for the Send page, physically typed each value, observed its draft and used the rendered Review button. [Nine receipts](../../build/reduction/6f54f85/regtest.json) · [Verified release files](../../build/reduction/6f54f85/sha256.json)

Three additional payments tested the wallet-local coordinator role. On a 2-of-3 script table, seat 2 proposed and signed with seat 3 while the founder was offline. On a 3-of-5 FROST table, seat 3 proposed with the first two seats offline. On a 3-of-3 MuSig2 table, seat 2 proposed and the founder participated in the unanimous quorum. In each case a separate receiving wallet read the expected proposer seat before reload, Core confirmed the spend, and a new profile restored the original founder as seat 1. [Non-founder proposer receipts](../../build/reduction/6f54f85/member-proposals.json)


## Public policy and key-path intake at `84cfaca`

The wallet now installs one public Bitcoin policy from the locally admitted agreement. Script intake uses its P2WSH wallet policy. MuSig2 and FROST share the reviewed transaction, resolved coins and signature-hash calculation. The wallet still owns its signing capability. The Nostr event format and signed descriptor text are unchanged by these commits.

All ten instrumented activations installed the same profile on both revisions. The previous script path called the stored recovery accessor six times in an ordinary activation and seven on one restore. The new script and MuSig2 paths use the archive already returned by the durable commit. FROST reduced six accessor calls to two, which still protect recovery of its signing scope and local share. Each of the three FROST activations also reduced two explicit certificate checks to one. These counters describe the member activation interval. [Per-activation observations](../../build/reduction/84cfaca/activation.json)

The first release matrix confirmed and restored eight advertised wallet/quorum combinations and three independent member-originated proposals. The ninth case, blocked MuSig2 replacement at 2-of-2, reached the blocked state after mining 580 blocks. The browser timed out waiting for a replacement offer. Four focused native tests for replacement inputs, fresh consent, blocked authorization and late originals passed on both builds. An independent rerun against the same release observed the blocked state, offered a replacement, confirmed the separately approved transaction and restored the wallet. The initial timeout remains recorded. [Retry receipt](../../build/reduction/84cfaca/replacement-retry.json) · [Matrix attempts](../../build/reduction/84cfaca/matrix-first-run.json) · [Native comparison](../../build/reduction/84cfaca/replacement-native.json)

Two tests formerly driven by pre-Tally offers now use real Tally member visits. With a third member offline, a proposer received a completed 32-input, 32-output FROST PSBT and verified every final witness under the 16,384-byte limit. Separately, an offline observer admitted a signed payment to an agreed recipient. In a diagnostic that interleaved both wallets on one native test thread, the reference and candidate both stopped partway through signing and remained incomplete through 736 turns. Staged visits completed on the candidate with the existing signing and storage deadlines. This distinguishes the demonstrated end-to-end route from the unresolved scheduling case. [Maximum payment results](../../build/reduction/95a6214/maximum-frost.json)


## Ordinary SQLite errors and the combined browser release

At `e8334ba`, 499 storage call sites use the same conversion from a SQLite error to the ledger's ordinary I/O failure. A separate compiler pass gave every candidate closure an explicit SQLite error parameter. Seventy-two candidates failed that check and kept their original mapping. The remaining conversions compiled on both the native and browser targets. Capacity, context mismatches, uncertain commits and poisoned-store recovery retain their specific outcomes. Twelve native cases covering failure, rollback, credit and reopening passed on both revisions. [Comparison](../../build/reduction/e8334ba/comparison.json)

The combined release at `aa6af08` passed all nine advertised wallet/quorum cases. The 2-of-2 MuSig2 replacement used a different transaction ID, received fresh approvals, confirmed in Bitcoin Core and restored. The protected release bundle has 59 files. The two later test-fixture files account for the source difference between this release and the integrated crate. [Regtest receipts](../../build/reduction/aa6af08/regtest.json) · [Release checksums](../../build/reduction/aa6af08/sha256.json)


## One threshold feature set for the preview coordinator

The browser engine uses both Tally and FROST in its production Cargo dependency. The coordinator now requires those capabilities from core, and script multisig still selects its P2WSH policy at runtime. An independent core consumer can select its own features. The coordinator build with default features disabled compiled after the change. It previously failed at an unmatched Tally offer and an incomplete act initializer.

At `2655759`, 616 of the 715 removed production lines contained only configuration attributes. Excluding those attributes from both measurements leaves 99 additional lines removed. Core and engine totals did not grow. [Measurements](../../build/reduction/2655759/line-breakdown.json)

Rust 1.85 expanded the old and selected library in the same source path on the native host and the release Wasm target. Mechanical selection differed by one trailing struct-field comma after omitting documentation and the resolved guard attributes. The final cleanup also named the selected snapshot version and read the immutable refusal outcome and sole FROST preference once. The remaining token values and delimiters matched on both targets. Both complete native workspaces compiled and listed the same 2,035 tests. All 36 chosen recovery, threshold and storage cases passed on both revisions. [Expanded comparison](../../build/reduction/2655759/expanded-comparison.json) · [Native cases](../../build/reduction/2655759/native.json)

All nine advertised quorums signed, confirmed and restored on the 59-file release. The cases included split relays, an interrupted scan, quorum-preserving declines, relay restart and a separately approved blocked-payment replacement. [Confirmed payments](../../build/reduction/2655759/regtest.json) · [Release file hashes](../../build/reduction/2655759/sha256.json)


## First-release nonce supply and restored cache ownership

At `40b1c02` normal wallet turns stopped minting the old fixed offers. Tally supplies all advertised MuSig2 and FROST quorums. New native coverage checked that every eligible proposer could retrieve the original owner's usable supply before activation went idle. A 3-of-5 FROST owner handed off 96 pairs to each of the four other proposers. A reopened FROST wallet with its pool already full requeued the stored public seal without a spending share. Allocation remained unchanged and a missing host marker denied advertisement. The shared allocator and retirement tests still exercise process death at their durable boundaries. Manual-offer tests cover the saved and queued cuts separately.

A finite-read fixture had depended on unrelated preprocessing traffic. On a sparse relay using plain EOSE the last publisher returned a singleton at the observed cap. The reader retained an unresolved timestamp gap. The test suite now exercises both outcomes. Explicit finish/more hints let a fixture establish coverage of the rows it returned. With plain EOSE, the gap keeps the read unconfirmed, and a later valid Bitcoin approval still completes the payment. The production relay rules are the same in these cases.

With an injected SQL refusal, the old orphan test needed an explicit sweep after reopen. The store now removes rows lacking a protected allocation, supply header or pending signing obligation on open. This recovery does no writes for a healthy cache. A known rolled-back optional deletion preserves the rest of the wallet; a later healthy open removes the stale row. The positive control checked the actual signed offer and its delivery obligations across reopen. The F2 change uses one verified journal lookup for the specific transaction. [Storage fault checks](../../build/reduction/3d9ba18/orphan-recovery.json) · [F2 comparison](../../build/reduction/f019b26/comparison.json)

The combined build `3d9ba18` confirmed and restored payments across the nine advertised quorums. All 120 executed cases in the affected native fixture families passed, including two-input MuSig2 payments accepted by Bitcoin Core at 2-of-2, 3-of-3 and 5-of-5. The two lifetime storage runs remained opt-in. The three earlier native tests migrated to Tally also passed with the old offer path refused. [Browser receipts](../../build/reduction/3d9ba18/regtest.json) · [Native cases](../../build/reduction/3d9ba18/native-supply.json)


## Bounded outbox replay and Tally supply receipts

The first bounded outbox release at `ecb75be` passed nine standard browser cases, three independent originators and the 32-input FROST case. Its 64-row payment read used one SQLite statement and preserved the reference page order and original envelopes. A further negative test combined an oversized envelope with a negative timestamp or declared size. The reference returned a storage error. The first optimization skipped the row. The final reader validates the scalars first. [Initial browser receipts](../../build/reduction/ecb75be/regtest.json) · [SQL trace](../../build/reduction/ecb75be/page-comparison.json) · [Corrected scalar test](../../build/reduction/f6b8a65/outbox-malformed-fixed.log)

The receipt regression compared acknowledgments for the signed offer and checkpoint under one ordered relay set. Previously acknowledgments from separate relays for different events could complete a single logical majority. The corrected store requires a majority for each exact event and retains the event-specific acknowledgment after a completed outbox row is cleared. A real peer saw zero usable positions after the first event and 32 after the pair in either order. This readiness signal controls the initial supply handoff. Spending still requires wallet consent, an eligible current nonce and successful Bitcoin verification. [Before](../../build/reduction/91bb30e/exact-supply-handoff-before.log) · [After](../../build/reduction/91bb30e/exact-supply-handoff-changed.log) · [Peer test](../../build/reduction/91bb30e/offer-head-peer-check.log)

At `a818623`, all 81 focused native cases passed, including interrupted independent proposals and real MuSig2 multi-input Bitcoin witnesses. All 13 browser payments confirmed and restored. The 32-input, 3-of-5 FROST transaction used three signers with two seats offline. All 59 release files were archived with verified SHA-256 hashes. The inverse change for integration commit `b6ae008` reproduced its first parent tree. [Native cases](../../build/reduction/a818623/native.json) · [Transaction receipts](../../build/reduction/a818623/regtest.json) · [Release hashes](../../build/reduction/a818623/sha256.json) · [Rollback](../../build/reduction/b6ae008/rollback.json)


## Single-pass admission and shared projection checks

The release engine at `68d53ce` confirmed 13 independent Bitcoin Core regtest transactions. Each case reloaded the pending proposal and restored a wallet. One five-seat formation stalled before funding while a participant's recovery file was still unverified. Its fresh-profile run completed formation, payment after a decline and recovery. The group combines authenticated file framing and immutable receipt checks with shared SQLite material inspection. The comparison ran 76 common native tests on each side and two additional binding and format regressions on the new side. The filesystem-mutation test ran on APFS on both sides. The final SQL fault test also checked that missing material can enter repair while conflicting seals, memo or PSBT bytes cannot produce a receipt. [Wallet/quorum receipts](../../build/reduction/68d53ce/regtest.json) · [All native outcomes](../../build/reduction/68d53ce/native.json) · [Source and recovery operations](../../build/reduction/5ca5c4c/comparison.json) · [Release hashes](../../build/reduction/68d53ce/sha256.json)


## First-release formation and journal recovery

The web release at `bc5f191` confirmed 13 distinct regtest transactions on the first run of every scenario. Wallets at all nine supported quorums reloaded their proposal and restored from the backup written by this build. Three additional payments originated at another seat. A three-of-five FROST wallet spent 32 inputs with two seats offline. The 104 passing native cases cover current formation, receipt reconstruction, closure identities and journal recovery. The remaining selected case is an opt-in agreement-vector generator. The 59 archived release files match their recorded hashes. Reversing the integration commit `2d113fd` in an independent Git index reproduced the exact tree at `53bccb2`. [Bitcoin receipts](../../build/reduction/bc5f191/regtest.json) · [Native cases](../../build/reduction/bc5f191/native.json) · [Release files](../../build/reduction/bc5f191/sha256.json) · [Source inverse](../../build/reduction/2d113fd/rollback.json)


## Current relay checkpoint, signing deadline and developer log

All 13 scenarios on `882cd89` confirmed and restored a fresh wallet on the first attempt, including the split-relay script case, a MuSig2 replacement, partial declines, three peer-originated proposals and 32-input FROST. Native tests covered exact route scope, unsupported or unversioned checkpoints, damaged current repair work and the deadline that the original signing read committed. Two of the 317 selected cases were opt-in and all 315 runnable cases passed. The accompanying developer log change passed 22 Kotlin contract tests and a real browser export. The 59 archived web files match their SHA-256 digests. Reversing `8ed3538` reproduced its first parent tree. [Transactions](../../build/reduction/882cd89/regtest.json) · [Native cases](../../build/reduction/882cd89/native.json) · [Export](../../build/reduction/c2f75cc/verification.json) · [Release files](../../build/reduction/882cd89/sha256.json) · [Revert proof](../../build/reduction/8ed3538/rollback.json)


## Exact signing history and current formation storage

The production release at `6ae9afa` confirmed all 13 browser regtest payments on the original attempt and restored a wallet in each case. It covers the nine supported table/quorum combinations, three additional peer-originated payments and a 32-input 3-of-5 FROST spend. The targeted native run passed 237 cases with four opt-in cases skipped. Release packaging produced 59 verified files. The rollback check reproduced the exact first-parent tree of integration commit `553a938`. [Bitcoin and restore receipts](../../build/reduction/6ae9afa/regtest.json) · [Native tests](../../build/reduction/6ae9afa/native.json) · [Hashes](../../build/reduction/6ae9afa/sha256.json) · [Source inverse](../../build/reduction/553a938/rollback.json)


## Web wallet profiles and admission retry

The release at `6a0b202` passed all 13 browser cases on the first attempt, including nine wallet/quorum configurations, three additional peer-originated payments and 32-input FROST. All 59 assets were hash-verified. Native formation passed 93 cases, with the optional vector generator skipped. All 335 portable core tests passed. A fresh Gradle process ran the 132 Kotlin contract tests in Chrome across 24 suites. The encoded account vectors cover HD keys and FROST shares. The production and test changes are reversible together via `fc1f6ae`; its inverse reproduced the first parent tree. [Payments](../../build/reduction/6a0b202/regtest.json) · [Native](../../build/reduction/6a0b202/native.json) · [Core](../../build/reduction/6a0b202/core-tests.json) · [Kotlin](../../build/reduction/6a0b202/kotlin-contract.json) · [Hashes](../../build/reduction/6a0b202/sha256.json) · [Rollback](../../build/reduction/fc1f6ae/rollback.json)


## One wallet profile per table

At `5496204` all 13 browser payment and restore scenarios completed. The first MuSig2 2-of-2 replacement timed out in a test step covering parent eligibility, opening the editable draft, editing the payment and acquiring the child approval review. The original log does not identify which wait expired. The first member-originated MuSig2 3-of-3 payment timed out while the draft was checking readiness. Both scenarios passed on fresh profiles under the same uninstrumented assertions and also on separate traced runs on both `5496204` and `6a0b202`. The comparisons establish successful end-to-end behavior and leave the intermittent stall unexplained. All 336 core and 93 runnable native formation cases passed; one vector generator remained opt-in. The archived release contains 59 verified files, and reversing `f3f2458` reproduced its first parent. [All payments](../../build/reduction/5496204/regtest.json) · [Traced scenarios](../../build/reduction/5496204/musig-comparison.json) · [Native cases](../../build/reduction/5496204/native.json) · [Hashes](../../build/reduction/5496204/sha256.json) · [Rollback](../../build/reduction/f3f2458/rollback.json)


## Replacement offer during signature recovery

A phased 2-of-2 browser run on `5496204` captured an eligible-looking, completely blocked parent. At dispatch the selected parent, authority fingerprint and Tally revision all still matched, and the public status allowed replacement. Signature recovery was queued. The wallet UI refused to open the draft in that state and the test timed out at the new opening label. A separate run on `55f3ecb` completed with an incomplete recovery report. The earlier runs with the old combined label cannot be attributed to this specific cause individually.

A native regression exercised a real blocked MuSig2 proposal, actionable chain inputs and a requested signature recovery. On the reference it failed at the assertion that the wallet must withhold a replacement offer during active recovery. The same case passed at `4bdfae7`, where both queued and actively reading repair states postpone replacement advice. The production browser test checks the same contract before opening a draft. [Captured public gate](../../build/reduction/4bdfae7/browser-gate.json) · [Native results](../../build/reduction/4bdfae7/native-comparison.json)


## Supply outbox allocation and exact retry

On the same two signed-event identifiers, SQLite counted six row changes when the reference first queued the pair. Repeating it after one event was accepted changed four rows and owed the accepted envelope again. The first-release schema on `53e583a` records the allocation on each outbox row, keeps a sparse lookup index and preserves acceptance for the same envelope pair and relay set. SQLite counted four changes initially and zero on both partial and fully accepted retries. All 116 affected native cases passed. The 59-file browser release confirmed and restored all 13 regtest scenarios on their first attempt. [SQLite row changes](../../build/reduction/53e583a/row-change-comparison.json) · [Native cases](../../build/reduction/53e583a/native.json) · [Bitcoin receipts](../../build/reduction/53e583a/regtest.json) · [Release hashes](../../build/reduction/53e583a/sha256.json) · [Verified inverse](../../build/reduction/53e1290/rollback.json)


## Qualified repair-aware replacement release

All 13 first-attempt browser scenarios on `d1f94c1` confirmed a regtest transaction and restored a wallet. The focused 2-of-2 MuSig2 run separately expired the parent’s signing resources, opened the replacement, approved the edited transaction and restored a fresh founder. The test rejects a positive offer while original-signature repair is queued or reading. A recorded failure on the earlier release had exactly that contradictory state. This isolated correction added five production coordinator lines. [Full matrix](../../build/reduction/d1f94c1/regtest.json) · [Focused receipt](../../build/reduction/d1f94c1/replacement-regtest.json) · [Release hashes](../../build/reduction/d1f94c1/sha256.json) · [Rollback](../../build/reduction/56b19a0/rollback.json)

## Current FROST checkpoint storage

At `13cb129`, killing the wallet immediately after the settlement record and reopening it left five signing files for four distinct protected references. One file held the nonce domain. The four remaining files held two signed public checkpoints. Each checkpoint appeared twice with identical identifiers, signatures, tags, timestamps and ciphertext. The publisher and relay serialized their seven JSON properties in different orders. The content-addressed store hashed those different byte sequences. [File inventory](../../build/reduction/13cb129/checkpoint-file-identity.json) · [Failing recovery assertion](../../build/reduction/13cb129/settlement-before.log)

The storage change reuses the event scanner, signed-field checks and publisher's event renderer. The relay may reorder properties, and the protected file now has the publisher's byte layout. Reload still authenticates each referenced object. The two encodings produced identical stored bytes in the focused test, which also rejected a changed signature. The same crash fixture at `ccaff34` passed each of the four settlement interruptions and checked every retained reference as well as the total file count. No historical store migration is required for this preview. [Wire check](../../build/reduction/244d54f/checkpoint-wire-test.log) · [Recovery cases](../../build/reduction/ccaff34/frost-intake.json)

The combined storage release at `458d519` confirmed and restored 13 distinct regtest transactions on the first attempt. The nine advertised table and quorum combinations, three additional peer-originated payments, and the 32-input FROST payment all completed. The checked production bundle contains 59 files. Across 239 native checkpoint, proposal, signing and recovery cases, 236 passed and three opt-in benchmarks stayed ignored. [Browser receipts](../../build/reduction/458d519/regtest.json) · [Bundle digests](../../build/reduction/458d519/sha256.json) · [Native results](../../build/reduction/458d519/native.json)

## Current-only signing wire and the checkpoint budget

The production bundle at `c0a14fb` confirmed and restored all 13 browser scenarios on the first attempt. Its threshold manifests and standalone supply use authenticated Tally offers. The script wallet still signs through BDK. There are 59 archived assets and 13 distinct regtest transactions. [Browser results](../../build/reduction/c0a14fb/regtest.json) · [Bundle digests](../../build/reduction/c0a14fb/sha256.json)

A separate capacity fixture prepared a real local signing act, left only its existing journal reservations available, and demonstrated that an ordinary unreserved write was refused. On `8be2403` the required public checkpoint then failed with a capacity error. On `0d10d4d` only the matching local plan, private attempt, owner, scope and exact native nonce claim can draw on that act's budget. Each of the three checkpoint stages can draw once. The accounting receipt grants no private entry, relay confirmation, publication or release authority. Both the one-component MuSig2 case and 96-component FROST case saved and released their original result. [Reference](../../build/reduction/8be2403/pressure-reference.log) · [Seven current cases](../../build/reduction/0d10d4d/protected-budget.json)

For a host write that lost its receipt, two signing attempts produced no public result and entered no signer. Reopening and reconciling left the disputed native positions skipped. The store also refused a local decline against the retained signing intent. [Current claim and decline test](../../build/reduction/0d10d4d/protected-budget.json)

## First-release relay progress and journal opening

The release at `b37564a` confirmed and restored 13 distinct payments. Twelve cases passed on the first attempt, including 32-input 3-of-5 FROST. The peer-originated 3-of-3 MuSig2 draft initially timed out before reaching approval readiness. A fresh retry with public readiness sampling reached confirmation and restore. The first timeout remains in the release evidence. The journal opening comparison covered 17 store shapes at four database sequence numbers each. It compared selected files, replayed entries, recovery flags, and exact refusal classes. [Regtest receipts](../../build/reduction/b37564a/regtest.json) · [Comparison](../../build/reduction/b37564a/open-comparison.json) · [Recovery suite](../../build/reduction/1d3d0f8/native-recovery.json)
