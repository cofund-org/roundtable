# Review round 6: five domain lenses

Date: 10 December 2026. Subject: version 3.3 of [the design](post-quantum-multisig.md) and draft 0.2 of [the specification](p2mr-multisig-spec.md).

Five reviewers each took one domain. Each domain is associated with Bitcoin Core contributors known for it. These are approximations of each domain's concerns, not anyone's views.

| Lens | Domain | Report |
| --- | --- | --- |
| Cryptography | Signature schemes, nonces, domain separation; the area of Jonas Nick and Tim Ruffing | `review-13-crypto-lens.md` |
| Wallet | Descriptors, PSBT, backups, coin selection; the area of Ava Chow and Murch | `review-14-wallet-lens.md` |
| Mempool policy | RBF, package relay, pinning, fees; the area of Gloria Zhao and Greg Sanders | `review-15-policy-lens.md` |
| Consensus and migration | Soft-fork dependence and upgrade safety; the area of Anthony Towns and Matt Corallo | `review-16-consensus-lens.md` |
| Privacy | Fingerprinting, linkability, server and relay metadata | `review-17-privacy-lens.md` |

**Code claims, verified directly.** The claims about RoundTable's code and the node held:

- the 128 KiB attachment limit (`crates/roundtable-core/src/app/files.rs:11`);
- approval refusing any input that has a spender in the mempool (`crates/roundtable/src/table/member/proposals.rs:721-726`);
- the `server.relayfee` call (`web/engine/src/electrum/command.rs:141`);
- the 101 kvB cluster limit (node `policy.h:74`).

**Specification findings, visible in the specification itself:**

- chunk nonces reused across every member's recovery file;
- state recorded per position, not per key;
- a distinctness rule that rejects static keys.

## What every lens confirmed

- **The script.** One k-of-n `OP_CHECKSIGADD` leaf with hybrid keys is correct, and it is unforgeable if either half holds.
- **The dummy key.** It cannot be signed for, and the node never checks it.
- **Depth-0 recovery and identity keys** can never sign statefully, and stay far inside their stateless budget.
- **Zero-randomness P-521.** It is safe across many messages, and its 1,024-bit nonce reduction leaves no usable bias.
- **The fee floor** is correct: any mix of signatures relays on first broadcast.
- **Standardness.** It passes with no limit on post-quantum leaf items and no sigops.
- **Per-address keys with the dummy key** never link unspent addresses.

## The main tension: per-address keys or static keys

The lenses disagree.

- **For static keys:**
  - The wallet lens finds them better for backup, watch-only and hardware signers. Under BIP388 a static key works as an ordinary key placeholder; a growing list of batch keys does not.
  - The consensus lens prefers them at migration time, when every funded address's main-leaf hash would otherwise be needed.
- **Against static keys:**
  - The privacy lens finds that one member on a static key links every later spend of the table on chain. Its key appears in every main leaf, and a stateful signature also shows its running count.
  - The cryptography lens finds that the specification cannot yet record a static key's state correctly.

**Resolution.**

- **Per-address keys stay the default** for this wallet type on Shrincsnet, for privacy and a narrower reach of state mistakes.
- **Static keys stay a specified fallback.** They are fixed (state per key, a gap limit, allowed in the Offer), and their linkability is stated plainly.
- **For a mainnet standard the choice is reopened.** If the soft fork drops the stateful path, the privacy lens's alternative applies: per-address keys of depth 0, signing statelessly. They keep unlinkability, but still need batches.

## Findings and evaluation

### Cryptography

| # | Finding | Severity | Verdict |
| --- | --- | --- | --- |
| C1 | **The recovery file reuses nonces.** One key per table, and the chunk index as the nonce, across every member's file and every re-export. Two files leak the XOR of their contents and allow forged chunks. The header and chunk count are unauthenticated. | High | **Adopt.** A random 32-byte file id goes into the key derivation, with 24-byte XChaCha20-Poly1305 nonces. Chunks follow STREAM-style construction with a final-chunk flag, and the header is authenticated. |
| C2 | **A static key's state cannot be expressed.** State is per position, while a static key's 4,096 leaves span every position: two coins would both sign with leaf 0. The distinctness rule also rejects static keys. | High | **Adopt.** State is recorded per key identity, with a counter range per tree shape. Distinctness applies between members and within a leaf, so a member's own static key may repeat across positions. |
| C3 | **The 88-bit fingerprint gives about 44-bit collision security.** That matters only if every relay colludes. | Medium | **Adopt as wording.** Under the trust model the fingerprint is a convenience. The documents say it gives no protection if every relay colludes, and principle 5 no longer calls it an out-of-band check. |
| C4 | **SHRINCS signs `m ‖ σP`, but reservations are bound to `m`.** A changed P-521 implementation plus lost stored bytes would reuse a one-time key. | Medium | **Adopt.** Compute σP first, and bind the reservation to H(ctx ‖ m ‖ σP). A different hash on retry burns the position and signs statelessly. |
| C5 | **Signatures are not verified before they are stored.** A fault in deterministic signing leaks keys. | Medium-low | **Adopt.** Verify both halves before storing. On failure, burn the position and sign statelessly. |
| C6 | **Main-leaf hash records are protected only by the table-root key.** | Low-medium | **Adopt.** They are hints. No address is shown or used as change from hints alone. An exported file's hash list carries one identity signature. |
| C7 | **The `t + 2^31` retry can never fire,** and it collides with a real position. | Low | **Adopt.** Abort instead, as bdk does. |
| C8 | **Derivation hygiene.** No setup id in derivation. One seed across tables gives the same recovery and identity keys. The "matches the forks" claim is true of the path only. | Low | **Adopt.** Add the setup id to every label's input, and state that only the path matches. |
| C9 | **Gaps in the specification:** checkpoint nonce placement, tag versions, "digest". | Low | **Adopt.** |

### Wallet

| # | Finding | Severity | Verdict |
| --- | --- | --- | --- |
| W1 | **The recovery file outgrows the 128 KiB import limit.** Each top-up adds a 5,909-byte identity signature. | High | **Adopt.** Give this type its own limit of 4 MiB. Top-ups sign blocks of up to 64 keys per member per signature. State the growth formula. |
| W2 | **The read-back gate was lost in version 3.2.** An address could reach a payer while only one device can rebuild it. | High | **Adopt.** An address is shown or used as change only once every member's batch covering it is stored locally and has been read back from relays: W relays for the member's own batch, at least one for the others'. |
| W3 | **The keypool problem is worst on change,** with only 5 change addresses kept ahead. | High | **Adopt.** Keep 50 change addresses ahead. Prompt for export when change passes the member's own exported file, and after any device record. |
| W4 | **Static keys are not yet BIP32-like:** there is no gap rule, and they cannot appear in the Offer. | Medium | **Adopt** for the static source. |
| W6 | **Coin selection is unspecified.** | Medium | **Adopt.** Price each coin at its k smallest expected signatures. Use branch-and-bound with the waste metric under the input limits. Exclude uneconomic coins. Offer consolidation after a restore. |
| W7 | **Unconfirmed chains break at the cluster limit,** and no child transaction can help. | Medium | **Adopt.** This type spends confirmed coins only. |
| W8–W10 | **Fixed dust numbers, change missing a batch, attribution at reused addresses.** | Low-medium | **Adopt.** Derive the floors from the quorum's spend cost. Wait for a missing change batch rather than treat the output as foreign. Note the attribution limit. |
| W11 | **Hardware compatibility is overstated.** The keys, tree shapes and one-address policies differ from the Ledger fork. | Medium | **Adopt as wording.** |
| W12 | **BIP388 placeholders over a growing key list do not work.** | Medium | **Adopt as wording.** Placeholders work for static keys. Per-address keys need a verifiable key-list extension. |
| W13 | **PSBT needs.** Fields for leaves, signatures by key and leaf, key origin with device id and coordinates. Leaf scripts only for external signers. | Medium | **Adopt for stage 7.** |

### Mempool policy

| # | Finding | Severity | Verdict |
| --- | --- | --- | --- |
| M1 | **The replacement rule overcharges every bump by 3.7 to 4.3×.** | High | **Adopt.** Price a bump at its expected size. At finalizing, pick k signatures whose actual size meets the node's absolute-fee and diagram rules. If none do, wait for another signer or bump with CPFP. |
| M2 | **No code path can approve a replacement of a transaction in the mempool.** | High | **Adopt.** A replacement flow for this type that admits the declared replaced transaction and its descendants as spenders. |
| M3 | **Descendants and other conflicts are ignored.** | Medium | **Adopt.** Find them through Electrum's `blockchain.scripthash.get_mempool` before pricing. |
| M4 | **An insider can broadcast a heavier witness first.** | Medium-low | **Adopt.** After broadcast, read back the server's copy and show its real fee rate. |
| M5 | **No P2A anchor, no TRUC. Bump with CPFP from change.** | Medium | **Adopt.** |
| M6 | **Worst-case transactions fill the 101 kvB cluster.** | Medium | **Adopt.** Caps of 30 inputs (2-of-2, 2-of-3) and 20 (3-of-5), confirmed inputs only, and the dynamic 400,000 WU check as the authority. |
| M7 | **The wallet cannot read the live fee floor.** | Medium | **Adopt for this type:** `mempool.get_info`, with `blockchain.relayfee` as a fallback, checked again at broadcast. RoundTable's existing `server.relayfee` call is not an Electrum method and nothing uses it; that is a separate fix. |
| M8 | **Pin `nVersion = 2`.** | Low | **Adopt.** |
| M9 | **The change floor contradicts the receive warning.** | Low | **Adopt,** with both derived from one figure. |

### Consensus and migration

| # | Finding | Severity | Verdict |
| --- | --- | --- | --- |
| R1 | **Sweeping before a rule change is the wrong model.** On Shrincsnet a rule change is a chain reset. On mainnet the flags will differ. Coins under a flag left undefined can be spent by anyone. | High beyond Shrincsnet | **Adopt.** The rules version names a deployed specification: flags, leaf versions, SHRINCS parameters and costs. A table is bound to its exact chain: genesis, challenge, pinned block and activation height. Addresses are shown only while every key type and leaf version is defined there. A new rules version means a new table. |
| R2 | **The rules check has no mechanism.** | Medium | **Adopt.** Pin the chain identity, and run test spends through both leaves on a throwaway table for each rules version. |
| R3, R4 | **The SHRINCS parameter set and the key type belong in the rules version.** | Medium | **Adopt.** One key type per table, the same in both leaves, as now. |
| R5 | **The recovery leaf relies on 90 bytes of headroom** under the 6,000-byte item limit. | Low | **Note.** |
| R6 | **Make static keys the only source beyond Shrincsnet.** | Medium | **Deferred.** It conflicts with the privacy lens. See the resolution above. |
| R7 | **Pin `0xc2` and `0xc3` with vectors.** Justify the recovery leaf by recovery alone. | Low | **Adopt.** |
| R8 | **The mainnet path:** final BIPs, an activation-height guard, an assigned purpose, audited constant-time code, a stateful proof or stateless only, real fees, real test spends. | Info | **Adopt** as a section in the design. Also fix the citation: Delving #104 proposes dropping P-521, not the stateful path. |

### Privacy

| # | Finding | Severity | Verdict |
| --- | --- | --- | --- |
| V1 | **Static keys link every spent address,** and stateful signatures show the count. | High | **Adopt the disclosure.** Per-address keys stay the default. See the resolution above. |
| V2 | **A later secp256k1 break exposes the table root and so every address.** | Medium | **Defer.** A hybrid post-quantum key exchange (ML-KEM) for root boxes is the fix. It changes formation cryptography and concerns privacy only. |
| V3 | **Relays can correlate payloads with transactions.** | Medium | **Adopt.** Pad signature payloads and checkpoints to fixed classes. Add random delay to marks and broadcasts. |
| V4 | **Electrum sees every member's full address set.** | Medium | **Adopt.** One connection per table. Unsubscribe spent and buried addresses. Stagger new subscriptions. |
| V5 | **Change detection.** Building outside BDK loses its output shuffle and locktime. | Medium | **Adopt.** Shuffle outputs, set nLockTime to the current height, use a standard nSequence, no rounded change. |
| V6 | **Address reuse.** | Medium-low | **Adopt.** Change is never reused: when none is free, wait. The receive lookahead goes up to 50. |
| V7 | **Signature sizes reveal restores and abandoned proposals.** | Low | **Document** in the preview limits. |
| V8 | **The fee floor identifies the software.** | Low | **Adopt.** Round up and add small noise. |
| V10 | **The faucet link puts the address in the URL.** | Low | **Adopt.** Copy the address and open the bare faucet page. |

## Outside this wallet type

RoundTable's existing `server.relayfee` call (`web/engine/src/electrum/command.rs:141`, `shared_client.rs:495`) names a method the Electrum protocol does not have. Nothing calls it today, so it is a latent bug for the existing types, not part of this plan.
