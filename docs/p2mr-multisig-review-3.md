# Review round 5: a protocol reviewer's reading

Date: 10 December 2026. Subject: version 3.2 of [the design](post-quantum-multisig.md) and [the specification](p2mr-multisig-spec.md).

This review follows the questions a Bitcoin Core protocol reviewer such as Pieter Wuille tends to ask:

- What does each mechanism buy?
- Which assumption does it rest on?
- Is that a consensus rule, a relay policy, or a wallet choice?
- Is it deterministic?
- Can it be written as a descriptor and a PSBT?
- What would actually become a standard?

It is our approximation of that lens, not his views. The only things attributed to him are his posts in the Delving thread: #3, that the Tripwire "isn't expected to trigger", and #5, on "0 or more ECC leaves, and (at least) 1 PQC leaf as an emergency backup".

## What is right

- **The core construction.** k independent signatures counted by `OP_CHECKSIGADD` in one leaf is the obvious construction under CHECKSIGMUX, and the right one. One shared leaf, not one per subset of signers, follows from the signature hash committing to the leaf. Hybrid keys follow the design post's own reason for having them.
- **The roles of the two leaves.** The recovery leaf is the "at least one PQC leaf" of post #5, here as a stateless backup next to a stateful everyday leaf. That is consistent with the proposal, even with no ECC leaf at all.
- **Determinism and replay.** Signing deterministically and returning the stored bytes for the same digest is the correct answer to the hybrid's "SHRINCS signs `m ‖ e`" construction. A randomized P-521 half would turn a retry into one-time-key reuse, a mistake that is easy to make and hard to see.
- **Key validation.** It is treated as consensus-critical, and it is. Under CHECKSIGMUX an undefined flag is a free signature. A wallet that accepts other people's keys without checking them is broken, whatever the rest of the design does.
- **The split between consensus, policy and wallet.** It is mostly clean. Limits are derived from the 400,000 WU standard weight, and the fee floor from relay policy. Replacements are reasoned about with the actual diagram rule.

## Major concerns

**1. This is a keypool, and keypools are why BIP32 exists.**

Before HD wallets, Bitcoin Core pre-generated 100 keys, and backups went stale once those were used. That cost people money, and BIP32 was the fix. Per-address SHRINCS keys handed over in batches recreate that problem, multiplied by n, because spending needs every member's key.

The design knows this. Re-publication, export prompts and the recovery leaf all answer it. But the residual risk is real and should be stated plainly: finding and spending a coin needs the main-leaf hash of its address. That hash cannot be derived from anything a member's recovery words produce. The recovery leaf reduces what has to be kept per address from n keys to 32 bytes. It does not reduce it to nothing.

Requests:

- **Quantify the exposure window.** These are coins at addresses whose mark updates exist only on devices and relays, not in any exported file. Show the size of that window in the interface.
- **Prefer a design where a member's words alone recover every address it has ever shown,** as BIP32 does. The note below shows one route.

**2. Every receive costs a stateless signature.**

A mark update must be published, signed statelessly by the identity key, before each address is shown. That is about 5.9 KB on the relays and roughly a second of signing per receive.

- **Advance the mark in blocks,** for example five positions at a time, so that one signature covers several addresses.
- **Or sign mark updates with a stateful identity key** under the same state rules as address keys. That only moves complexity around.

The simplest version: the batch already lists the keys, so a mark update only needs to commit to positions. Batch them.

**3. A whole layer exists only to make addresses fresh.** Ask what it buys.

The fresh per-address keys buy two things over a static key per member:

- smaller signatures: 548 bytes at the first position against 660 to 693 bytes for a balanced tree;
- a state mistake that reaches one coin rather than all of them.

They cost key batches, mark updates, device records, top-ups, conflicts, the keypool backup problem and a stateless signature per receive.

A static balanced-tree key per member, with per-address unlinkability from a salted sibling as in the earlier epoch draft, would have none of that machinery. It would cost about 30 vB more per signer and widen the damage of a state mistake. The owner chose fresh keys, following SHRINCS's own guidance, and that choice is defensible.

But the review should record the comparison honestly. On spend size alone the difference is about 5%. The real argument for fresh keys is the bound on a state mistake, and in a k-of-n with hybrid keys that bound already comes from the threshold. **A reviewer would ask for the static-key variant to be specified as the simpler fallback,** in case the key layer proves too costly in practice.

**4. Stateful SHRINCS in a browser rests on the relays keeping what they accepted.**

The quorum rule makes this precise, which is good. But the SHRINCS state guide's own deployment target is dedicated signing devices. The design's safety argument is:

1. the relays in the read quorum keep the newest checkpoint;
2. no two live copies of a device id exist;
3. the threshold and P-521 bound the damage if either fails.

Under a quantum adversary, item 3 is the threshold alone.

That is acceptable for a test-network experiment. A standard should present stateful signing as an optimization the wallet may use, with stateless signing as the baseline. Delving posts #104, #143 and #151 propose dropping the stateful path from the soft fork altogether. Nothing in the protocol should depend on it. The current design does not depend on it, and that should be stated as a requirement.

## Smaller points

- **Purpose 360' and coin type.** `m/360'` is the forks' convention, not a BIP43 assignment. BIP360 is P2MR, not a wallet layout. For anything beyond this experiment, request a purpose number. Coin type 1' "on every network" is fine for test networks only; mainnet would use 0'.
- **Why BIP32 at all.** The derivation passes through BIP32 hardened nodes only to match the forks. A domain-separated HMAC of the BIP39 seed would do. Either way, nothing on that path may expose an EC public key, which the design already requires; that should become a test.
- **Descriptors.** The main leaf is `multi_mr(k, …)` with sorted keys, which is fine, but the keys come from batches. That is the first thing standardization should solve: a key expression that means "member j's key at (c, t) from its batches". A BIP388-style placeholder (`@j/<0;1>/*`) backed by a key list rather than an xpub would make the whole policy one descriptor. Without it, watch-only and hardware signers cannot use the construction.
- **PSBT.** The forks' proprietary `p2mr` fields are a stopgap. Standard fields are needed: leaf script, signature by (key, leaf hash), key origin (fingerprint, path, device id, c, t), and the address coordinates for change detection.
- **Witness malleability.** It is not a problem: SHRINCS and BIP340-style P-521 signatures cannot be altered by third parties. A co-signer holding more than k signatures can choose a heavier witness, which "the k smallest" handles. The rule should be normative, so that two finalizers produce the same wtxid.
- **Validation cost.** Weight charges 50 per signature check whatever the scheme. A stateless SHRINCS verification is about 2,800 compressions. That is the soft fork's problem, but if CHECKSIGMUX's per-scheme costs arrive, recompute the budgets; earlier reviews found about 846 to 911 units of room per signature.
- **The dummy key.** It is justified: T must be unique per address without revealing the recovery keys, so it needs a secret. Say in the specification that `D` is never parsed by the node, because its witness item is always empty. That explains why its SHRINCS half can be any 48 bytes.
- **Naming.** "Every spend is post-quantum" is true of the script. It does not hold for coordination: secp256k1 still authenticates proposals and transport. With public relays that is a denial-of-service and privacy concern, not a funds concern. Keep the claim scoped to the script.
- **Testing.** Two implementations at least, the Rust crate and `shrincs.py` plus the node's framework, cross-checked by vectors. Fuzz the key validator and the leaf encoder. Generate negative vectors from the node's own behaviour, not from our reading of it.

## Questions for the authors

1. Can a member's words alone recover every address it ever showed, as BIP32 does, without the mark updates? If not, what is the expected stale-backup window in normal use?
2. What is the measured cost, in time and bytes, of the identity signatures per receive and per top-up on a phone?
3. If the soft fork ships without the stateful path, what does this design look like? Does the key layer still pay for itself?
4. Which parts are intended for a BIP: the leaf template and key validation, the batch format, the state rules? Which are RoundTable-only?

## A note on question 1

Addresses could be made derivable from a member's words if every member's key for (c, t) were derivable by every member. That needs public derivation, which SHRINCS lacks.

The nearest workable route is the one the design already half has: the recovery leaf. If the main-leaf hash were stored somewhere any member can always reach, the recovery path would never depend on per-address data. Candidates:

- on chain: the new main-leaf hashes themselves, encrypted under the address secret, in an `OP_RETURN` of the wallet's own transactions. That is 32 bytes per address. A Merkle root alone would not do, because it proves the hashes but cannot give them back.
- relays;
- every member's device.

The on-chain option is the only one with Bitcoin's own retention. It turns the keypool problem into "keep your words and the Agreement". Its costs are block space, a recognizable `OP_RETURN` pattern in the wallet's transactions, and the `OP_RETURN` size policy of the network. It is worth weighing against the export prompts.

## Evaluation of the recommendations

Each recommendation weighed on its merits, 10 December 2026.

| # | Recommendation | Verdict | Reasoning |
| --- | --- | --- | --- |
| 1a | Quantify and show the stale-backup window | **Adopt** | Cheap. The Members page already shows backup freshness. It should also say how many funded addresses depend on relays or devices alone. |
| 1b | Words alone recover every address | **Not achievable with per-address keys** | A P2MR output commits to every leaf, so finding or spending a coin needs the hash of the main leaf. That hash depends on other members' keys, and nobody can derive another member's SHRINCS key. What can be done is to shrink the per-address data to 32 bytes and keep many copies, which the design does. Only static keys (row 3) give true BIP32-style recovery. |
| 1c | Encrypted main-leaf hashes in an `OP_RETURN` | **Reject as a default; keep as an option** | It costs 32 bytes of non-witness data per address, which is 128 WU or 32 vB, about 6% of a spend each time. It also leaves a recognizable output pattern. It only records addresses when the wallet spends, so a wallet that only receives stays exposed. Policy is no obstacle: this node relays `OP_RETURN` up to the standard weight (`policy.h:84`). |
| 2 | Avoid a stateless signature per receive | **Adopt, more strongly than proposed** | Mark updates need no SHRINCS signature at all. Every member can compute every complete address from the batches it holds, and that set is finite, so members watch all of them without needing marks to find coins. Marks then only pace top-ups and steer members away from showing the same address. Neither decides who can spend, so a marks message can be signed with the cheap BIP340 coordination key. The main-leaf hashes for the backup come from the batches. Showing an address then costs nothing. |
| 3 | Specify the static-key variant as a fallback | **Adopt, and treat it as a second key source** | The key point the review hints at: per-address keys pay off only through the stateful path. Their benefits are small first signatures and a state mistake that reaches one coin. If the soft fork drops the stateful path (Delving #104, #143, #151), or if browser state proves unreliable, per-address keys are pure cost. A static balanced-tree key per member, with salted addresses, then wins on everything: no batches, no marks, recovery from words plus the Agreement, and no stateless signature per receive. So the specification should define the leaf templates once and two key sources: per-address batches (version 1 of this type) and static keys. Then the wallet can switch without changing the leaves. While the stateful path exists and works, per-address keys stay the default. With static keys, an insider plus one member's state mistake threatens every coin, not one. |
| 4 | Stateless as the baseline, stateful as an optimization | **Adopt** | The design already works with stateless signatures alone. Make it a stated requirement, and test a table with stateful signing switched off from setup to spend. |
| 5 | Request a BIP43 purpose; coin type 0' on mainnet | **Adopt as a note** | Keep `m/360'/1'` for the experiment, matching the forks. Record what a standard would need. |
| 6 | Why BIP32 at all | **Keep BIP32** | The Ledger fork and bdk-dev derive under `m/360'`. Matching them lets hardware co-signers join later. Add a test that no EC public key on that path is ever exposed. |
| 7 | Descriptor key expression for batch keys; standard PSBT fields | **Adopt for stage 7** | These are what make the construction usable by other wallets. A BIP388-style placeholder, `@j/<0;1>/*`, backed by a key list instead of an xpub. PSBT fields for the leaf script, signatures by key and leaf hash, key origin (with device id and coordinates), and change detection. |
| 8 | Make "the k smallest signatures" mandatory | **Already in the specification** | The specification says it, so two finalizers produce the same transaction. |
| 9 | Recompute budgets if per-scheme costs arrive | **Note** | This is the soft fork's concern. The design already names the rules version it was built for. |
| 10 | Say that the dummy key is never parsed | **Adopt** | Its witness item is always empty, so the node never checks it as a key, which is why its SHRINCS half can be any 48 bytes. |
| 11 | Scope the "post-quantum" claim | **Adopt** | The script is post-quantum. Coordination still uses secp256k1, which under public relays risks denial of service and privacy, not funds. |
| 12 | Two implementations, fuzzing, negative vectors from the node | **Adopt** | Add fuzzing of the key validator and the leaf encoder to stage 1. Generate negative vectors by running them on the node. |

The two that change the design the most are row 2 (drop the identity signature from mark updates) and row 3 (define two key sources).
