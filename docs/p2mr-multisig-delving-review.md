# If this were posted on Delving: replies and responses

Date: 10 December 2026. Subject: version 4.0 of [the design](post-quantum-multisig.md), read as a post on "Design for a Bitcoin cryptography upgrade" (Delving topic 3338).

Four reviewers each wrote the reply that one kind of participant in that thread would post. Each read the design and the thread itself. They are archetypes, not real people, and no participant is named:

| Archetype | Reply (session notes) |
| --- | --- |
| Hash-based-signature cryptographer | `delving-reply-crypto.md` |
| Wallet and hardware-signer developer | `delving-reply-wallet.md` |
| Skeptic: simplicity and the proposal's own model | `delving-reply-skeptic.md` |
| Node operator: fees, policy, validation cost | `delving-reply-ops.md` |

## How it would land

The post would be read as careful and honest. Every archetype credited:

- the byte-level detail, and the risks section;
- the key validation rule;
- the salt leaf, as an answer to the linkability cost of the static backup key in post #120;
- one shared `OP_CHECKSIGADD` leaf;
- making stateless signing the baseline;
- the worst-case fee floor.

The pushback would land on four themes:

1. **Stateful SHRINCS in a browser.** It contradicts the SHRINCS state guide's storage rules.
2. **Why everyday post-quantum spends,** when the proposal expects P-521 every day with a SHRINCS backup.
3. **Interoperability:** descriptors, hardware signers, PSBT.
4. **Costs for everyone else:** stateless fallbacks that grow block space, and the cost of validation.

## Corrections the replies found

These are mistakes in version 4.0, verified against the sources.

| # | Finding | Verified | Fix |
| --- | --- | --- | --- |
| E1 | **A depth-16 stateful signature without a cache costs about 34.2 million compressions,** 20 times a stateless one (`SHRINCS.md:165`). The design quoted the 133,000 figure, which is for UXMSS-255 or BXMSS-8. | Yes | Cache the tree. Its internal nodes are public hashes, so caching them is safe. Keeping every node at height 6 and above (2,048 nodes of 16 bytes, 32 KiB) leaves each signature to rebuild one 64-leaf subtree. That is about 34,000 compressions plus the one-time signature. A corrupted cache gives an invalid signature, which the verify-before-release step catches. |
| E2 | **"Confirmed coins only" contradicts "CPFP from change first",** because the child spends unconfirmed change. | Yes | Exempt the table's own fee-bump child. It spends only its own parent's change, the cluster is two transactions, and it is sized against the 101 kvB cluster limit. |
| E3 | **The counter value 65,536 can never occur:** exhaustion is recorded before the last leaf is used. | Yes | Decoders reject it. |
| E4 | **"The Agreement holds every key needed to derive every address" is incomplete.** Addresses also need the address secret. | Yes | Say that the watch-only descriptor is the Agreement, the device records and the address secret. Treat the address secret like an xpub: it reveals addresses, not spending power. Specify an export for watch-only use and for external signers, which need it to verify change. |

## Changes worth making

| # | Raised by | Suggestion | Recommendation |
| --- | --- | --- | --- |
| C1 | Wallet | **Replace the dummy key with a raw sibling hash,** `HMAC(address secret, c ‖ l ‖ t)`, used directly as the Merkle sibling. That gives the same unlinkability, still has two path elements, needs no P-521 point search, and is simpler for signers. Neither form can be written in today's descriptor languages, so the dummy key buys nothing there. | Adopt. Check on the node: a control block of `0xc3 ‖ sibling` runs the main leaf with any 32-byte sibling, and nobody knows a leaf hashing to an HMAC output. |
| C2 | Crypto | **A detected reuse or clone should trigger a sweep,** not only a rotation. Coins at the old key stay exposed once P-521 falls. Also watch the chain and relays for two different messages at one leaf index under any member's key. | Adopt. |
| C3 | Wallet | **Let each seat choose its tree in the Offer,** for example depth 0 (stateless only) for hardware or seed-signer seats. Make stateful signing opt-in for external signers, as the Ledger fork does, because keeping a second device with the same seed is common practice. | Adopt as an option. The browser seat keeps depth 16 with the cache. |
| C4 | Ops | **Say what validation cost the design survives.** A stateful 2-of-3 input has a budget of about 2,295. It fails if a hybrid check is ever charged more than about 1,147. | Adopt, in the risks section. |
| C5 | Ops | **Say which policy the design depends on:** standard items up to 5,910 bytes in the post-quantum leaf. TRUC's 1,000 vB child cap is too small for a stateless child. | Adopt, in the risks section. |
| C6 | Wallet | **Scope a BIP.** Standardize the derivation, the salt-sibling descriptor fragment and the PSBT fields. Keep lanes, device records and Tally-style state as RoundTable protocol. | Adopt, in stage 7 and the post. |
| C7 | Crypto | **Make the derivation normative.** State the PRF assumption and that this departs from the spec's "must be sampled from a CSRNG" rule, citing SHRINCS thread #21. Draw the device id from the platform's CSPRNG, at 20 bytes as #21 suggests. | Adopt. |
| C8 | All | **State the departures plainly.** There is no rollback-resistant medium in a browser. The safety argument is Tally's. Spent addresses link, which is a regression from descriptor multisig. | Adopt, in the post's opening. |

## Three decisions for the owner

The replies push on three earlier decisions. Each has a real argument on both sides.

**D1. The relay rule (ops, crypto).**

- **Against the current rule.** With Tally's exact rule, one flaky or hostile relay makes every member of every table that uses it sign statelessly. That is +1,247 vB per signer, a fee rate up to 4.6 times lower than priced, and correlated demand across tables when a popular relay goes down.
- **The options:**
  - (a) keep Tally's rule, retry over several minutes before falling back, and have each approval sign two fee variants, which is cheap at 65,536 positions;
  - (b) a majority quorum, which is no longer word for word Tally's assumption.
- **Recommendation: (a).** It keeps the assumption identical to Tally's and blunts the griefing.

**D2. Stateful by default, or stateless by default (crypto, skeptic).**

- **The argument for stateless.** Without a rollback-resistant medium, stateless signing is the conforming default. Stateful would be an opt-in per table.
- **The costs of stateless.** Every spend is about 3,193 vB for 2-of-3, against 699. And keys would no longer have state to watch.
- **Recommendation.** Keep stateful by default on this test network, as decided. The browser rollback cases fall within Tally's assumptions, which RoundTable already accepts for MuSig2 and FROST. Offer a per-table "small signatures" switch that can be turned off. Say in the post why the default is stateful.

**D3. A P-521 everyday leaf (skeptic).**

- **The argument.** The proposal's model is P-521 every day with a SHRINCS backup. With the salt sibling, a P-521 breaker cannot spend unspent coins. It can only race coins in the mempool, unless it has also recorded relay traffic and broken secp256k1 to learn the salts. A third leaf, k-of-n over P-521 keys, would make everyday spends about 275 vB instead of 699, with no SHRINCS state at all.
- **The cost.** A P-521 breaker could then steal coins in flight, and the "every spend is post-quantum" claim no longer holds.
- **Recommendation.** Keep the design all post-quantum, as decided. Say in the post why everyday post-quantum spends are the point, and offer the three-leaf layout as an optional profile for cost-sensitive tables.

## How the author would reply, in short

> Thanks, all. Corrections first:
> - the depth-16 signing cost (we'll specify a public-node cache);
> - the CPFP and confirmed-only conflict (the table's own child is exempt);
> - the counter encoding.
>
> On state: yes, a browser has no rollback-resistant medium. The safety argument is Tally's, the same one our MuSig2 and FROST tables already rely on, and stateless is the baseline whenever state can't be verified. A detected reuse will now force a sweep.
>
> On the model: we chose post-quantum spends every day on purpose. The three-leaf P-521 fast path is a fine profile, and with the salt sibling its exposure is short-range only.
>
> On interop: we'll replace the dummy key with a raw salt sibling, define an export of the address secret like an xpub, and split a BIP into derivation, a descriptor fragment and PSBT fields.

## Outcome

The owner chose a SHRINCS-only design: it assumes a quantum computer exists, so P-521 goes from the script entirely. That settles D3 (no P-521 everyday leaf). Version 4.1 of the design and draft 0.4 of the specification apply that choice with E1 to E4, C1, C2, C4, C5, C6 (as stage 7), C7 and C8. C3 (a tree choice per seat) is in stage 7. D1 and D2 are unchanged: Tally's relay rule with a stateless fallback, and stateful signing by default. The extras recommended with them were not adopted: neither the retry window and two fee variants for D1, nor the per-table switch for D2.
