# Review round 2: the SHRINCS multisig

Date: 10 December 2026. Subject: version 2 of [the post-quantum multisig design](post-quantum-multisig.md). The result is version 3 of that design.

## How the review was run

Six reviewers worked independently, each on one area. Each read the primary sources and the RoundTable code, not the design's own summaries of them:

| # | Area | Sources read |
| --- | --- | --- |
| 1 | Consensus and script bytes | Shrincsnet node `interpreter.cpp`, `policy.cpp`, functional tests; BIP 360 0.13.0; CHECKSIGMUX |
| 2 | SHRINCS keys and state | `SHRINCS.md`, `impl/shrincs.py`, `docs/State.md`, the SHRINCS Delving thread, bdk-dev's SHRINCS and P-521 crates |
| 3 | Key distribution and multisig protocol | the design, RoundTable `protocol.md` and `tally.md`, the Delving threads, the Ledger fork |
| 4 | RoundTable integration and UX | the RoundTable code: core, coordinator, engine, host, contract |
| 5 | Prior art and alternatives | Delving, bitcoin-dev, eprint, conduition's writing, Blockstream, Ethereum's post-quantum work |
| 6 | Red team: lost, stolen or stuck funds | all of the above |

Two verifiers then checked the consequential claims against the sources again. One covered consensus and cryptography, the other the RoundTable code. Their verdicts are folded into the table below. The full reports are in the session notes folder: `review-1` to `review-6`, `verify-A` and `verify-B`.

## What held

- **One shared k-of-n `OP_CHECKSIGADD` leaf.** It is the only layout in which any k members sign in any order without agreeing first.
- **Hybrid `0x03` keys.**
- **Fresh keys per address.**
- **The witness order, `OP_NUMEQUAL`, the empty items and the control byte `0xc3`.**
- **Every size figure.** Reproduced independently to the byte.
- **The budget numbers.** 256 stateful signatures at depth 255, 548 to 4,619 bytes, and the key generation costs.
- **Determinism.** The stateful SHRINCS path uses no randomness, and the signer must use the smallest grinding counter. P-521 nonces come from 1,024 bits of hash, so they carry no PuTTY-style bias.
- **The literature offers nothing better for the core.**
  - There is no xpub-style derivation for SHRINCS. Kudinov and Nick: public derivation "does not seem to be efficiently achievable".
  - No threshold or aggregate scheme is usable. Eprint 2026/2194 proves black-box threshold signing impossible for XMSS and SLH-DSA.
  - Sharing signature parts across inputs does not apply when each input has its own key (Delving t/3454).
  - A committed Merkle root of keys cannot be checked in P2MR script without `OP_CAT` or similar.

## Findings and what was done

Severity is the highest any reviewer gave, after verification.

| Finding | Severity | Verified | Version 3 |
| --- | --- | --- | --- |
| **Restoring stateful signing from the relay checkpoint is unsafe.** A relay can serve an older, authentic checkpoint, and the specification forbids it: counters "must not be backed up and restored by any mechanism", and a restored signer "MUST refuse to sign with the stateful path" (`SHRINCS.md:2888`, `:2897`). (2, 3, 6) | High | Confirmed | Withdrawn. Keys of the old device id sign statelessly. New keys under a new device id are stateful from the start (§4, "Restore"). |
| **A member's malformed key can lock or open every address.** A key of a defined type with the wrong size fails the leaf, even when its signature is empty. A key with an undefined first byte counts as a valid signature from anyone (`interpreter.cpp:404-452`). (6, 3) | Critical if unchecked | Confirmed | Strict validation of every key (§3, "Validating keys"). Negative vectors in stage 0. |
| **A copied key makes one signature count twice.** The signature hash does not cover the key. (1, 3, 6) | High | Confirmed | Distinctness of whole keys and both halves across all members and indexes. |
| **Backups are not complete.** Relays do not keep supplies (re-publication covers open proposals only, `protocol.md:219`). The existing recovery file is one NIP-44 payload of at most 65,535 bytes and is encrypted per member. A member gone for good plus lost supplies freezes coins. (3, 4, 6) | Critical | Confirmed | Recovery leaf that needs only the recovery words. A new recovery-file format openable by any member. Supplies re-published. An address is shown only once its supplies are stored and read back from every relay (§3, "Backup"). |
| **The stateful identity key was unbounded and inconsistent.** Its state was in no record, reuse would let a forger sign supplies, and the restore certification could not be stateful. (2, 3, 6) | High | Confirmed | Identity and recovery keys sign statelessly, always. No renewal chain and no certification. |
| **A short fingerprint can be brute-forced** through an attacker's free fields. (3, 6) | High | Agreed | At least 80 bits, compared by every member. |
| **"Same digest, same position" depends on byte-identical recomputation.** bdk's `p521::sign` takes randomness, and the crate checks P-521 signatures only in debug builds. (1, 2, 3, 5, 6) | Medium | Confirmed (`crates/p521/src/lib.rs:202`) | Store the signature bytes and return them. Zero auxiliary randomness as a tested invariant. |
| **The checkpoint lacked Tally's machinery:** sequence, predecessor, writer id, relay set, exhaustion records, 2-byte counters. Dropping spent keys would make them look unused. (2, 4, 6) | Medium-high | Confirmed | Added (§4, "Three records"). Keys are never dropped. |
| **"All records must agree" sends normal crash states, and one lagging relay, to stateless forever.** (2, 3, 5) | Medium | Agreed | Reconcile upward. Only a remote record ahead of local, or a foreign writer, signals rollback. Use the highest authentic counter, as the guide says. |
| **One absent member stops fresh addresses, and showing an old address again is the costliest fallback.** (3, 5) | High | Agreed | The absent member's recovery key stands in for its slot in a fresh address. |
| **Two members could show the same address, or pick the same change.** (3) | Medium | Agreed | A lane per member. |
| **Two supplies from one member for one index (bug, restore, clone).** (2, 3, 6) | High | Agreed | The index is marked conflicted and never shown. Restores start beyond the highest index seen. |
| **"Everyone is online right after activation" is false.** Seats activate separately, and the page works only while visible. (3, 4) | Medium | Confirmed (`BrowserHost.kt:98-110`) | The first supply is generated before the Offer and committed in it. |
| **The leaf bytes were unspecified.** A 115-byte push needs `OP_PUSHDATA1`; a bare `0x73` is `OP_IFDUP`. (1) | Medium (critical if wrong) | Confirmed | Byte-exact encoding, a decode check and vectors. |
| **Hash type and finalizer rules were not pinned.** (1, 6) | Low | Confirmed | `0x01` only. Exactly k verified signatures plus empty items. |
| **The design leaned on the fork's own choices.** Flags, the one-leaf rule and P-521 Schnorr are not in CHECKSIGMUX or BIP 360 0.13, and undefined flags succeed. (1, 6) | Medium | Confirmed | The key binding names its rule set. Rules are checked before receiving. Coins are swept before any rule change. |
| **The unspendable sibling `U` is a RoundTable-only construct.** The forks' tools cannot describe it. (1, 5) | Medium | Confirmed (`mr.rs:57-58` recommends using a script twice) | Replaced by a real recovery leaf, which also fixes the backup finding. |
| **The fit check counts a signature for every key against a 16,384-byte PSBT ceiling,** which refuses every 3-of-5 table. (4) | Medium | Confirmed, worse than reported | Fixed limits for the type, with signatures in their own payload. |
| **The planned host change was invasive.** The workspace holds one network in about ten places. (4) | Medium | Agreed | Two unmodified workspaces behind a merged list. |
| **FROST's network check by chain code cannot tell two Signets apart.** (4) | Medium | Partly: other FROST code resolves the exact chain | Match the exact chain for this type. |
| **The engine wallet is built on BDK descriptors.** Tracking storage must be hand-written. (4) | High (effort) | Confirmed | Planned as its own stage, before the coordinator's end-to-end tests. |
| **Stateless fallbacks can push the fee rate below relay.** No single member can speed it up with a child transaction. (4, 6) | Medium | Agreed | Show the fee rate a stateless signature leaves. Refuse one that would fall below minimum relay. |
| **Existing types could pay to `tb1z…` on Mutinynet,** where such an output is anyone-can-spend. (6) | Medium | Refuted: recipient codes stop at 4 (`selection.rs:211-224`) | A test pins the existing refusal. |
| **Waiting for relays is free.** (4) | — | Partly: true for script multisig's outbox, false for a check that needs relays at signing time | Signing needs at least one relay to accept the checkpoint and none ahead. Otherwise the approval waits, or signs statelessly if the user asks. |
| **Hypertree pruning would cut address-key generation about 3×.** (5) | Improvement | Partly: the arithmetic holds, but the specification does not define pruning precisely enough to reproduce | Deferred until it is pinned with the SHRINCS authors. |
| **The stateful path may be dropped from the soft fork** (Delving #104, #143, #151). (5) | Risk | Noted | The design works on stateless signatures alone. |
| **Two live copies of one device id remain undetectable in time.** (2, 6) | Medium | Agreed | Stated as outside the model. Bounded by P-521 classically and by the threshold. |

## A note on the user's request

The owner asked for stateful signing "as long as we have the data". Version 2 read a relay checkpoint after a restore as having the data. The review showed it is not: an authentic copy is not proof of the newest copy. A device that cannot rule out an older copy has to treat its state as lost, as the SHRINCS specification requires. Version 3 therefore signs statefully whenever the state is trustworthy, which covers every coin received after a restore, and statelessly otherwise.

## Round 3: version 3 reviewed again

A fresh reviewer attacked version 3, concentrating on what was new. Its report is `review-7-v3.md`. The byte encodings, witness layout, element limits and sizes held. These findings changed the design, which is now version 3.1:

| Finding | Severity | Version 3.1 |
| --- | --- | --- |
| **Recovery-key substitution was a local choice that nothing recorded.** Other members could not see such coins, nobody else held their main-leaf hash, and it broke the distinctness rule. | High | Withdrawn. A dry lane shows its newest address again, which is safe because address keys keep 256 stateful positions. |
| **The new recovery file could not be opened on restore.** It was encrypted under the table root, which is only reachable through the Agreement inside the same file. | High | The Agreement is in clear. Only supplies, device records and main-leaf hashes are encrypted. |
| **The first supply could not work as specified.** It committed to the configuration id that committed to it, only the owner held it before activation, and protocol §7.3's address comparison could not run. | Medium-high | Supplies are bound to the setup id. The Offer commits to the hash of the first supplies. They travel in a new `P2mrSupply` formation message, and members validate them and compare addresses before approving. The device id and the supply are stored before the Offer is built, so the Offer can be reproduced. |
| **The fee refusal could block a payment forever.** Keys from before a restore are permanently stateless, test networks sit at the relay floor, and a signer cannot know the other signatures' sizes. | Medium | Replaced. Every proposal's absolute fee covers the worst case, with every input spent through its recovery leaf, at the minimum relay fee. Signers only warn. |
| **The "no entry below the high-water mark means exhausted" rule** would have made ordinary coins stateless, because coins are spent out of order. | Medium | Removed. Records are chained and never drop entries, so no entry means never used. |
| **The device id's lifecycle was incomplete:** which id is current, skipped positions, an old device returning, a clone. | Medium | Device records signed by the identity key, with an epoch. A per-installation nonce in every checkpoint exposes clones. A new device id is drawn after a rollback or clone. |
| **Lanes did not fit contiguous supplies.** | Medium | Supplies and high-water marks are per lane. |
| **A remaining path to reuse:** local rollback, the one relay that accepted the newest checkpoint down, another relay serving an older one. | Medium | The member remembers which relays accepted its newest checkpoint, and one of them must answer before it signs statefully. |
| **`<tag> OP_DROP` made the recovery leaf undescribable by the forks' tools.** | Medium | The recovery leaf is a plain k-of-(n + 1) with a per-address dummy key nobody can sign for. It costs about 30 vB, on recovery spends only. |
| **"Unlinkable" was overstated.** | Medium-low | Qualified: a recovery spend reveals the recovery keys, and a recording adversary who breaks secp256k1 later can link the table's addresses. The recovery leaf is tested on a throwaway table. |
| **One relay down stopped receiving.** | Medium-low | An address needs its supplies stored locally and read back from at least one relay. Re-publication fills in the rest. |
| **Smaller items.** | Low | All fixed in the design: principle 4's wording, the recovery-spend size, depth-0 trees for recovery and identity keys, exact encodings for the address secret and dummy key, a SHRINCS context for supply signatures, the crash rule, key coordinates in checkpoint entries, and sharded checkpoints. |

## Round 4: version 3.1 reviewed with new angles

Five fresh reviewers looked at version 3.1. Their reports are `review-8` to `review-12`.

| # | Angle |
| --- | --- |
| 8 | Interoperable implementation from the document alone |
| 9 | A state-machine model of the signing records |
| 10 | Attacks by members, relays, proposers and thieves |
| 11 | UX and simplicity |
| 12 | Fees and relay policy |

A verifier then checked the six claims that would change the design most (`verify-C-round3.md`); all six held, two with caveats. The result is version 3.2, together with [a byte-level specification](p2mr-multisig-spec.md).

**What held:**
- The dummy key cannot be signed for, on either half. The node requires every part of a hybrid to verify (`interpreter.cpp:1952-1976`).
- Recovery and identity keys of depth 0 can never sign statefully.
- After a correct formation, fewer than k members cannot move coins.
- Every size figure was reproduced again.
- Keeping UXMSS-255 is right: signature size does not depend on tree depth.

| Finding | Severity | Verified | Version 3.2 |
| --- | --- | --- | --- |
| **A founder who runs every formation relay can show members different configurations.** With free fields in each view, it can make an 80-bit fingerprint collide in about 2^40 work and end up holding k keys. (10) | Outside the trust model | Confirmed in code (R4), but it needs every formation relay to be under the founder's control | The owner confirmed RoundTable assumes public relays the founder does not control. With even one honest formation relay, the split shows as a conflict. Version 3.2 at first added a commit-and-reveal fingerprint, which was then withdrawn. An eight-word fingerprint of the configuration id is offered for optional comparison. |
| **A whole-profile rollback with one relay down reuses a position.** The "remember which relays accepted" memory rolls back too. (9) | High | Reasoned trace | Read and write quorums with W + R > N. |
| **A device could sign statefully with keys it never drew.** (9, 10) | Medium-high | Agreed | Stateful signing only with keys of a device id this device drew. Every other key signs statelessly. |
| **Forks at the same sequence went undetected,** and the installation nonce does not expose a copy of the whole profile. (9) | Medium-high | Agreed | Any authenticated checkpoint not on the locally journaled chain counts as a rollback or clone. Several events are read per relay. |
| **The tree-shape byte of depth-0 keys was missing, and it changes the key.** (8) | Critical for interoperability | Confirmed (R5) | Pinned: `00 00` for recovery and identity keys, `00 FF` for address keys. |
| **The 32-input limit allowed transactions that would not relay.** (8, 11, 12) | High | Confirmed (R6) | 31 inputs for 2-of-2 and 2-of-3, 21 for 3-of-5, at most 32 outputs. |
| **Fee bumps with stateless signers can be refused:** a larger replacement must keep the original's fee rate, and a witness-only change is refused outright. (12) | Medium | Confirmed (R1, R2) | A replacement fee rule, and the k smallest signatures at finalizing. |
| **Device records were unbounded.** A thief could jump epochs and positions and freeze every lane. (10) | High | Agreed | Epoch must be the last plus one, each device id is used once, start positions are bounded, and a record not written by the member raises a compromised-words alarm and offers a move to a new table. |
| **Address agreement depended on arrival order.** (8, 10) | Medium-high | Agreed | Mark updates carry the main-leaf hash of every address they cover. |
| **Relays could burn positions** by accepting checkpoints and never returning them. (10) | Medium | Agreed | Reservations are bound to (key, digest), and retries reuse the position. |
| **The duplicate check depended on arrival order.** (8) | High | Agreed | Order-independent: a duplicated value poisons every batch that contains it. |
| **Many encodings were open:** derivation, dummy key, messages, checkpoint, recovery file, fingerprint, fees. (8) | High for interoperability | Agreed | Fixed in the specification. |
| **Lanes cost more than they gave:** n times the key generation, per-lane state, and a restore bug that left lanes dry for good. (11) | High (UX) | Agreed | Removed. One chain per keychain, with complete-address top-ups. |
| **The visible relay wait and the "sign now" button.** (11) | Medium (UX) | Agreed | Approving completes when consent is journaled, and signing finishes in the background. After ten minutes without a quorum while some relays answer, the approval signs statelessly. |
| **Formation key generation took up to minutes on a phone.** (11) | Medium (UX) | Agreed | 6 keys before the Offer; top-ups in the background. |
| **Weekly export prompts and per-payment notices.** (11) | Low (UX) | Agreed | An export prompt only when funded addresses are outside every exported file. Larger signatures are explained once. |
| **Dust and small receipts.** (12) | Low | Agreed | A change floor and a receive warning. |
| **Privacy after a secp256k1 break:** a recorded root box gives the table root and so every address. (10) | Medium (privacy) | Agreed | Stated as a limit of this experiment. Hardening through the formation secret is left for later. |

## Round 5: protocol-level review

[The protocol-level review](p2mr-multisig-review-3.md) read version 3.2 the way a Bitcoin Core protocol reviewer would, and evaluated its own recommendations. Version 3.3 applies the ones adopted:

- **Marks are signed with the coordination key, not the SHRINCS identity key.** Every member watches every complete address it can compute from the batches. Showing an address no longer costs a stateless signature.
- **A second key source.** A static balanced-tree key per member, chosen per member in a device record. Recovery is then BIP32-like and needs no batches. It is the better choice if the stateful path goes away.
- **Main-leaf hashes** are stored by every member and carried in the recovery file. The Members page shows how many funded addresses no exported file covers.
- **Stateless signing is the stated baseline,** with a test that runs a table with stateful signing off.
- **The scope of the "post-quantum" claim is the script.**
- **Notes** on the derivation path and on no EC public key being exposed, and on the dummy key never being parsed.
- **Fuzzing and node-generated negative vectors.**
- **Standard descriptor and PSBT work** is in stage 7.

The `OP_RETURN` backup was not adopted as a default.

## Round 6 applied, and the owner's decisions

[The five-lens review](p2mr-multisig-review-4.md) was discussed with the owner on 10 December 2026, who decided:

- **Static keys,** one per member and device id.
- **Tally's safety assumptions** for SHRINCS state: one live installation per member, and at least one relay keeping the newest checkpoint. These are the assumptions MuSig2 and FROST tables already make. The relay rule now matches Tally exactly, except that a failure means a stateless signature instead of a block.
- **The newest change address is reused** if no fresh one is free.
- **Confirmed coins only.**
- **A new rules version means a new table.**

Version 4.0 of the design and draft 0.3 of the specification follow. With static keys, every member derives every address alone. That removes:

- key batches, top-ups, marks and the read-back gate;
- per-address main-leaf hashes and the growing recovery file;
- the recovery keys. A static key can always sign statelessly, so the second leaf is now a salt leaf whose only key nobody can sign for.

It also makes these findings moot: W1, W2, W3, W9 and C6, and C1, because the recovery file is no longer encrypted.

Every other adopted finding is applied:

- state per key, reservation bound to the signed message, signatures verified before storing, abort on a zero P-521 scalar, the setup id in the derivation;
- the replacement rule, CPFP first, conflicts read from the mempool, reading back the server's copy, `nVersion = 2`, caps of 30 and 20, the live fee floor;
- coin selection, output shuffle and locktime;
- the rules version bound to the chain, test spends on a throwaway table, and the mainnet path;
- padding, broadcast delay and Electrum hygiene;
- the faucet link without the address in the URL.

**Later the same day:** the owner chose a depth-16 tree for static keys (65,536 small signatures of 789 bytes, about 34.5 million compressions to generate once), so that a key does not run out in practice. Sizes: 669, 699 and 990 vB for 2-of-2, 2-of-3 and 3-of-5. The checkpoint counter is now a `u32`.
