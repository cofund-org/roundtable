# Review round 7: design 4.1 and specification 0.4

Date: 10 December 2026. Subject: [the design](post-quantum-multisig.md) version 4.1 (SHRINCS only, static keys, Tally's assumptions, one receive address in RoundTable) and [the specification](p2mr-multisig-spec.md) draft 0.4.

Five independent reviewers, each checking claims against primary sources:

| Lens | Report (session notes) | Result |
| --- | --- | --- |
| SHRINCS cryptography and state | `review-18-crypto-v41.md` | No path signs two messages at one position within Tally's assumptions. 1 major. |
| Consensus and bytes, against the node at `d8b78453` | `review-19-consensus-v41.md` | A spend built as specified is valid; every byte and size recomputes. 2 major. |
| RoundTable integration | `review-20-integration-v41.md` | Existing-code claims hold; the plan underestimates several areas. |
| Adversary: fees, policy, privacy, attacks | `review-21-adversary-v41.md` | 1 blocker (shared with the crypto lens), 5 major. |
| Consistency across all documents and the PDF | `review-22-consistency-v41.md` | No old-version content presented as current; a few wrong figures. |

Each finding below was checked by me against the code or sources before being listed. "Verified" means I read the evidence myself.

## Confirmed: what holds

- **Valid on chain.** The raw salt sibling (`0xc3 ‖ salt`, path length 1) runs the script; the one-leaf rule applies only to a 1-byte control block. `0x31` is the minimal push for a 49-byte key, the leaf is 51n + 2 bytes, and the witness order is right.
- **Sizes.** 790 / 5,778-byte signatures, 11,866 / 11,918 / 17,804 WU worst-case inputs, 569 / 582 / 807 and 3,063 / 3,076 / 4,548 vB spends and the 30 / 20 input caps all recompute exactly. The stateful 2-of-3 validation budget is 1,828, so it fails only if a SHRINCS check costs more than about 914.
- **SHRINCS.** Key-generation inputs, depth-0 identity keys, determinism of the stateful path, the exhaustion rule and the thread-#21 derivation match the sources. A cost model reproduces the published depth-16 signing cost to within 345 compressions.
- **RoundTable facts.** Choice ids, invitation codes, recipient codes, attachment and frame limits, wss-only Electrum, dependency pins, F1 and the file magics are as stated. RoundTable does show one receive address per table (`table/member.rs:1304-1307`, external index 0).

## Findings

### Must fix

| # | Finding | Evidence (verified) | Fix |
| --- | --- | --- | --- |
| F1 | **A device record can re-key addresses already in use.** Acceptance caps start positions only from above (spec §3), and §2.2 takes the newest record whose start is at or below t. A record starting at 0, from a malicious member or an honest restore from an old file, gives every address a new script. Under §6.8 the funded receive address then shows zero. Different members' views of "highest position seen" also make acceptance differ between members, and a rejection is permanent. | spec §2.2, §3 | Make acceptance independent of the chain view: signature, epoch + 1, new device id, valid key, and start positions that never decrease from the seat's previous record. Every member keeps the script of any address that has history, whatever later records say, and watches both candidate scripts from each start position. A restore reads every relay and the chain before choosing its starts. RoundTable's shown address only ever moves forward. |
| F2 | **§6.8 says change returns to the receive address; RoundTable does not do that.** Existing wallets pay change to the next change-keychain address, and review code treats only change-keychain outputs as change. | `preparation/build.rs:279`, `table/negotiation/operating.rs:86-99` | Keep one receive address, and send change to a fresh position in the proposer's change lane, as the design already says. Fix §6.6's change check to name the proposer's lane. |
| F3 | **Under the quantum assumption, "denial of service and privacy, not funds" is overstated.** A quantum attacker can forge secp256k1-signed coordination: take an invitee's seat during formation, misattribute proposals, and publish forged Nostr deletions or replays of a member's checkpoints. The replays can hide the newest checkpoint, which attacks Tally's second assumption without any relay colluding. | `tally.md:68` (checkpoint bound to `created_at`, sealed by the coordination key); spec §5 | State the real exposure. Readers take the highest authenticated sequence among all checkpoints in the slot, not the newest event, and bind sequence to the AEAD associated data. Before funding, members compare each member's key fingerprint out of band. Making the coordination layer quantum-safe stays separate work, but these mitigations go in now. |
| F4 | **Storage migration.** The member store refuses a database from another schema version rather than migrating it, so adding P2MR tables to it would make existing development stores unopenable. | `store/sqlite.rs:263-270` | Keep P2MR state in its own per-table database, registered next to the table's home, and say so in §6.6 and §6.7. |

### Should fix

| # | Finding | Fix |
| --- | --- | --- |
| F5 | **The salt must be recomputed, never accepted.** A raw sibling looks exactly like a hidden subtree, so an external signer or a PSBT salt field could be given an attacker's branch. | Spec rule: a verifier recomputes the salt from the address secret, and rejects an address or change output whose salt it cannot recompute. |
| F6 | **No dust rule.** The node rejects outputs under its dust threshold (330 sat for P2MR); a change floor at low fee rates can fall below it. | Change floor and payment minimum are at least the node's dust threshold. |
| F7 | **CPFP exception.** "Two transactions" is not guaranteed: payees can add descendants. Under §6.8, outside payments land on the same script as the table's own funds. | The child may spend only its parent's change output, checked by outpoint. Size it against the cluster limit, and fall back to replacement if the cluster is full. |
| F8 | **Replacement does not fit today's approval flow.** Approval refuses inputs with a mempool spender, and there is no bump flow apart from MuSig2 recovery. "Confirmed coins only" is also new: approval accepts unconfirmed inputs today. | Add a replacement flow, and a confirmed-only check for this type, to stage 4 and §6.6. |
| F9 | **A deliberately stateless signer pins a low fee rate.** Core rejects a lighter copy with the same txid, so a heavier witness, once relayed, fixes the fee rate, up to about 5.6 times lower than priced. | State it as a known griefing path by a member. The fix is a replacement with new signatures, which a single member cannot block. |
| F10 | **The sweep after detected reuse cannot be "at once".** It needs k approvals, and with k = 2 a thief who controls one co-member key can race it. | Reword as "proposes a sweep immediately, at high priority", and state the race. |
| F11 | **The tree cache is new cryptographic code.** The vendored SHRINCS crate has no cache, and its key generation discards internal nodes. Building the cache naively doubles setup cost. Nothing rebuilds a cache after a failed check, and the cache is not bound to its key. | Stage 1 implements key generation that keeps the height-6 layer (16 KiB suffices, 2,047 nodes in all). The cache is bound to the key's public root, and rebuilt after one failed check. |
| F12 | **Engine scope.** The engine wallet is BDK-descriptor-based throughout, and P2MR has no descriptor. Two workspaces in one page do not match today's one-network-per-worker host, and key generation would block the worker for 10 to 30 seconds. A 1 MiB recovery file exceeds several global caps checked before the file type is known. | Stage 3 and 5 descriptions grow accordingly. Key generation runs in its own worker. Re-check the recovery-file limit. |

### Small corrections

- **Test vectors.** The node accepts hash types `0x02`, `0x03` and `0x81` to `0x83`, so the negative vector should be `0x00` and an undefined value. An undefined key type and a non-minimal push are rejected by policy only, so the vector says so. Regtest needs `-testactivationheight=p2mr@1`.
- **Spec.** The reservation tag's `context` is undefined; it is the table's setup id and the input index. The recovery file's network byte mixes two code spaces. `k = 0` must be refused, since `0x50` is not a number opcode.
- **Rules version 1** also pins the hash-type rules, the 6,000-byte element limit and the SHRINCS draft.
- **Numbers.** The largest witness item is 5,778 bytes, not 5,779. A stateless signature is 5.8 KB; the device record is 5.9 KB. The design's salt formula lacks the spec's `0x00`. The tree cache is 2,047 nodes, and a cached signature costs about 33,200 compressions.
- **Stale.** The "reuse the newest change address" rule can never apply with static keys. Remove it from §3 and decision 7. The banners of the superseded standard and first-principles notes should point to version 4.1.
- **Delving review outcome.** It should say that D1's retry window and D2's per-table switch were not adopted.

## Recommendation

Apply F1 to F12 and the small corrections as version 4.2 and specification draft 0.5, then rebuild the PDF. None of them changes an owner decision: SHRINCS only, static keys, Tally's assumptions with a stateless fallback, and one receive address in RoundTable all stand. F1 and F2 change how §6.8 works, and F3 changes what the design claims under the quantum assumption.

## Outcome

The owner set one assumption: RoundTable's Nostr messages are secure, and Nostr will itself move to post-quantum cryptography. That removes F3 as a finding. The design now states the assumption (principle 1, decision 13) in place of the quantum exposure of coordination. Version 4.2 of the design and draft 0.5 of the specification apply F1, F2 and F4 to F12 and the small corrections. The PDF is rebuilt to match.
