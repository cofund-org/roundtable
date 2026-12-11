# P2MR multisig: a design review and a draft standard

Status: draft for discussion, 10 December 2026. Not implemented.

> **Historical.** The current design is [version 4.2](post-quantum-multisig.md). It later chose, on purpose, two things this note calls wrong assumptions below: no P-521 path at all, and one static SHRINCS key reused across addresses, under Tally's safety assumptions.

> **Superseded in part.** [P2MR multisig from first principles](p2mr-multisig-first-principles.md) finds that epoch multisig rests on two wrong assumptions. First, that the P-521 leaf should be avoided: the proposal expects it to be the everyday path. Second, that a SHRINCS key can be reused across addresses: SHRINCS's guidance is one key per address. Section 2's requirements and findings still apply. Sections 3 to 10 do not.

RoundTable's Post-quantum wallet type is an experiment, but its multisig construction should be one that other wallets, hardware signers and coordinators could adopt. This document does three things:

1. It sets the requirements a multisig standard for P2MR, SHRINCS and P-521 has to meet (section 1).
2. It reviews the construction in [post-quantum-multisig.md](post-quantum-multisig.md) against them. Several findings are serious enough to change the design (section 2).
3. It proposes a construction, **epoch multisig**, written as a draft standard that does not depend on RoundTable (sections 3 to 9).

What the RoundTable plan has to change is in section 10.

Sources are those listed in [post-quantum-multisig.md](post-quantum-multisig.md#1-sources). Two more were read for this review:

- **Ledger fork:** `shrincsnet/app-bitcoin-dev` on branch `p2mr-prototype`, file `doc/p2mr.md`. This is the only hardware signer with P2MR support.
- **Delving thread** (`/t/3338`), posts #64, #81, #120, #122, #123, #134 and #145, on multisig, backups and derivation.

## 1. What a standard must achieve

| # | Requirement | Why |
| --- | --- | --- |
| R1 | **Funds are safe against an adversary who knows every public value.** That includes every key and every message the co-signers ever exchanged. | A quantum adversary can record coordination traffic today and decrypt it later, wherever that traffic is protected by elliptic-curve key exchange (NIP-44, TLS without PQ key exchange, most coordinator servers). |
| R2 | **Every key that enters an address is authenticated by something a quantum adversary cannot forge.** That means a post-quantum signature, or a comparison done out of band at setup. | A forged key in one seat of every new address gives an attacker that seat. Forged keys in k seats give the attacker the funds. |
| R3 | **Backup completeness.** Any k members, holding only their own backups, can spend every coin after the other n − k members and their devices are gone for good. | This is what k-of-n is for. The leaf script contains all n keys, so spending needs every member's public key, including those of members who are gone. |
| R4 | **Strict, local state rules for SHRINCS.** A signer never signs two different digests at one position, and treats outside evidence about its state with suspicion. | Reusing a position lets anyone forge for that key. After a quantum break, a hybrid key no longer hides the mistake. |
| R5 | **Any k members can sign, in any order, each on their own.** | Members are seldom online together. RoundTable's flow, Tally's purpose and today's PSBT multisig all rest on this. |
| R6 | **Pinned derivation.** A seed alone, with the standard's rules, regenerates every key exactly, including the SHRINCS tree structure. | A SHRINCS public key depends on the tree structure. Today three implementations pick three different structures (section 2, F6). |
| R7 | **Hardware signers can take part.** | A SHRINCS key takes about 15 s to generate on a Nano S+, and a stateless signature about 85 s (Ledger fork `doc/p2mr.md`). |
| R8 | **Privacy no worse than necessary.** Unspent addresses cannot be linked to each other. | Address reuse is the regression everyone fears in a world without xpubs (D#81, D#120). |
| R9 | **Cost close to the minimum.** | Signatures dominate the size of a spend. Anything else is small. |

## 2. Review of the RoundTable draft

The draft is the construction in [post-quantum-multisig.md](post-quantum-multisig.md), sections 3 to 5, as agreed on 10 December 2026.

### What holds up

- **One k-of-n `OP_CHECKSIGADD` leaf.** The signature hash commits to the leaf, so this is the only layout in which any k members sign in any order without agreeing first (R5). Leaves for each subset of signers would save about 6 vB and break R5. Keep it.
- **Hybrid SHRINCS + P-521 keys (`0x03`) in the post-quantum leaf.** These defend against state mistakes and bugs while P-521 holds. That is the period when SHRINCS implementations are new. It costs about 117 vB on a 2-of-3 spend. Keep it as the default, and say plainly that it adds nothing once P-521 falls (thread post #64).
- **Spending through the post-quantum leaf by default.** Every spend then exercises the path that will one day be the only one. This answers #64's worry about a fallback that has never been tested. Keep it.
- **Treating SHRINCS state like Tally's nonces:** reserve first, journal it, keep a marker outside the store. Keep this, with the limit in F3.

### Findings

**F1. Critical. Key windows fail backup completeness (R3).** Each address needs every member's key for that address. In the draft those keys live in windows on the relays. Suppose a member is gone for good and the relays have lost that member's windows. Then the remaining members cannot rebuild the leaf script, and the coins at those addresses can never be spent. The draft says such coins "wait. They are not lost." That is true only while the absent member can publish again. A backup that satisfies R3 under key windows has to grow by every member's keys every four addresses.

**F2. Critical. Key windows are authenticated with secp256k1 (R2).** Windows are signed by coordination keys (BIP340) and carried over NIP-44 (secp256k1 key exchange). An adversary who can forge a BIP340 signature can publish windows with its own keys in other members' seats. A wallet would then show addresses that the attacker partly or wholly controls. Today's xpub multisig avoids this by verifying keys once, at setup. A scheme that brings in new keys after setup has to sign them with a post-quantum signature.

**F3. High. Relay checkpoints are trusted as evidence that a position is free (R4).** In the draft, a restored seat reads its burned positions from the relays and then signs statefully at positions those checkpoints leave free. Checkpoints are signed with BIP340. In a world where P-521 and secp256k1 are both broken, an adversary can serve a forged "newest" checkpoint that leaves out a burn. The restored seat then reuses a position, and the hybrid no longer covers the mistake. Rule: evidence from outside a signer can add burns, but can never show that a position is free.

**F4. High. A hidden P-521 leaf is not hidden from a recording adversary (R1).** The draft gives the elliptic-curve leaf its own keys `Q`, so that spending the post-quantum leaf never reveals them. But co-signers have to exchange every `Q` to build the address, and that exchange travels over NIP-44. An adversary who records relay traffic and later breaks secp256k1 learns every `Q`. If it can also break P-521, it spends every coin through the P-521 leaf. It would avoid spending the Tripwire output, so the Tripwire would never trip. The authors say themselves that the Tripwire is "not a security mechanism". A spendable elliptic-curve leaf is safe only for as long as P-521 holds. A standard's default construction should not depend on that.

**F5. High. Per-address SHRINCS keys rule out hardware signers (R7).** At about 15 s for each SHRINCS key on a Nano S+, a hardware signer cannot supply a key for every address. The draft also derives keys with RoundTable's own HKDF labels from its custody record, so no other wallet could restore or co-sign.

**F6. Medium. Nothing pins the derivation (R6).** The public key depends on the tree structure, and the three implementations disagree:

| Implementation | Tree |
| --- | --- |
| bdk-dev test signer | unbalanced, depth 8 |
| Shrincsnet web wallet | unbalanced, depth 64 |
| Ledger fork | unbalanced, depth 16 |
| The draft | unbalanced, depth 7 |

A seed restored with the wrong structure produces a different key, and the wallet shows no coins. Post #64 asks for a wallet BIP that pins this, and for signers to check a regenerated key against the one in the leaf.

**F7. Medium. There is no canonical key order.** The miniscript fork and the Ledger fork have `multi_mr` but no `sortedmulti_mr`. Keys stay in the order they are written, so two wallets given the same keys in a different order compute different addresses.

**F8. Medium. PSBTs carry P2MR data only in proprietary fields, and carry no key origin for SHRINCS or P-521 keys.** A signer, hardware or not, cannot tell from a PSBT which of its keys and which tree a leaf uses. Nor can it check that a change output belongs to the wallet.

**F9. Low. Fee estimation does not know who will sign statelessly.** A stateless signer adds about 1,300 vB after the fee is fixed. The standard should say how a proposer estimates, and that signers prefer the stateful path.

**F10. Low. New addresses depend on every member being online.** With key windows, one absent member stops new windows, and the wallet falls back to reusing an address. That is a liveness cost, and it is avoidable.

F1, F2, F5 and F10 all come from one decision: fresh SHRINCS keys for every address. The construction below keeps fresh addresses but moves the per-address change out of the keys.

## 3. Epoch multisig: the idea

**Keys change by epoch, addresses change by salt.**

- Each member has one hybrid key per **epoch**. All members' epoch keys form one k-of-n leaf, `L_pq(e)`.
- Each address pairs that leaf with a secret per-address **salt** as its Merkle sibling. The salt is a 32-byte hash with no known preimage, so the sibling is unspendable. It is derived from a salt seed that the members share, plus the epoch, keychain and index.
- An outsider cannot link two unspent addresses. Each root depends on a salt it cannot compute, and a spend reveals only the hash of the sibling.
- Epochs end when a member's key nears the end of its stateful tree, after a restore, or when the members choose. A member signs its next epoch key with its current one, so the signature is post-quantum (R2).
- A backup is the policy, the salt seed and one record per member per epoch. Every k members can spend everything (R3).

Compared with the alternatives:

| | One static address (the forks today) | Fresh keys per address (the draft) | Epoch multisig |
| --- | --- | --- | --- |
| Unspent addresses linkable on chain | yes: there is one address | no | no |
| Spent addresses linkable | yes | no | within one epoch |
| Backup that survives losing n − k members | the policy | grows by n keys every four addresses | the policy, plus n records per epoch |
| How new keys are authenticated | not needed | BIP340 (F2) | the previous epoch's SHRINCS key |
| New addresses need every member online | no | yes | no. Only a rotation does, and rotations are rare. |
| SHRINCS keys per member | 1 | one per address | one per epoch |
| Hardware key generation (about 15 s each) | once | per address | per epoch |
| What one state mistake can reach | all funds | one address | one epoch's addresses |
| Watch-only address derivation | yes | only from the windows | yes, with the salt seed |

## 4. Draft standard: keys

### Derivation

Paths extend the convention of the Ledger fork and bdk-dev, `m/360'/coin_type'/account'/scheme'`, by one hardened level for the epoch:

| Key | Path | Rule, from the BIP32 private key `k` at the path |
| --- | --- | --- |
| SHRINCS, epoch e | `m/360'/coin_type'/account'/0'/e'` | seed = first 48 bytes of `HMAC-SHA512(key = "bdk SHRINCS seed", k)`. Structure: balanced, depth 8. |
| P-521, epoch e | `m/360'/coin_type'/account'/1'/e'` | `(tagged("P521Schnorr/keygen", 00 ‖ k) ‖ tagged("P521Schnorr/keygen", 01 ‖ k)) mod n` |

- The seed and scalar rules are the forks' rules, adopted unchanged so that existing code interoperates. Whether to keep the `"bdk SHRINCS seed"` label is a question for the authors of those forks.
- **Pinned structure: balanced, depth 8.** That gives 256 stateful signatures of a constant 660 bytes. Key generation costs little beyond the stateless half, which every structure pays. 256 signatures cover many payments, and rotation (section 6) renews the key before it runs out.
- **Self-check (R6).** A signer that regenerates a key MUST compare it with the key in the policy or rotation record before it shows an address or signs. On a mismatch it stops.

### Key records

```text
key_record = version (0x00) ‖ epoch (u32 BE) ‖ structure (2 bytes, 0x01 0x08) ‖ S (48) ‖ P (66)      121 bytes
hybrid key H = 0x03 ‖ S ‖ P                                                                          115 bytes
```

The structure is in the record so that a restoring signer knows which tree to rebuild. Verifiers ignore it.

## 5. Draft standard: policy and addresses

### Policy

A policy holds the threshold k, the n epoch-0 key records, and a 32-byte salt seed. Members verify a policy at setup by comparing its id out of band, as xpub multisig users verify xpubs today (R2):

```text
policy_id = tagged("P2MR/multisig/policy", k ‖ n ‖ key_record_1 ‖ … ‖ key_record_n ‖ SHA256(salt_seed))
```

Records are in ascending order of their hybrid keys. Only the salt seed's hash is in the id, so the id can be shown and compared without revealing the seed. The seed is a secret shared by the members and any watch-only party. Knowing it reveals which addresses belong to the wallet. It gives no power to spend.

How the seed is made is up to the setup protocol. It needs to be random and known to every member. RoundTable derives it from the table root (section 10).

### Leaf and address

For epoch e, keychain c (0 receive, 1 change) and index i:

```text
L_pq(e)     = <H_1> OP_CHECKSIG <H_2> OP_CHECKSIGADD … <H_n> OP_CHECKSIGADD <k> OP_NUMEQUAL
              H_j are the members' epoch-e hybrid keys, ascending by their 115-byte serialization
salt(e,c,i) = tagged("P2MR/multisig/salt", salt_seed ‖ e (u32 BE) ‖ c (u8) ‖ i (u32 BE))
root        = TapBranch(TapLeaf(0xc2, L_pq(e)), salt(e,c,i))
output      = OP_2 <root>
witness     = [sig or empty item, for keys H_n … H_1] ‖ L_pq(e) ‖ control block (0xc3 ‖ salt(e,c,i))
```

- **The tree is valid and has two leaves as far as consensus can tell.** The control block has one path element, so the script runs. The "single leaf" anyone-can-spend case is a control block with no path element, and that cannot occur here.
- **The salt is unspendable.** Spending through it would need a leaf whose `TapLeaf` hash equals a `P2MR/multisig/salt` tagged hash. That is a second preimage of SHA-256 under two different tags. Every member can check this, because each one derives the salt itself.
- **It costs nothing extra.** A spend carries one 32-byte path element, the same as for any two-leaf tree.
- **Scanning.** Addresses within an epoch are scanned with a gap limit, as for BIP32 wallets. A wallet scans every epoch it holds records for.

This needs one new template in the descriptor languages, `sortedmulti_mr`, and a way to write the salted sibling. A sketch: `mr(sortedmulti_mr(k,@0,…,@n-1),salt(@seed/<0;1>/*))`, where each `@j` stands for a member's chain of key records. The syntax belongs with the authors of the miniscript fork.

### Sizes

One input, two P2MR outputs, every signer stateful with depth-8 balanced trees (660-byte SHRINCS signatures, 793-byte hybrid signatures):

| | 2-of-2 | 2-of-3 | 3-of-5 |
| --- | ---: | ---: | ---: |
| Epoch multisig | 604 vB | 635 vB | 893 vB |
| The same, with every signer stateless | 3,163 vB | 3,193 vB | 4,731 vB |

## 6. Draft standard: rotation

A member moves to epoch e + 1 by publishing a rotation record:

```text
rotation = version (0x00) ‖ policy_id ‖ key_record(e + 1) ‖ hybrid signature by H(e) over
           tagged("P2MR/multisig/rotation", policy_id ‖ key_record(e + 1))
```

- **It is self-certifying.** Anyone can relay or store it. Its validity rests on the member's previous key, which is post-quantum (R2). The transport does not matter.
- **Domain separation.** The tag keeps the digest apart from every Bitcoin signature hash, which uses `TapSighash`.
- **The signature can be stateful or stateless.** A stateful signature uses one position, under the rules of section 7.
- **When epoch e + 1 begins.** A wallet moves to it for new addresses only when it holds a valid rotation to e + 1 from every member. Until then it keeps using epoch e. Coins at epoch-e addresses stay spendable with epoch-e keys for good.
- **When a member SHOULD rotate:**
  - when three quarters of its tree's positions are used;
  - after its signing state was restored from backup (section 7);
  - when the members choose to, for privacy.
- **A member who is gone cannot rotate.** The wallet then stays in its current epoch. That is safe: the remaining members' keys keep working, and once their positions run out they sign statelessly.

## 7. Draft standard: signer state

A position is one counter of one SHRINCS key. These rules apply to every stateful signature, whether over a transaction or a rotation.

1. **Reserve, then sign.** Before a stateful signature, the signer durably records the position and the 32-byte digest it is for. Only then does it compute the signature.
2. **One digest per position.** The signer never signs a different digest at a recorded position. If asked to sign a digest it has signed before, it reuses that position, or returns the stored signature. That is safe because SHRINCS signing is deterministic for a given message and position.
3. **Deterministic hybrid.** The P-521 half is signed with no auxiliary randomness, so that SHRINCS signs the same message every time. The SHRINCS half signs the digest followed by the P-521 signature.
4. **Only the signer's own record shows that a position is free.** Evidence from outside, such as relays, coordinators, co-signers, PSBTs or the chain, MAY add burned positions. It MUST NOT be taken as proof that a position is free.
5. **When in doubt, sign statelessly.** A signer whose own record is missing, rolled back, inconsistent or exhausted signs statelessly. After a restore from backup it signs statelessly with its current-epoch key and SHOULD rotate. The new epoch key starts with a known, empty state.
6. **Watch for reuse.** A signer SHOULD read the positions out of its own signatures wherever it sees them, on chain and in co-signers' messages. If two different digests share a position, it stops stateful signing with that key and rotates.
7. **One device per key.** A key's secret is used for stateful signing on one device only. A second device with the same seed signs statelessly. The Ledger fork already requires the user to enable stateful signing on the device, and enforces this that way.

The cost of the rules is bytes, not safety. A stateless signature adds about 1,300 vB to a spend.

## 8. Draft standard: setup, PSBT and backup

**Setup.** Every member's signer MUST:

1. check the policy id against the other members out of band;
2. regenerate its own epoch-0 key from its seed and find it in the policy;
3. derive the first receive address and show it for comparison;
4. make and verify a stateless signature over a test digest with its key (post #64's self-test).

A small first spend from the wallet is RECOMMENDED. It proves the spend path on chain.

**PSBT.** New input fields replace the forks' proprietary `p2mr` fields:

- `P2MR_LEAF_SCRIPT`: control block to leaf script and version;
- `P2MR_SIG`: hybrid key and leaf hash to signature;
- `P2MR_KEY_ORIGIN`: hybrid key to fingerprint, path, epoch and structure;
- `P2MR_SALT`: epoch, keychain and index.

Output fields `P2MR_KEY_ORIGIN` and `P2MR_SALT` let a signer that holds the policy check that a change output is its own. A proposer estimates the fee with each key's stateful signature size, which the structure gives. Signers SHOULD sign statefully when they can, and SHOULD warn when a stateless signature would push the fee rate below a set bound.

**Finalizing.** Any party with k valid signatures for one leaf builds the witness of section 5. It verifies every signature first. The forks' finalizer does not.

**Backup.** A backup is complete when it holds:

- the member's seed;
- the policy, including the salt seed;
- every rotation record up to the newest epoch that has funds.

Wallets MUST offer to refresh the backup when an epoch begins. Rotation records are self-certifying, so a wallet MAY import them from any source: a co-signer, a relay, a coordinator, another backup. One record is 121 bytes plus a signature (about 800 bytes stateful, 5,900 stateless). A 3-of-5 wallet's backup grows by at most about 30 KB per epoch.

## 9. Draft standard: options and open points

**Optional profiles.** Neither is part of the default.

- **Elliptic-curve fast path.** A third leaf, `L_ecc`: k-of-n over P-521 keys at about 266 vB for a 2-of-3. It is safe only while P-521 holds and while its keys have not leaked (F4). It must be opt-in, and wallets must say what it risks.
- **Decay or recovery leaf.** In place of the bare salt sibling, a post-quantum leaf with a relative timelock, for example (k − 1)-of-n after a year. It starts with `<salt> OP_DROP`, so addresses stay unlinkable. This is Liana-style policy and is orthogonal to the rest.

**Points for the wider discussion:**

- **Shared signature parts across inputs.** Post #123 reports that one key signing several inputs could share 704 bytes per added input. That would change the cost of multi-input spends for this construction, and it is worth following.
- **A per-scheme `OP_CHECKSIGADD`** (post #122) would allow k-of-n mixing of elliptic-curve and post-quantum keys, for example SomberNight's "k/n ECC + 1/n PQ" (D#81). Epoch multisig does not need it, but it would make the fast path cheaper.
- **The bdk derivation label and the purpose number 360.** They come from the forks, not from a BIP.
- **Coordination transports** (Nostr, files, servers). They are out of scope, because R1 and R2 make the standard independent of them. A transport's confidentiality affects only privacy.

## 10. What this changes in RoundTable's plan

If the standard is adopted, [post-quantum-multisig.md](post-quantum-multisig.md) changes as follows.

| Plan item | Now | With epoch multisig |
| --- | --- | --- |
| Addresses (decision 4) | Per-address keys in key windows over the relays | Epoch keys and salted addresses. No key windows, no window supply. |
| Second leaf (decision 3) | A P-521 k-of-n leaf with its own keys, not spent | The salted unspendable sibling. The P-521 leaf becomes an opt-in profile for later, if at all. |
| SHRINCS tree (decision 11) | Unbalanced depth 7 per address key | Balanced depth 8 per epoch key: 256 positions |
| Relay checkpoints (decision 8) | Used by a restored seat to resume stateful signing | Kept for burning positions before each signature, which catches a rolled-back profile. Never used to show a position is free (rule 4). A restored seat signs statelessly and rotates. |
| Key derivation | HKDF labels from the custody record | The paths of section 4 from the table's recovery words. Every table has its own words, so account 0 serves. |
| Key exchange | Formation Offers carry two windows of bundles | Formation Offers carry one 121-byte epoch-0 key record. |
| Key authentication after setup | Coordination-key signatures | Rotation records signed by the previous epoch key |
| Salt seed | None | HKDF of the table root, under the label `RoundTable/P2MR/salt-seed/v1`. The table root is restored from the recovery file. |
| Recovery file | Formation data | The same, plus the rotation records. The wallet asks for a new copy when an epoch begins. |
| Stage 7 | P-521 fast path | P-521 fast path and decay leaf as optional profiles. A writeup of this standard for Delving. |

Sizes in the plan change little: 635 vB instead of 579 to 635 vB for a 2-of-3. Formation gets smaller, and the key-supply work in stage 3 is replaced by rotation, which is less work.
