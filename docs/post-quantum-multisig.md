# Post-quantum multisig: design and implementation plan

Status: version 4.3 of the design, 10 December 2026: a SHRINCS-only multisig with static keys, under Tally's safety assumptions. Decisions are in section 9. Stages 0 to 5 are implemented on branch `post-quantum-multisig-design` (`crates/roundtable-shrincs`, `crates/roundtable-p2mr`, and profile 9 in core, the coordinator, the engine and the page); stage 0 spends were mined on the Shrincsnet node fork on regtest. Not yet done: a browser run on regtest, stage 6 (Shrincsnet's `wss://` endpoint and pinned block), immediate broadcast when the last signature arrives, key-generation progress, and one wallet list over both networks.

History: the first version of this design was reviewed in [a draft standard](p2mr-multisig-standard.md) and rechecked in [P2MR multisig from first principles](p2mr-multisig-first-principles.md). Both found assumptions that the sources do not support. Version 2 was the design chosen after that recheck: Design 2, SHRINCS every day. Version 3 is version 2 after six independent reviews and two verification passes. Their findings and what was done about each are in [the review record](p2mr-multisig-review-2.md). Version 4.0 follows two more review rounds ([round 5](p2mr-multisig-review-3.md), [round 6](p2mr-multisig-review-4.md)). The owner then chose static keys under Tally's safety assumptions, and that removed key batches, marks and per-address backups. Version 4.1 follows [a Delving-style review](p2mr-multisig-delving-review.md). The owner chose a SHRINCS-only design that assumes a quantum computer exists, so P-521 and every other elliptic curve are gone from the script. Version 4.2 applies [review round 7](p2mr-multisig-review-5.md). It also records the owner's assumption that RoundTable's Nostr messages are secure, and that Nostr will itself move to post-quantum cryptography. Version 4.3 follows the submission of [BIP SHRINCS](https://github.com/bitcoin/bips/pull/2407): identity keys are now provably stateless.

This document has two parts. The first designs a k-of-n multisig for the proposed Bitcoin cryptography upgrade, using only P2MR outputs and SHRINCS signatures. The upgrade also brings P-521 with its Tripwire; this design assumes a quantum computer exists and uses no elliptic curve. The second plans one new RoundTable wallet type, **Post-quantum**, that uses that design on Shrincsnet. MuSig2, FROST and script multisig stay exactly as they are, on Mutinynet.

[The protocol](protocol.md), [Tally](tally.md) and [architecture](architecture.md) describe RoundTable as it is today. Section numbers below such as "protocol §8.7" refer to them.

## 1. Sources

Everything in this part was read from these sources on 10 December 2026. The upgrade is a draft. The node fork says its consensus and signature code is unreviewed, and several details below are the fork's own choices rather than the proposal's.

| Short name | Source | What was read |
| --- | --- | --- |
| Node | [shrincsnet/bitcoin-dev `26-12-08-p2mr-shrincs-p521`](https://github.com/shrincsnet/bitcoin-dev/tree/26-12-08-p2mr-shrincs-p521) at `d8b78453` (Core v32.1 plus P2MR) | `doc/p2mr-pqc.md`, `src/script/interpreter.cpp`, `src/script/p2mr.cpp`, `src/crypto/shrincs.cpp`, `src/crypto/p521.h`, `src/validation.cpp`, `test/functional/feature_p2mr.py` |
| SHRINCS | [SHRINCS/shrincs-bip](https://github.com/SHRINCS/shrincs-bip) at `b9464f9` (the branch pins `f6ec72b`; the diff is editorial) | `SHRINCS.md`, `impl/shrincs.py` |
| Miniscript | [shrincsnet/rust-miniscript-dev `p2mr`](https://github.com/shrincsnet/rust-miniscript-dev/tree/p2mr) (12.3.8) | `src/descriptor/mr.rs`, `src/psbt/finalizer.rs` |
| BDK | [shrincsnet/bdk-dev `feat/p2mr`](https://github.com/shrincsnet/bdk-dev/tree/feat/p2mr) (bdk_wallet 4.0.0-alpha.0) | `src/p2mr/`, `src/shrincs/`, `crates/shrincs`, `crates/p521`, `tests/p2mr.rs` |
| Explorer | [shrincsnet/mempool `26-12-08-p2mr-shrincs-p521`](https://github.com/shrincsnet/mempool/tree/26-12-08-p2mr-shrincs-p521) | the diff against upstream v3.3.2 |
| Site | [shrincsnet.com](https://shrincsnet.com/#repos) and the org repo `shrincsnet/web` | the wallet, the faucet and the deploy configs |
| BIP 360 | [Pay-to-Merkle-Root](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki), version 0.13.0 | the output type |
| CHECKSIGMUX | [pqc-workgroup/CHECKSIGMUX](https://github.com/pqc-workgroup/CHECKSIGMUX), leaf version `0xc2` | scheme flags, threshold scripts, the signature message |
| State guide | SHRINCS `docs/State.md` | how SHRINCS's authors intend state to be handled |
| BIP SHRINCS | [bitcoin/bips#2407](https://github.com/bitcoin/bips/pull/2407), opened 10 December 2026 | the submitted specification: the public key layout `pk_seed ‖ sl_root ‖ sf_root`, a constant `sf_root` that provably disables stateful signing, the lowest-counter rule that makes stateful signing deterministic, and the state guide |
| SHRINCS thread | [SHRINCS: stateful signatures with static backups](https://delvingbitcoin.org/t/shrincs-324-byte-stateful-post-quantum-signatures-with-static-backups/2158) | the intended use, and the master seed with device ids (#21, #22) |
| Thread | [Delving: Design for a Bitcoin cryptography upgrade](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338/118) | all 156 posts; post numbers are written D#n |

The research notes, with file and line references, are kept outside the repository in the session notes folder (`pq-research-consensus.md`, `pq-research-libraries.md`, `pq-research-shrincsnet.md`).

## 2. The upgrade, as far as a multisig cares

### P2MR outputs

- The output is `OP_2 <32-byte Merkle root>`, a witness v2 bech32m address: `tb1z…` on test networks. Leaf and branch hashes are BIP341's `TapLeaf` and `TapBranch` hashes. There is no internal key and no key-path spend. Every spend reveals one leaf and its Merkle path.
- The control block is `1 + 32m` bytes. Its first byte carries the leaf version. There are two leaf versions: `0xc2`, the post-quantum leaf, and `0xc4`, the elliptic-curve leaf.
- **A tree with a single leaf.** On the Shrincsnet node it can be spent by anyone: m = 0 succeeds without running the script (Node `interpreter.cpp:2270-2276`), as in BIP 360 0.12. BIP 360 0.13.0 reverted this, and there such a tree runs its script normally. A wallet on Shrincsnet must build at least two leaves.
- On the node, unknown leaf versions, `0xc0` included, succeed without running. They are non-standard. BIP 360 runs `0xc0` as ordinary tapscript.
- The signature hash is BIP341/342's with `ext_flag = 1`. It commits to the leaf hash and to a `key_version` byte that is the key type. A signature therefore belongs to one leaf and one key type.

### Keys and signatures in each leaf

No new opcodes. `OP_CHECKSIG`, `OP_CHECKSIGVERIFY` and `OP_CHECKSIGADD` choose the scheme from the public key's format. `OP_CHECKMULTISIG` fails, as in tapscript.

| Leaf | Key type | Public key | Signature, including the hash-type byte |
| --- | --- | --- | --- |
| `0xc2` post-quantum | `0x01` SHRINCS | 49 bytes | 549 to 4,620 stateful, 5,778 stateless |
| `0xc2` | `0x03` SHRINCS + P-521 | 115 bytes | 681 to 5,910 |
| `0xc2` | `0x07` SHRINCS + P-521 + secp256k1 | 147 bytes | 745 to 5,974 |
| `0xc4` elliptic curve | P-521 | 66 bytes | 132 or 133 |
| `0xc4` | P-521 + secp256k1 | 98 bytes | 196 or 197 |

- A hybrid signature is the parts' signatures concatenated, weakest first. Each part signs the message and the signatures before it. The hybrid holds as long as any one part holds.
- In the post-quantum leaf the hash-type byte is mandatory and cannot be `0x00`.
- secp256k1 is allowed only inside a hybrid. A bare 32-byte key is an "unknown type" that passes with any non-empty signature. It must never appear in a leaf.
- P-521 on the branch is BIP340-style Schnorr with SHA-512 tagged hashes: 66-byte x-only keys, 132-byte signatures. The design post does not fix Schnorr versus ECDSA (D#113). This is the fork's choice.

### SHRINCS

SHRINCS is a hash-based signature scheme built on SHA-256. One 48-byte public key covers two ways to sign:

- **Stateful (FXMSS):** a Merkle tree of WOTS+C one-time keys. Each signature uses the next unused leaf, picked by a counter the signer must never reuse. Signing two different messages with one counter lets anyone forge. Signatures are 548 to 4,619 bytes. Their size depends on the tree shape the signer picks:
  - unbalanced (UXMSS) of depth D: D + 1 signatures, 548 bytes for the first and 16 to 17 more for each one after;
  - balanced (BXMSS) of depth d: 2^d signatures of a constant `531 + ⌈d/8⌉ + 16d` bytes, 693 bytes at d = 10.
- **Stateless (SLH-DSA with non-standard parameters):** 5,777 bytes, no state, about 2^40 signatures. A signer that does not know its state MUST use this path (SHRINCS `SHRINCS.md:2874-2899`).

The verifier does not care which shape the signer picked. Key generation takes a 48-byte seed and a 2-byte tree structure. Re-signing the same message with the same counter gives the same signature.

**How SHRINCS is meant to be used.** A key pair in Bitcoin "is typically used only a few times" (SHRINCS.md). The authors expect one or two signatures per key, with one key per address. Their state guide says "the easiest way for a wallet to avoid state reuse is to avoid address reuse". State must be committed before signing. A seed restore signs statelessly. Browser-style storage (filesystems, SQL databases, Nostr) is not acceptable as the only record of state.

There is no public derivation. Nothing like an xpub exists for SHRINCS, because a hash-based key cannot be rerandomized (D#42). D#81 concludes that "HD multisig wallets are not possible when using SHRINCS".

Costs, in SHA-256 compressions: key generation about 827,000 for BXMSS-10. A stateless signature about 1.7 million. A stateful signature without a cached tree costs as much as rebuilding the tree: about 133,000 for BXMSS-8 and 34.2 million for BXMSS-16 (`SHRINCS.md:158-165`). Caching the tree's internal nodes cuts that by orders of magnitude. Verification is 255 to 2,792, against about 127 for BIP340.

### P-521 and the Tripwire

This design does not use P-521; this section is context. P-521 is there so that wallets can keep elliptic-curve conveniences (small signatures, xpub-style derivation) for as long as curves are believed secure (D#1). Its curve is not believed quantum-safe.

The Tripwire is a P2MR output whose two leaves are both `<NUMS P-521 key> OP_CHECKSIG`. Spending it would show that someone can solve discrete logarithms on P-521. Once a block spends it, every later block is invalid if it spends through any `0xc4` leaf. So every P2MR wallet must keep a post-quantum leaf as its way out. The thread's expected layout is "0 or more ECC leaves, and (at least) 1 PQC leaf as an emergency backup" (D#5). Shrincsnet's Tripwire address is `tb1zd8qd9ha9sult899pgpjqd7lqwfnsjkta98djs533e084rcpuhhpqye7xhs`, and the explorer reports its state at `/api/v1/p2mr/tripwire`.

### What exists for multisig

| Question | Answer |
| --- | --- |
| Cryptographic multisig (one aggregate signature) with SHRINCS | None. Hash-based signatures do not aggregate (D#68). |
| Threshold signing with SHRINCS | None. |
| MuSig2 or FROST over P-521 | Possible in principle, but nothing is specified, and it could live only in the `0xc4` leaf that the Tripwire can turn off (D#7, D#68). |
| k-of-n in script | Yes. `OP_CHECKSIGADD` with `OP_NUMEQUAL` works in both leaf versions and with mixed key types (Node `feature_p2mr.py:227-252`). |
| Descriptors | The miniscript fork has `mr(TREE)` with leaf templates `pk_mr(KEY)` and `multi_mr(k, KEY…)`. The keys are raw hex: `shrincs(S)`, `hybrid(S,P)`, `hybrid(S,P,X)`, `p521(P)`. There is no `sortedmulti_mr`. There is no derivation, so one descriptor is one address. |
| PSBT | Proprietary input fields with prefix `p2mr`: subtype `0x00` maps a control block to its leaf script, subtype `0x01` maps key ‖ leaf hash to a signature. |
| Signing | bdk-dev has `p2mr::sign_pqc` and `p2mr::sign_p521`, plus a `StateStore` trait that records a counter as used before signing with it. |

So a multisig in this world is a script multisig: every member signs on its own with its own key, and the leaf script counts the signatures. That is how RoundTable's script multisig already works over P2WSH (protocol §8.7).

## 3. The multisig design

Version 4.3, 10 December 2026. It follows seven review rounds (the latest is [round 7](p2mr-multisig-review-5.md)), a Delving-style review ([`p2mr-multisig-delving-review.md`](p2mr-multisig-delving-review.md)) and the owner's decisions:

- **A SHRINCS-only multisig.** It assumes a quantum computer exists, so there is no elliptic-curve cryptography anywhere in the script, and no P-521.
- **Static keys,** one per member.
- **Tally's safety assumptions** for signing state.
- **Nostr is assumed secure.** RoundTable's coordination messages are trusted, as for every other wallet type, and Nostr is expected to move to post-quantum cryptography itself.
- **One receive address per table in RoundTable** (section 6.8). The design itself keeps fresh addresses.
- **Confirmed coins only,** except for the table's own fee-bump child.
- **A new table for a new rule set.**

The history is in [the review record](p2mr-multisig-review-2.md) and the reviews in [round 5](p2mr-multisig-review-3.md) and [round 6](p2mr-multisig-review-4.md). The byte-level rules are in [the specification](p2mr-multisig-spec.md).

### Principles

1. **Every spend is post-quantum, and SHRINCS is the only signature scheme.** The design assumes an adversary with a quantum computer, so it uses no elliptic curve in the script: no P-521, no hybrid keys, no secp256k1. The claim is about the script. RoundTable's coordination layer (Nostr) is outside this design: its messages are assumed secure, and Nostr is expected to move to post-quantum cryptography.
2. **A multisig is k independent signatures counted by `OP_CHECKSIGADD` in one leaf.** No threshold or aggregate scheme exists for hash-based signatures. Any k members sign, in any order, each in its own visit.
3. **One static key per member.** Every member, alone, can derive every address of the table, as with an xpub. Backup and recovery work as for a descriptor wallet.
4. **Signing state rests on Tally's assumptions,** the ones RoundTable's MuSig2 and FROST tables already make:
   - one live installation per member;
   - at least one relay keeps the newest checkpoint and returns it.

   Within them, no one-time key is ever used twice.
5. **Stateless is the baseline, and state fails closed.** Every part of the protocol works with stateful signing switched off. A member signs statefully only when it can verify its state. Otherwise it signs statelessly, which is always safe and costs only bytes. A payment never waits on state.
6. **After formation, nothing that decides who can spend is authenticated by anything but SHRINCS.** New keys are announced in device records signed with SHRINCS.
7. **Every key is validated before it reaches an address.** The node judges a key by its first byte. A key of the wrong size for its type makes a leaf unspendable for good. A key with an undefined first byte counts as a valid signature from anyone (`interpreter.cpp:404-452`).

### Each member's keys

| Key | Derived from | Signs | Signing |
| --- | --- | --- | --- |
| Static key `S_j` | recovery words, setup id, device id | spends, through the main leaf of every address | stateful, failing closed (section 4) |
| Identity key `I_j` | recovery words, setup id | device records | stateless, always |

- **Both are plain SHRINCS keys:** `0x01 ‖ SHRINCS public key (48 bytes)`, 49 bytes.
- **The static key** has a balanced tree of depth 16, structure bytes `01 10`. That gives 65,536 stateful signatures of 789 bytes each, enough that a key does not run out in practice. After the last one, or whenever its state is in doubt, the key signs statelessly (5,777 bytes).
  - **Generating it** costs about 34.5 million SHA-256 compressions, once per device id.
  - **Signing needs a tree cache.** Without one, a depth-16 stateful signature rebuilds the whole tree, about 34.2 million compressions (`SHRINCS.md:165`), twenty times a stateless signature. The tree's internal nodes are public hashes, so they can be cached without risk. The wallet keeps the 1,024 nodes at height 6, 16 bytes each, 16 KiB; the 1,023 nodes above them follow from these. Each signature then rebuilds one 64-leaf subtree, about 33,200 compressions in all. The cache is bound to the key's public root. A corrupted cache yields an invalid signature, which the check before release catches: the wallet burns that position and rebuilds the cache from the seed before it signs statefully again. The vendored SHRINCS crate has no cache and discards internal nodes, so key generation that keeps the height-6 layer is new code (stage 1).
- **The identity key is provably stateless.** After key generation its stateful root `sf_root` is replaced by 16 zero bytes, as [BIP SHRINCS](https://github.com/bitcoin/bips/pull/2407) allows. Nobody can produce a stateful signature that verifies against that root, so anyone can see from the key alone that it signs only statelessly, and it has no state to lose. Stateless signatures bind `sf_root`, so signer and verifier both use the zeros. Key generation uses structure bytes `00 00`, the cheapest tree, before the root is replaced.
- **The device id** is 20 random bytes from the platform's CSPRNG, as SHRINCS thread #21 suggests. It is public. It is drawn when the seat is created, and again on every restore, detected rollback or detected clone. Each device id has its own static key, with no history.
- **Derivation.** BIP32 node `m/360'/1'/0'` of the table's recovery words, then HMAC-SHA512 with labels that include the setup id. The details are in the specification, section 1.
  - SHRINCS's key generation asks for a seed "sampled from a CSRNG" (`SHRINCS.md:2924`). This design instead derives seeds with a pseudorandom function from a master secret, the construction of SHRINCS thread #21. That rests on HMAC-SHA512 behaving as a PRF.
  - `360'` is the forks' convention, not a BIP43 assignment, and coin type `1'` is for test networks.
  - No EC public key on this path is ever exposed, and a test checks it.

### Each address

An address has three coordinates: keychain c (0 receive, 1 change), lane l (each member owns the lane equal to its seat) and position t within the lane.

```text
L         main leaf, 0xc2 = <S_1> OP_CHECKSIG <S_2> OP_CHECKSIGADD … <S_n> OP_CHECKSIGADD <k> OP_NUMEQUAL
                            the members' current static keys, ascending; each pushed as 0x31 ‖ key (49 bytes)
                            51n + 2 bytes
salt(c,l,t)               = HMAC-SHA256(address secret, "RoundTable/P2MR/salt/v3" ‖ 0x00 ‖ c ‖ l ‖ t)
root      = TapBranch(TapLeaf(0xc2, L), salt(c,l,t))
output    = OP_2 <root>
spend     = [signature or empty item, for each key of L from last to first] ‖ L ‖ (0xc3 ‖ salt(c,l,t))
```

- **The main leaf is the same at every address** that uses the same static keys. Every member derives every address from the Agreement, the device records and the table's address secret, with no messages.
- **The salt makes each address different.**
  - It is a 32-byte value used directly as the Merkle sibling of the main leaf. It is not a script.
  - It comes from a secret that only members (and any watch-only holder they choose) know, so an outsider cannot link unspent addresses.
  - Nobody knows a leaf whose hash equals an HMAC output, so the salt can never be spent.
  - A raw sibling looks exactly like a hidden subtree. So anyone who checks an address, a change output or a PSBT recomputes the salt from the address secret, and never accepts a salt it is given.
  - It also gives the tree the second path element the Shrincsnet node requires, because the node treats a one-leaf tree as anyone-can-spend (BIP 360 0.12).
  - It costs the same 32 bytes in the control block as any two-leaf tree.
  - Version 4.0 put a dummy key in a second leaf for the same purpose. A raw sibling is simpler and needs no point search. Neither form can be written in today's descriptor languages.
- **Push encoding.** A 49-byte key is pushed with the single opcode `0x31` (push 49 bytes). The leaf is decoded back and checked before any address is shown.
- **Witness, hash type, finalizing.** The last signature item goes with the first key. A spend carries exactly k valid signatures and an empty item for every other key. Every signature uses hash type `0x01`. The finalizer picks the k smallest verified signatures, so every member builds the same transaction.
- **Why one shared k-of-n leaf.** The signature hash commits to the leaf. One leaf per subset of signers would force members to agree before signing.

### Lanes, gap limits and new keys

- **Lanes.** A member shows receive addresses and picks change only from its own lane, so two members never hand out the same address.
- **Watching.** Each member watches every position up to the highest used plus 20, in every lane and keychain. That is the gap limit, as with BIP32 wallets. A restore scans the same way.
- **Change.** Change goes to a fresh position in the proposer's own change lane. With static keys a fresh one is always available. Every member checks change by recomputing that address, salt included.
- **Reusing an address is allowed.** SHRINCS's safety depends on never repeating a signing counter, not on fresh addresses. With static keys every coin is already signed with the same key, so a wallet may keep receiving at one address, or send change back to it, without adding SHRINCS risk. Only privacy is affected: receipts at one address are linked before they are spent. The design generates fresh addresses; whether a wallet uses them is the wallet's choice. RoundTable's choice is in section 6.8.
- **Device records.** A member announces a new device id, and with it a new static key, in a device record signed statelessly by its identity key. It does so after a restore, after a detected rollback or clone, or near exhaustion. The record carries an epoch, the device id and its static key, and for every lane and keychain the first position from which the new key is used. Addresses at earlier positions keep the old key.
  - A record is accepted only if its signature verifies, its epoch is exactly one more than the seat's last, its device id has never been seen before, its key is valid, and no start position is lower than in the seat's previous record. These checks use only the records, so every member reaches the same decision whatever chain it sees.
  - A start position more than the gap limit beyond the highest position a member has seen raises a warning, not a rejection.
  - **A record never changes an address that has history.** Every member keeps the script of each address that has received coins, whatever later records say. From each start position it watches both candidate scripts, with and without the new key.
  - Before publishing, a member reads every relay and scans the chain, and starts its new key beyond every position it finds in use.
  - Two different records with one epoch are a conflict. Members keep both, watch the scripts of both, and raise the compromised-words alarm, since only someone holding the member's words can sign a second one.
- **A record the member did not write** raises "this member's recovery words may be compromised", and the wallet offers to move the funds to a new table.
- **An old device that sees a newer record for its own seat** becomes read-only for that table, with a "Remove from this device" button.

### Validating keys

Every static key and identity key is checked:

- it is exactly 49 bytes, and its first byte is `0x01`;
- no key equals a key of another member;
- no two keys within a leaf are equal.

A member's own static key repeats across addresses by design. The signature hash does not cover the key, so a copied key would let one signature count twice. A record that fails is rejected whole, and its sender is shown as faulty.

### Setup

- **The Offer** carries the member's device id, its static key and its identity key, 118 bytes in all.
- **Before approving,** each member regenerates its own keys from its recovery words, validates every key, and compares the first receive address of each lane.
- **An eight-word fingerprint** of the configuration id is shown on the approval screen. RoundTable assumes public relays that the founder does not control. With them, a founder who shows members different configurations causes a visible conflict. The fingerprint is a convenience for members who want to compare. It gives no protection if every relay colludes, which is outside the model.
- **Formation runs over Nostr,** like every RoundTable table, and its messages are assumed secure (principle 1).

### Backup, restore and watch-only

- **A member's backup** is:
  - its recovery words, which give its own keys and open its root box, and through it the table root;
  - a recovery file, which holds the Agreement and every device record, and so every member's keys.

  The file is small, not encrypted (nothing in it is secret, and addresses also need the address secret), and changes only when a device record is published.
- **Watch-only.** A watch-only wallet, or an external signer that needs to check change, gets the Agreement, the device records and the address secret. The address secret is derived one-way from the table root. It reveals the table's addresses but gives no power to spend and no access to the relay traffic, so it is handled like an xpub. The specification defines its export.
- **A restore** draws a new device id and publishes a device record. The SHRINCS specification says a restored signer "MUST refuse to sign with the stateful path" (`SHRINCS.md:2897`). So coins at addresses from before the record are signed statelessly with the old key, and coins received afterwards use the new key and sign statefully again.
- **Re-publication.** Every member re-publishes device records for as long as the table runs. The wallet asks for a new export of the recovery file only after a device record.

Any k members, each holding its recovery words and a recovery file, can spend every coin after the other members are gone.

### Size, fee and limits

One input, two P2MR outputs:

| Spend | 2-of-2 | 2-of-3 | 3-of-5 |
| --- | ---: | ---: | ---: |
| Every signer stateful (790-byte signatures) | 569 vB | 582 vB | 807 vB |
| Every signer stateless (the worst case) | 3,063 vB | 3,076 vB | 4,548 vB |
| Each additional input, stateful | about 472 vB | about 486 vB | about 710 vB |
| For comparison: P2WSH 2-of-3, MuSig2/FROST key path | | about 201 / 154 vB | |

- **Stateless signers.** Each adds about 1,247 vB.
- **Mainnet cost.** At Bitcoin $47,638 and today's 1 sat/vB, a normal 2-of-3 spend costs about $0.28; at 10 sat/vB, about $2.77.

**Limits**
- At most 30 inputs for 2-of-2 and 2-of-3, and 20 for 3-of-5, with at most 32 outputs. That keeps the worst case under the 400,000 WU standard weight, with room under the 101 kvB cluster limit.
- **Inputs are confirmed coins,** with one exception: the table's own fee-bump child may spend its parent's change output, identified by outpoint, and never another unconfirmed output at the same script. Payees can attach their own descendants to the parent, so the child is sized against the 101 kvB cluster limit as it stands, and the wallet falls back to a replacement when the cluster is full.
- `nVersion` is 2.

**Fee floor**
- The absolute fee is at least the live minimum times the worst-case size, rounded up with a little random noise. The live minimum is the larger of the minimum relay fee and the mempool minimum, from Electrum's `mempool.get_info`, or `blockchain.relayfee`.
- Any mix of signatures then relays on first broadcast. The floor guarantees relay, not confirmation. The proposer prices each coin at its k smallest expected signatures.

**Coin selection, broadcast and bumping**
- **Coin selection.** Branch-and-bound with the waste metric, under the input limits. Uneconomic coins are left out. After a restore, the wallet offers to consolidate at low fees.
- **After broadcast,** the wallet reads back the server's copy and shows its real fee rate.
- **Fee bumping.** CPFP from change first (the exception above). Otherwise a replacement that k members approve, priced at its expected size. Approval today refuses an input that already has a mempool spender, so replacement needs its own flow (section 6.6). At finalizing, the wallet picks k signatures whose actual size meets the node's replacement rules. Conflicts and descendants are found with `blockchain.scripthash.get_mempool`. No P2A anchor and no TRUC: a stateless child is larger than TRUC's 1,000 vB child cap.
- **A heavier witness can pin a low fee rate.** Core keeps the first copy of a transaction it sees and rejects a lighter copy with the same txid. A member who signs statelessly on purpose, or broadcasts a heavier set of signatures, lowers the fee rate: about threefold for one stateless signer in a 2-of-3. The cure is a replacement with new signatures, which no single member can block.
- **Dust and transaction shape.** The change floor and the small-receipt warning both derive from the quorum's cost to spend, and are never below the node's dust threshold (330 sat for a P2MR output). Outputs are shuffled, nLockTime is the current height, nSequence is standard, and change amounts are not rounded.

## 4. SHRINCS state: Tally's assumptions, failing closed

A position is one counter of one static key. A member never signs two different messages at one position.

### The assumptions

The design makes exactly the assumptions that [Tally](tally.md#assumptions) makes for MuSig2 and FROST tables:

1. **One writer per member.** A member has one active signing installation.
2. **Relay retention and retrieval.** At least one relay in the table's list keeps the checkpoint that burned a position, or a later one, and returns the member's newest checkpoint when asked.

Within these, the rules below never use a one-time key twice.

Tally lists the same two cases outside its model: two live copies of a wallet, and the newest checkpoints lost on every relay together with a local rollback. A browser has no rollback-resistant medium, which the SHRINCS state guide asks for, so these are departures from that guide, stated plainly. If either happens, a reused position makes that member's static key forgeable, for every coin at that key. A thief still needs k − 1 other members' signatures.

### With a trusted coordinator

The rules in this section are for RoundTable's decentralized coordination, where no party is trusted and safety rests on Tally's assumptions. A wallet with a trusted centralized coordinator, such as Cofund, can instead have the coordinator keep each member's signing position. Its job then includes handing out the next unused position for each key, recording it in durable, rollback-resistant storage before the member signs, and never handing out a position twice. The member's device still refuses any position at or below one it has already used, and still signs statelessly when it cannot confirm its position. RoundTable's Post-quantum type does not use this model.

### Which keys may sign statefully

**A device signs statefully only with the static key of a device id it drew itself.** It records that device id in its journal and its marker at the moment it draws it. Every other key signs statelessly.

### Three records, Tally's exchange

1. **The journal** in the table's store, written as part of F1 (protocol §8.6).
2. **The marker,** a new stream kind under `NonceMarker`, kept outside the table's folder.
3. **The state checkpoint on the relays.** It is private: encrypted and authenticated under keys from the recovery words. It carries:
   - the device id and an installation nonce;
   - a sequence number and the digest of its predecessor;
   - for each static key of this member, its counter (0 to 65,535) or an exhaustion mark.

   Each checkpoint is journaled before it is published. It travels as Tally's checkpoint does: an ordinary table event of kind 9389 in the table's encrypted envelope and size classes, signed by the member's table publisher, with the one tag `["c", slot]`. Inside that envelope it keeps its own seal under the recovery words, so the other members, who share the envelope's key, cannot read it.

### Before each approval

Approving completes when the user's consent is journaled. Signing finishes in the background. One exchange covers every input of an approval, and exchanges for one device id run one at a time.

1. **Read.** Read this device id's checkpoints from every relay in the table's list, as Tally does. Any authenticated checkpoint that is not on the journaled chain means a rollback or a clone. On that, the key signs statelessly from then on. The device draws a new device id, publishes a device record, and proposes a sweep of the coins at the old key to new addresses.
2. **Reserve.** Reserve one position per input, in input order. Each reservation is bound to H(message): the stateful SHRINCS path is deterministic (BIP SHRINCS requires the lowest valid WOTS+C counter), so the same message always gives the same bytes. The reservation goes to the journal, then the marker by compare-and-swap, then a new checkpoint that every relay must accept and return as the newest, as in Tally. A retry for the same message reuses its position.
3. **Sign.** Sign, verify, and store the exact bytes before they leave the process. On a failed check, burn the position and sign statelessly. A later request for the same message returns the stored bytes.

**If a relay does not answer or accept,** MuSig2 and FROST under Tally would block. Here the approval signs statelessly instead, so payments never wait. That fallback costs about 1,247 vB per signer.

**Exhaustion** is recorded in all three records before the last counter is used. The member then draws a new device id.

**Watching for reuse.** Every member watches the chain and the relays for two different signatures at one leaf position under any member's key. A stateful signature carries its leaf index in plain text (`shrincs.py:1818-1820`), so the check is cheap. On finding one, the member raises an alarm and proposes a sweep at high priority. The sweep needs k approvals like any payment, and with k = 2 a thief who also holds one co-member's key can race it. Detection limits the damage; it cannot undo it. **RoundTable does not build this check in its first version** (section 6.6); it is part of the design for later.

### What the user sees

- **Setup:** a key-generation wait with a progress bar (an estimated 10 to 30 seconds in a browser, to be measured), then an optional eight-word comparison.
- **Receive:** the table's receive address (section 6.8). The design can give a fresh address for every payment.
- **Approve:** one action. Signing finishes in the background.
- **Larger signatures:** explained once, on the Members page, after a restore or a detected rollback or clone. The payment details show the effective fee rate whenever it drops.
- **Restore:** recovery words and the recovery file.
- **A member's words used elsewhere:** an alarm, and an offer to move the funds.

### Privacy, stated plainly

- **Unspent addresses** are unlinkable to outsiders, because of the per-address salt.
- **Spent addresses link.** Every spend reveals the same main leaf, so once a table has spent, its spends are visibly one wallet. That is a regression from descriptor multisig, accepted for static keys.
- **Signing counts are visible.** A stateful signature shows its position, so each member's signing count can be read. A stateless signature shows a restore or a rollback.
- **Mitigations:**
  - signature payloads and checkpoints are padded to fixed size classes;
  - broadcasts are delayed by a random amount;
  - each table has its own Electrum connection, unsubscribes spent addresses, and staggers subscriptions;
  - the faucet link carries no address.
- **Relay traffic** is assumed confidential, since Nostr messages are assumed secure. The Agreement and the address secret travel only inside it.

## 5. What carries over from Tally

| Tally part | Post-quantum type |
| --- | --- |
| The safety assumptions | The same, word for word |
| The relay exchange: read from every relay, accept on every relay, read back | The same, for the state checkpoint |
| The local marker | Reused, with a new stream kind |
| Blocking when a relay is down | Replaced by a stateless signature |
| Nonce windows, manifests, signer groups, `FixedSigning` | Not used |
| Supply maintenance, block-height expiry | Not used |

`choice.tally()` stays false for this type. The shared exchange and marker code is turned on by its own predicate.

## 6. Plan for RoundTable

### 6.1 Name and identity

- **Wallet type:** "Post-quantum", subtitle "P2MR · SHRINCS · Shrincsnet".
- **Profile:** `Choice::P2mrShrincs`, wire id **9**, behind the feature `experimental-p2mr`. An old build refuses the invitation.
- **Engine and contract:** `WalletKind::PostQuantum`, `RoundtableWalletType.POST_QUANTUM`, a fourth wallet database `wallet-v3-p2mr.sqlite3`, and new session-context and catalog codes.
- **Quorums:** 2-of-2, 2-of-3 and 3-of-5.
- **Rules version.** The key binding names a rules version: key type `0x01` in leaf `0xc2`, the SHRINCS parameter set and validation costs. Version 1 is the Shrincsnet node at `d8b78453`.
  - A table is bound to its exact chain: genesis, signet challenge, a pinned block and the activation height. Addresses are shown only while key type `0x01` and leaf version `0xc2` are defined there.
  - A new rules version means a new table. Each version is proven with real test spends on a throwaway table.

### 6.2 Networks

- **Core.** `Network::Shrincsnet`:
  - chain code 2 (a custom Signet), challenge `512103e315631984f5d5cbe7e95fe0cf05e9807e90a951c63fa4c01935e59286fb612551ae`, the standard Signet genesis;
  - `tb1z…` addresses;
  - invitation context code 6.

  Codes 0 to 5 and the Mutinynet chain do not change.
- **Which type runs where.** The core accepts the choice only on the exact Shrincsnet chain, and on regtest for tests. The existing types already refuse witness-v2 recipients (`negotiation/selection.rs:211-224`), and a test pins this.
- **One wallet list.** Two unmodified workspaces, one per network, behind a merged list. Mutinynet's storage, catalog, vault, databases, Electrum endpoint, relays and faucet are untouched. Shrincsnet gets `/roundtable/shrincsnet/`.
- **Electrum.** Shrincsnet needs its own pinned block. Its block interval is 150 s.

### 6.3 Chain access, funding and local testing

- **Electrum.** The browser reaches Electrum only over `wss://`. Until Shrincsnet's endpoint exists, everything runs on regtest with the fork's node in the chain fixture (`ROUNDTABLE_BITCOIND`), served as `wss://localhost:…/electrum`.
- **Faucet.** "Get test coins" copies the address and opens `https://faucet.shrincsnet.com`.
- **Explorer.** Links go to `https://mempool.shrincsnet.com/tx/…`.

### 6.4 Messages and sizes

| Message | Size | Limit |
| --- | --- | --- |
| Offer additions: device id, static key, identity key | 118 bytes | 4,096 |
| Device record, with its stateless identity signature | about 5.9 KB | frame, 21,135 |
| State checkpoint | under 0.3 KB, padded | frame |
| P2MR signatures payload, one member, one proposal | 791 to 5,779 bytes per input, padded, fragmented | 16 fragments of 16 KiB |
| Recovery file | the Agreement plus device records | this type's own limit of 1 MiB; existing imports are capped at 128 KiB, and several global caps are checked before the file type is known, so each must be raised for this type |

A `PsbtWithTerms` carries only the unsigned proposal; signatures travel in the new payload. This type has fixed limits, as FROST does. PSBTs for external signers carry the leaf script and control block.

### 6.5 Cryptography and dependencies

`scripts/check-dependencies` requires crates.io sources and pins `bdk_wallet` 3.1.0, `bdk_chain` 0.23.4 and `electrum-client` 0.25.2. The forks are not used, and no P-521 dependency is needed.

- **A new crate, `crates/roundtable-p2mr`,** holds:
  - derivation, keys and validation;
  - leaves with byte-exact encoding and a decoding check, salts and addresses;
  - the P2MR sighash;
  - signing with the tree cache, verification and stored bytes;
  - the witness and weight;
  - the device-record and checkpoint formats.
- **Vendored SHRINCS.** bdk-dev's `crates/shrincs` (MIT or Apache-2.0; `no_std`; depends only on `bitcoin_hashes` 0.14). It is unaudited and not constant-time: test coins only.
- **Vectors and fuzzing.**
  - Vectors come from `shrincs.py`, the node's framework and bdk-dev.
  - Negative vectors are produced by running them on the node.
  - The key validator and the leaf encoder are fuzzed.

### 6.6 Where the code changes

| Layer | Where | Change |
| --- | --- | --- |
| Core | `network.rs`, `negotiation/types.rs`, `negotiation/selection.rs` | `Network::Shrincsnet`. `Choice::P2mrShrincs`. `KeyBinding::P2mr`: rules version, device id, static key, identity key. `PolicyOption::check` accepts it. Recipient code 5 for P2MR tables only. Fixed limits. |
| Core | `spend_verification/script/p2mr/` (new), `script/negotiated.rs` | Key validation, device-record verification, lanes and salts, PSBT admission, `review_payment` with change in the proposer's change lane, its salt recomputed, signature checks, a finalizer that uses the k smallest signatures |
| Core | `app/observations.rs`, `app/invitation.rs`, new envelope goldens | `WalletKind::PostQuantum`, `ReferenceNetwork::Shrincsnet` |
| Coordinator | `table/invitation.rs`, `table/negotiation/{operating,participant,activation}.rs` | Context code 6, `OperatingPolicy::P2mr`, admission, first-address comparison, duplicate-wallet identity |
| Coordinator | `table/p2mr_devices.rs` (new) | Device records: publication, intake, bounds, conflicts, re-publication, the compromised-words alarm |
| Coordinator | `table/p2mr_state.rs` (new), `table/nonce_marker.rs`, `runtime/nonce_allocation.rs`, `table/tally_exchange.rs` (generalized) | The three records, Tally's exchange, reservations, stored and verified signatures, a proposed sweep after a detected rollback or clone. Not in the first version: watching the chain and relays for key reuse (section 4). |
| Coordinator | a new per-table P2MR database, registered beside the table's home (`session/table_home.rs`) | Reservations, stored signatures, device records and checkpoints. The member store refuses other schema versions rather than migrating them (`store/sqlite.rs:263-270`), so its schema does not change. |
| Coordinator | `table/member/spending.rs`, `table/pump.rs`, `store/orderings.rs`, a new replacement flow | The proposal path, the signatures payload, F1 with positions, a confirmed-only input check for this type, CPFP children, and a replacement flow: approval today refuses inputs with a mempool spender (`spending.rs:928-933`), and the only existing replacement is MuSig2's |
| Coordinator | `wallet_signer.rs` | A P2MR signing method |
| Engine | `web/engine/src/wallet/signers/p2mr.rs` (new) | Derivation, the tree cache, signing. Key generation (10 to 30 seconds) runs in its own worker, so the page's wallet worker is not blocked. |
| Engine | `web/engine/src/wallet/p2mr_tracking.rs` (new), `electrum/scan.rs`, and every BDK-descriptor path the type touches | The engine wallet is built on BDK descriptors throughout, and P2MR has none, so this is a second wallet model: gap-limit scanning per lane with both candidate scripts at start positions, storage written by hand, balance, history, coin selection, output shuffle, locktime, the watch-only export and the receive address of section 6.8. |
| Engine | `electrum/command.rs`, `wallet/electrum_transport/shared_client.rs` | `mempool.get_info`, `blockchain.relayfee` and `blockchain.scripthash.get_mempool` for this type |
| Engine | `wallet/mod.rs`, `session.rs`, `session/{invitations,restore,wallet_open,seeded_custody,table_home}.rs`, `changes/opening.rs`, `developer_log.rs` | `BrowserNetwork::Shrincsnet` and its pinned block, the new kind, restore with a new device id, the new recovery file |
| Host | `wallet-bootstrap.js`, `BrowserHost.kt`, a merged-list layer | Two workspaces behind one list. Today each page runs one network in one host worker, so the merged list is new host design (stage 5). Shrincsnet defaults. |
| Contract and UI | `RoundtableContract.kt`, `RoundtableSessionValues.kt`, `RoundtableEnvelopeProjection.kt`, `RoundtableInvitationPublicValues.kt`, `CreateWalletTypePicker.kt`, `CreateScreen.kt`, approval screen, `Format.kt`, wallet list, Members tab | The fourth card, the fingerprint, network labels, receive, faucet, signing progress, notices, the compromised-words alarm |
| Docs | `protocol.md`, `architecture.md`, `preview-limits.md` | The new profile, network, Tally's assumptions for this type, limits |

### 6.7 What must not change

- Profile ids 0, 7 and 8.
- The Mutinynet, Signet and regtest chain triples, and invitation context codes 0 to 5.
- Every existing encoding:
  - intents, offers, configurations and agreements;
  - `KeyBinding::Hd` and `KeyBinding::Frost`;
  - recovery files `RTBLRCV1` and `RTBLF445`;
  - session context array 14 format 7, catalog format 6 and envelope version 30;
  - every Tally format.
- The fixtures that pin them. New fixtures go next to them, and none is regenerated.
- Mutinynet tables' storage, catalog, vault, databases, Electrum endpoint, relays and faucet.
- The dependency pins.
- The member store's schema, version 59. P2MR state lives in its own database.

Every stage ends with the existing suites passing unchanged.

### 6.8 Receive address

This is RoundTable's implementation choice, not part of the multisig design.

- **One receive address per table.** As with RoundTable's other wallet types (`table/member.rs:1304-1307`), a Post-quantum table shows one receive address: keychain 0, lane 0, at the newest position where a member's key changed (position 0 when the table forms). Every member shows the same address.
- **Change goes to fresh change addresses,** as with the other types (`preparation/build.rs:279`): a new position in the proposer's change lane each time.
- **When it changes.** A device record changes a member's static key from a start position onward. For lane 0's receive keychain the new key starts beyond every position the member finds in use, so the table's address moves to that position, and every member sees the new address with a note naming whose key changed. This happens only after a restore, a detected rollback or clone, or exhaustion. The shown address only ever moves forward, and an address that has received coins keeps its script (section 3).
- **The old address.** Members keep watching it, so late payments still arrive and can be spent. A restored member signs for them statelessly. The wallet offers to sweep the old address into the new one when fees are low, and proposes a sweep at once after a detected clone.
- **Fresh addresses later.** Lanes, positions and gap limits stay in the design and in the code paths for scanning, so a later RoundTable version can offer a fresh address for each payment without a new table.
- **Privacy.** Every receipt is visible at one public address, as with RoundTable's other wallet types.

## 7. Stages

| Stage | Content | Done when |
| --- | --- | --- |
| 0 | Build `bitcoin-dev` and run it in the chain fixture with P2MR active. Positive vectors from `shrincs.py`, the node's framework and bdk-dev. Negative vectors produced on the node. | A P2MR spend is mined on regtest. The node accepts the positive vectors and rejects the negative ones. |
| 1 | `crates/roundtable-p2mr`, with key generation that keeps the height-6 layer, cached stateful signing and stateless signing timed in wasm. The validator, the leaf encoder and the record decoders are fuzzed. | Vectors pass. A 2-of-3 spend is mined on regtest. Compiles for `wasm32-unknown-unknown`. `check-dependencies` passes. |
| 2 | Core: network, choice, key binding with rules version, fixed limits, the `p2mr` verification module | A configuration round-trips and fits. Validation rejects every bad key. Existing tests and goldens pass unchanged. |
| 3 | Engine address tracking with gap limits per lane, coin selection, the recovery file, the watch-only export | Restore finds every coin from the words and the recovery file. |
| 4 | Coordinator: formation, device records, the proposal path and payload, the state records with Tally's exchange, restore, replacements, CPFP | Three seats form a table and agree on addresses, and a payment is mined on regtest. None of these reuses a position: a relay that never answers, a rolled-back table folder, a rolled-back marker, a whole-profile rollback with the relays intact, a restore, a crash between steps. A table with stateful signing switched off works from setup to spend. A detected clone moves to a new device id and proposes a sweep. A device record whose start positions fall below used ones leaves every funded address's script unchanged. A replacement is approved through the new flow. Fee bumps by CPFP and by replacement both confirm. |
| 5 | Host and UI: two workspaces behind one list, the type card, receive, payment, the Members page. A Post-quantum flow in `scripts/test-wallets` on regtest. | A 2-of-3 table forms in three browser profiles on regtest and spends. Mutinynet tables open and spend as before. |
| 6 | Shrincsnet, once its `wss://` endpoint exists | A faucet-funded table spends on Shrincsnet, beside Mutinynet tables. Test spends on a throwaway table prove the rules version. |
| 7 (optional) | A proposed standard, split into three parts: SHRINCS key derivation from a BIP32 node; a salt-sibling descriptor fragment (for example `mr(sortedmulti_mr(k,@0,…),salt(@s/<…>/*))`); standard PSBT fields (leaf script, signature by key and leaf hash, key origin with device id and coordinates, the salt for each output). Lanes, device records and Tally-style state stay RoundTable protocol. Watching the chain and relays for key reuse (section 4), not built in the first version. Per-seat tree choice in the Offer, so hardware seats can be provably stateless-only with a zero `sf_root`. | Separate decisions |

## 8. Risks

- **The upgrade is a moving draft.** The fork's flag numbering, its one-leaf rule and the flat validation cost are its own choices. A table is pinned to its rules version, and a new version means a new table.
- **Validation costs.** A stateful 2-of-3 input has a validation budget of 1,828 units. It would stop validating if a SHRINCS check were ever charged more than about 914, which is well above SHRINCS's real cost.
- **Policy for large witness items.** The fallback to stateless signatures depends on items of up to 5,778 bytes in the post-quantum leaf staying standard, as they are on the fork. TRUC's 1,000 vB child cap is too small for a stateless child.
- **The stateful path may be dropped from the soft fork** (Delving #143, #151). The design then signs statelessly, and nothing else changes.
- **Tally's assumptions.** Two live copies of a member, or the newest checkpoint lost on every relay together with a local rollback, can reuse a position. With no ECC hedge that makes the member's static key forgeable for every coin at it. The threshold stands in the way. RoundTable's first version does not watch for key reuse, so such a reuse would go unnoticed until funds move.
- **Nostr.** Like every RoundTable wallet type, the design relies on coordination messages being secure. Nostr is expected to move to post-quantum cryptography; that work is outside this design.
- **Fallback griefing.** Under Tally's exact relay rule, one unreliable relay pushes every table that uses it to stateless signatures, about 1,247 vB per signer.
- **Privacy.** Spent addresses link, and signing counts are visible.
- **Speed in wasm.** Not measured yet: key generation (about 34.5 million compressions), cached stateful signing and stateless signing (about 1.7 million).
- **Unaudited cryptography,** for test coins only.

**The mainnet path** needs:
- final, activated BIPs;
- addresses refused before a hard-coded activation height plus a reorganization buffer;
- an assigned BIP43 purpose and coin type `0'`;
- audited, constant-time SHRINCS;
- negative vectors from the release node;
- a security proof for the stateful path, or stateless signing only;
- fees at mainnet rates;
- relay policy for large witness items confirmed;
- real test spends;
- standard PSBT fields.

## 9. Decisions

| # | Question | Decision |
| --- | --- | --- |
| 1 | Name | "Post-quantum" |
| 2 | Cryptography | SHRINCS only: key type `0x01`. No P-521, no hybrid keys, no elliptic-curve leaf. The design assumes a quantum computer exists. (Owner, 10 December 2026) |
| 3 | Key source | One static key per member and device id. Balanced depth-16 tree, 65,536 small signatures of 789 bytes, with a cache of its public nodes. |
| 4 | Second path element | A per-address salt from a members-only secret, used directly as the Merkle sibling |
| 5 | SHRINCS state | Tally's safety assumptions word for word. Stateful only with the device's own key and verified state. Stateless otherwise, never blocking. A sweep proposed after a detected rollback or clone. Watching for key reuse is in the design, but RoundTable does not build it yet. |
| 6 | Setup authentication | Public relays the founder does not control. An optional eight-word fingerprint. |
| 7 | Change and receiving | The design: change to a fresh position in the proposer's change lane, and address reuse allowed. RoundTable: one receive address per table, and change to fresh change addresses (section 6.8). |
| 8 | Inputs | Confirmed coins, except the table's own fee-bump child. At most 30 (2-of-2, 2-of-3) or 20 (3-of-5), and 32 outputs. |
| 9 | Rule changes | A new rules version means a new table |
| 10 | Networks | One wallet list over two unmodified workspaces. Post-quantum on Shrincsnet, the other types on Mutinynet. |
| 11 | Electrum and faucet | Regtest until Shrincsnet's `wss://` endpoint exists. A link to the faucet page. |
| 12 | Profile id and quorums | 9. 2-of-2, 2-of-3 and 3-of-5. |
| 13 | Coordination layer | Nostr messages are assumed secure, and Nostr is expected to move to post-quantum cryptography. (Owner, 10 December 2026) |
