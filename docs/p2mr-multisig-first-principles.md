# P2MR multisig from first principles

Status: research note, 10 December 2026. It supersedes the reasoning in [the draft standard](p2mr-multisig-standard.md) and parts of [the plan](post-quantum-multisig.md), whose assumptions are checked here. Later decisions changed its conclusions: the current design, [version 4.2](post-quantum-multisig.md), uses static keys under Tally's assumptions and SHRINCS only.

The earlier documents were built step by step on top of a first reading. This note goes back to the primary sources, sets out what they actually say about keys, state and spending, and checks every assumption made so far against them. Several were wrong. One of them changed the direction of the whole design.

## 1. Sources reread

| Source | What it is |
| --- | --- |
| [Design for a Bitcoin cryptography upgrade](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338), post #1 and the thread to #156 | The proposal: P2MR, a PQC leaf version, an ECC leaf version, the Tripwire, and the rationale for each |
| [BIP 360](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki), version 0.13.0 | P2MR itself |
| [CHECKSIGMUX](https://github.com/pqc-workgroup/CHECKSIGMUX), leaf version `0xc2`, version 0.0.1 | How sigops pick a signature scheme from a key's flag byte. It covers threshold scripts. |
| [SHRINCS.md](https://github.com/SHRINCS/shrincs-bip) and its `docs/State.md` (state management guide) | The signature scheme and how its authors intend state to be handled |
| [SHRINCS: 324-byte stateful post-quantum signatures with static backups](https://delvingbitcoin.org/t/shrincs-324-byte-stateful-post-quantum-signatures-with-static-backups/2158), posts #1 to #24 | The original design thread, including the master-seed-and-device-id refinement (#21, #22) |
| `shrincsnet/bitcoin-dev` `doc/p2mr-pqc.md`, section "Choices this branch makes" | What the Shrincsnet node decided where the proposal is silent |
| `shrincsnet/app-bitcoin-dev` `doc/p2mr.md` | The Ledger prototype: derivation, policies, timings |

## 2. What the sources say

### The proposal's model of a wallet

From the design post:

- **The threat is a claimed classical break of 256-bit elliptic curves**, not only a future quantum computer. "Confidence in one of these assumptions, secp256k1's ECDLP, seems to be eroding today." The proposal therefore leaves secp256k1 out except as part of a hybrid.
- **SHRINCS is the permanent foundation.** P-521 "complements it for as long as elliptic curves remain secure: it lets us maintain the properties of elliptic curves many of us rely on, such as small signatures, homomorphic key derivation (BIP32 xpubs and related schemes)".
- **The expected wallet:** "A P-521 spending path preserves much of the benefit originally sought through secp256k1: users can retain ECC-based workflows with a static SHRINCS key as backup." And from sipa (#5): "0 or more ECC leaves, and (at least) 1 PQC leaf as an emergency backup".
- **The Tripwire** sets the expectation that ECC leaves will be disabled one day, so "wallets must provide a SHRINCS spending path".
- **The hybrid** SHRINCS + P-521 exists because "wallet implementation problems are a concern … especially … in the case of its stateful usage".

### SHRINCS's model of a key

From the SHRINCS thread (#1) and the specification:

- **Keys are meant to be used a few times.** The stateful path "leverage[s] the fact that a key pair in Bitcoin is typically used only a few times". Jonas Nick: "I'd expect that average q for regular Bitcoin wallets is between 1 and 2."
- **Unbalanced trees are for personal wallets.** The specification's table lists UXMSS for "Personal wallets; single-use certification; cooperative signing", and BXMSS for "Address reuse; L2 protocols; persistent identity".
- **Static backups sign statelessly.** The device that generated a key signs statefully. "Whenever a device is restored with the seed, it only signs with the stateless scheme."
- **Refinement (#21, #22).** One secret master seed is backed up once. Each new device draws a random public id and derives its keys as `PRF(master_seed, id)`. The id "behaves a lot like a descriptor" and can be stored anywhere. A restored device draws a new id and is back to fresh stateful keys. "A single ID can derive effectively unlimited SHRINCS keypairs, to use for different wallet addresses."

From the state management guide (`docs/State.md`):

- **"The easiest way for a wallet to avoid state reuse is to avoid address reuse."** With one key per address and one coin per address, a reused counter "will have no meaningful economic consequence" once that coin is spent.
- **Storage.** "Wallets must *not* store state only on standard filesystems, SQL databases, volatile storage (RAM), USB drives, cloud servers, IPFS, Nostr, or on the blockchain itself."
- **Redundancy.** Several weak media together are allowed if the state is authenticated, the highest authentic counter is used, and the state is committed to every medium before signing. At least one rollback-resistant medium is safest.

### P2MR and the PQC leaf

- **BIP 360 0.13.0:** a P2MR output commits to a BIP341 script tree with no internal key. A tree of one leaf runs its script normally. Version 0.12.0 had made one-leaf trees anyone-can-spend; 0.13.0 reverted that. Leaf `0xc0` runs as tapscript.
- **CHECKSIGMUX:** in leaf `0xc2`, a key's first byte picks its scheme. Reserved flags succeed unconditionally. "Threshold (m-of-n) and multi (n-of-n) signatures are realized by combining `OP_CHECKSIGADD` with existing arithmetic opcodes", and "a multi-signature script may consist of keys of different schemes". The signature hash is BIP342's with `key_version` set to the flag, so it commits to the leaf and to the scheme.
- **The Shrincsnet node** follows CHECKSIGMUX's conventions. It makes its own choices on the rest:
  - P-521 is Schnorr;
  - the ECC leaf is `0xc4`;
  - flags are bitmasks (`0x01`, `0x03`, `0x07`);
  - one-leaf trees are anyone-can-spend, as in BIP 360 0.12.

### What spending implies for a multisig

- **A signature covers everything.** It commits to the whole transaction, every prevout's amount and script, and the leaf. Any change to the transaction, a fee bump included, means a new digest. With SHRINCS that means a new state position for every signer and every input.
- **No aggregation for SHRINCS.** Multisig is k independent signatures counted by `OP_CHECKSIGADD` (#68, CHECKSIGMUX). That matches how RoundTable's script multisig works today: approvals arrive in any order and any k of them finish the payment.
- **P-521 is a prime-order group,** so MuSig2 and FROST are possible in the ECC leaf, but they need wider hashes for nonces and derivation, and nothing is specified (#7, #68).
- **P-521 xpubs.** The design post counts them as a benefit, but no specification exists. The Ledger fork and bdk-dev derive P-521 keys only by hardened derivation from a secp256k1 BIP32 node (`m/360'/coin'/account'/1'`).
- **A threshold of independent signers is forgiving of state mistakes.** A reused counter compromises one member's key, for one address. A thief still needs k − 1 other keys for the same address. With hybrid keys, the thief also needs to break P-521.

## 3. The assumptions, checked

| # | What the earlier documents assumed | Verdict | What the sources say |
| --- | --- | --- | --- |
| A1 | A P2MR tree must have two leaves, because a one-leaf tree is anyone-can-spend. | **Fork-specific.** | True on the Shrincsnet node (BIP 360 0.12). BIP 360 0.13.0 runs one-leaf trees normally. Not a design principle. |
| A2 | The wallet should spend through the post-quantum leaf, and the P-521 leaf is a liability (review finding F4). | **Contrary to the proposal.** | The proposal's wallet spends through P-521 day to day, with xpubs and small signatures, and keeps SHRINCS as the emergency path. F4's worry is a quantum break of P-521, a risk the proposal accepts on purpose and covers with the SHRINCS leaf and the Tripwire. |
| A3 | One SHRINCS key per member, reused across addresses (epochs). | **Contrary to SHRINCS's guidance for the everyday path.** | One key per address, q ≈ 1 to 2. A static, reused SHRINCS key is meant as the backup path, signing statelessly. |
| A4 | Browser storage, a marker and relay checkpoints are enough for stateful signing. | **Outside the guide's safe envelope.** | Filesystems, SQL and Nostr are named as unsuitable on their own. Authenticated redundancy is allowed, but one rollback-resistant medium is advised, and a browser has none. |
| A5 | The threat is a future quantum computer. | **Incomplete.** | The trigger is a claimed classical break of secp256k1. Anything RoundTable authenticates with secp256k1 (coordination keys, NIP-44) is under the same cloud now, not only later. |
| A6 | Tally does not carry over. | **True for SHRINCS only.** | MuSig2 and FROST over P-521 in the ECC leaf would use nonces, and Tally would apply, but that cryptography is unspecified. |
| A7 | The Shrincsnet node is the proposal. | **Partly.** | Its P-521 Schnorr, leaf numbers, bitmask flags and one-leaf rule are its own choices. |
| A8 | `OP_CHECKSIGADD` k-of-n in one leaf, sorted keys, hybrid keys. | **Holds.** | CHECKSIGMUX describes exactly this. The design post motivates the hybrid with stateful-use risk. |
| A9 | One shared k-of-n leaf rather than one leaf per subset of signers. | **Holds.** | The signature hash commits to the leaf, so subset leaves force signers to agree before signing. |
| A10 | Key exchange after setup must be authenticated by something quantum-safe. | **Holds, and is more urgent (A5).** | |

A2 and A3 matter most. Starting from "every spend should be post-quantum", the earlier documents drifted to a design in which a SHRINCS key is reused across addresses and the P-521 leaf is avoided. That is the opposite of what both the proposal and SHRINCS intend.

## 4. Multisig in this world

From the sources, a multisig in this world has these parts:

- k independent signatures checked by `OP_CHECKSIGADD` in a leaf;
- at least one PQC leaf, with SHRINCS or SHRINCS hybrid keys;
- optionally, ECC leaves with P-521 keys for cheap everyday spends while curves hold.

Its hard problem is key distribution. Co-signers cannot derive each other's SHRINCS keys, so fresh SHRINCS keys per address have to be handed over. Three coherent designs follow.

### Design 1: P-521 every day, static SHRINCS backup

The proposal's own model, applied to k-of-n (shinobi #120, Ledger's standard policy, the design post's "ECC-based workflows with a static SHRINCS key as backup").

```text
L_ecc(i) (0xc4):  k-of-n over the members' P-521 keys for address i, derived from P-521 xpubs
L_pq     (0xc2):  k-of-n over the members' static SHRINCS (or SHRINCS + P-521) keys, the same at every address
```

- **Setup** exchanges one P-521 xpub and one static SHRINCS key per member, once. There is no further key exchange. Addresses are derived as with today's descriptor multisig.
- **Everyday spends** go through `L_ecc`: about 266 vB for 2-of-3 and 334 vB for 3-of-5, with no SHRINCS state at all.
- **Emergency spends** go through `L_pq`, statelessly: about 3,076 vB for 2-of-3 (3,193 hybrid). They are used if the ECC leaf is disabled, or when the members choose to.
- **Privacy.** `L_pq` is the same at every address, so its hash, revealed as the sibling on every ECC spend, links all of the wallet's spends. A per-address value in `L_pq` fixes that, for example `<tag_i> OP_DROP`, where `tag_i` is derived from address i's P-521 keys. It costs bytes only in an emergency spend.
- **Gaps.**
  - P-521 xpubs need a specification: BIP32 over a 521-bit order needs wider hashes (#7).
  - Security from day to day rests on P-521, which is classically strong and not quantum-safe.
  - If the ECC leaf is disabled, every spend becomes a 3 KB stateless SHRINCS spend, until the coins move to a design with fresh SHRINCS keys.

### Design 2: SHRINCS every day, fresh keys per address

SHRINCS's own model, with q ≈ 1 to 2 per key, applied to k-of-n.

```text
L_pq(i)  (0xc2):  k-of-n over the members' SHRINCS (or hybrid) keys for address i, UXMSS of small depth
optional L_ecc(i): k-of-n over P-521 keys, for cheap spends while curves hold
```

- **Keys.** Each member derives per-address keys on its own device, from a master seed and a device id (SHRINCS thread #21).
- **Distribution.** Members hand each other batches of public keys, each batch authenticated by a post-quantum signature. The SHRINCS specification itself lists BXMSS for "persistent identity", so each member could hold one BXMSS identity key, verified at setup, that signs its batches.
- **Backup.** Batches are public, like descriptors. Every member keeps every batch for addresses that have funds, and the batches can be stored anywhere. This answers the backup completeness problem that the review found in key windows.
- **State is close to the guide's ideal.** One key per address, usually one coin and one signature. A reused counter can reach only one member's key for one coin.
- **Everyday spends:** about 462 vB for 2-of-3 (579 hybrid), and 626 vB for 3-of-5.
- **Gaps.**
  - A key-distribution protocol is needed, along with its backup handling.
  - Key generation costs a fraction of a second per key in software, and about 15 s on a Nano S+.
  - New addresses need batches from every member.

### Design 3: aggregated P-521, SHRINCS backup

As Design 1, but the ECC leaf holds one MuSig2 or FROST key over P-521 in place of k-of-n. That gives one 132-byte signature, and RoundTable's Tally carries over. It needs unspecified cryptography: P-521 MuSig2 and FROST with wide-hash nonce derivation, and P-521 xpubs. It is research, not a starting point.

### How they compare

| | Design 1 | Design 2 | Design 3 |
| --- | --- | --- | --- |
| Follows | the design post | SHRINCS's state guidance | the design post, further out |
| Everyday 2-of-3 spend | about 266 vB | about 462 vB (579 hybrid) | about 200 vB |
| Quantum-safe everyday spends | no; SHRINCS on demand | yes | no |
| SHRINCS state to manage | none (backup is stateless) | per address, small | none |
| Key exchange after setup | none | PQ-authenticated batches | none |
| New cryptography to specify | P-521 xpubs | key batch format | P-521 xpubs, MuSig2 and FROST |
| Fits a browser, which has no rollback-resistant storage | yes | only with stateless signing, or with the guide's caveats accepted | yes |

## 5. What this means for RoundTable

The Post-quantum wallet type should be one of these designs, chosen on purpose. It should not be the epoch construction of [the draft standard](p2mr-multisig-standard.md), which rests on A2 and A3.

- **Design 1 fits RoundTable and the proposal best as a first version.**
  - Setup exchanges keys once, as script multisig does today.
  - Everyday spends need no SHRINCS state, which matters because a browser cannot meet the state guide.
  - A user can still choose a post-quantum spend, which is stateless.
  - Its one new piece of cryptography, P-521 xpubs, is small and well understood in shape. Or the first version could avoid it: hardened per-address P-521 keys handed over in batches, which brings back Design 2's distribution problem.
- **Design 2** is the right target if the point of the type is that everyday spends are post-quantum. It needs a key-batch protocol. Its stateful signing in a browser is outside the guide unless signatures are stateless by default, and stateless signatures make a 2-of-3 spend about 3 KB.
- **Both designs** need key authentication at setup that does not rest on secp256k1 (A5). The members compare a policy fingerprint out of band, or sign their key bundles with their P-521 or SHRINCS keys.

The earlier decisions that depend on A2 and A3 are open again: decision 3 (the second leaf), 4 (addresses), 8 (relay checkpoints) and 11 (tree shape).

## 6. Decision

On 10 December 2026 the owner chose **Design 2**. Signing is stateful and fails closed to stateless when the state cannot be verified, and key batches are signed by SHRINCS identity keys. [The plan](post-quantum-multisig.md) is rewritten around it.

## 7. Questions that were put to the owner

1. Is the Post-quantum type's purpose to spend post-quantum every day (Design 2), or to be a wallet built the way the proposal expects wallets to be, with an everyday P-521 path and a SHRINCS backup (Design 1)?
2. If Design 1: should RoundTable specify P-521 xpubs for the experiment, or start with per-address P-521 keys handed over in batches?
3. If Design 2: should a browser signer sign statefully at all, given that the state guide rules out browser storage as the only medium?
