# P2MR SHRINCS multisig: byte-level specification

Status: draft 0.6, 10 December 2026. It goes with version 4.3 of [the design](post-quantum-multisig.md): a SHRINCS-only multisig with static keys, under Tally's safety assumptions. Draft 0.4 removed P-521 everywhere, replaced the dummy key with a raw salt sibling, lengthened the device id to 20 bytes, rejected the impossible counter value and added the watch-only export; every derivation label moved to `v3`. Draft 0.5 applies [review round 7](p2mr-multisig-review-5.md): device-record acceptance independent of the chain view, addresses with history keep their script, salts are always recomputed, a dust floor, the fee-bump child identified by outpoint, and corrected test vectors. Draft 0.6 makes the identity key provably stateless with a zero `sf_root`, as [BIP SHRINCS](https://github.com/bitcoin/bips/pull/2407) allows.

This document fixes every byte, so that a second implementation produces the same keys, addresses, messages and decisions. The design explains why; this document says only what.

## 0. Conventions

- **Notation.** `‖` is concatenation. Integers are unsigned and big-endian: `u8`, `u16`, `u32`, `u64`. Strings are ASCII, with no terminator. `x[a:b]` is bytes a up to but not including b.
- **Tagged hashes.** `tagged(tag, x) = SHA256(SHA256(tag) ‖ SHA256(tag) ‖ x)`, as in BIP340.
- **HMAC and HKDF.** `HMAC-SHA512` and `HMAC-SHA256` are RFC 2104. `HKDF` is RFC 5869 with SHA-256.
- **Sorting.** "Ascending" means bytewise lexicographic order (memcmp) of the full 49-byte key.
- **Coordinates.** An address has `c` (`u8`: 0 receive, 1 change), `l` (`u8`: the lane, equal to the owning member's seat) and `t` (`u32`: the position in the lane).
- **Rules version 1** is the Shrincsnet node at `d8b78453`:
  - PQC leaf `0xc2`, SHRINCS key type `0x01`;
  - an empty SHRINCS context on chain;
  - one-leaf trees anyone-can-spend;
  - a flat validation weight of 50 per signature;
  - a mandatory hash-type byte, valid values `0x01`, `0x02`, `0x03` and `0x81` to `0x83` (this specification uses only `0x01`);
  - a 6,000-byte limit on stack elements in the `0xc2` leaf;
  - the SHRINCS draft the node implements (`b9464f9`; the node's branch pins `f6ec72b`, which differs only editorially). The submitted [BIP SHRINCS](https://github.com/bitcoin/bips/pull/2407) uses the same public key layout; its changes since then are to be checked against the node before a new rules version.

  A table is bound to its rules version and to its exact chain: genesis, signet challenge, a pinned block and the activation height. A wallet shows addresses only on that chain.
- **Coordination.** Every message travels over RoundTable's Nostr layer, which is assumed secure.
- **No elliptic curve.** Nothing in this specification uses P-521, secp256k1 or any other curve on chain. Key types `0x03` and `0x07` and leaf version `0xc4` are never produced, and are rejected if received.

## 1. Keys

### 1.1 Account key

The table's 12 recovery words (BIP39 English, empty passphrase) give a BIP32 master key. The account key `a` is the 32-byte private scalar of the node `m/360'/1'/0'`.

- `360'` follows the Ledger fork and bdk-dev. It is not a BIP43 assignment.
- Coin type `1'` is for test networks.
- No EC public key or xpub of this path, or below it, is ever exposed, and a test checks it. BIP32 is used here only as a deterministic secret derivation.

### 1.2 Seeds

```text
seed(role, dev) = HMAC-SHA512(key = a, msg = "RoundTable/P2MR/" ‖ role ‖ "/shrincs/v3" ‖ 0x00 ‖ setup id (32) ‖ dev (20))[0:48]
role ∈ {"static", "identity"}
dev  = the device id for "static"; 20 zero bytes for "identity"
```

- **Assumption.** SHRINCS's `shrincs_keygen` asks for a seed sampled from a CSRNG (`SHRINCS.md:2924`). This specification derives it instead, as in SHRINCS thread #21, and relies on HMAC-SHA512 being a pseudorandom function keyed by `a`.
- **Device id.** 20 bytes from the platform's CSPRNG. It is drawn when the seat is created, and again on every restore, detected rollback or detected clone, and stored before it is used. It is public.

### 1.3 SHRINCS keys

`seed(role, dev)` is given to `shrincs_keygen` with these structure bytes:

| Role | Structure | Meaning |
| --- | --- | --- |
| `static` | `01 10` | balanced, depth 16: 65,536 stateful signatures of 789 bytes |
| `identity` | `00 00` | then `sf_root` set to `zeros(16)`: provably stateless |

The structure is an input to key generation (`shrincs.py:333`, `:882`), so a different structure gives a different key.

The SHRINCS public key is `pk_seed (16) ‖ sl_root (16) ‖ sf_root (16)`. The key is `K = 0x01 ‖ SHRINCS public key (48)`, 49 bytes.

**Provably stateless identity key.** After `shrincs_keygen`, the identity key's `sf_root` is replaced by 16 zero bytes, in the public key (bytes 32 to 47) and in the secret key's copy (bytes 66 to 81 of the 82-byte secret key), as [BIP SHRINCS](https://github.com/bitcoin/bips/pull/2407) allows. A stateless signature binds `sf_root`, so the signer must sign with the zeroed secret key. No stateful signature can verify against a zero root.

- `I_j` is member j's identity key.
- `S_j(e)` is member j's static key for device-record epoch e. Epoch 0 is the device id in the Offer.

**Tree cache (informative).** A signer of a static key keeps the 1,024 tree nodes at height 6, 16 bytes each (16 KiB), produced during key generation; the 1,023 nodes above them follow from these. They are public hashes. The cache is bound to the key's public root. A stateful signature then rebuilds one 64-leaf subtree, about 33,200 compressions in all. A signature made with a corrupted cache fails verification before release (section 2.4): its position is burned, and the cache is rebuilt from the seed before the next stateful signature.

### 1.4 Validation

Every key received must be exactly 49 bytes and start with `0x01`. An identity key must end with 16 zero bytes; a static key must not.

- **Across members:** no key equals any key of a different member.
- **Within a leaf:** no two keys are equal.
- **Order:** a message is checked for structure and signature before its keys are, and only then is a seat marked faulty.

## 2. Addresses

### 2.1 Address secret and salt

```text
address secret = HKDF(salt = setup id, ikm = table root, info = "RoundTable/P2MR/address-secret/v3", L = 32)
salt(c,l,t)    = HMAC-SHA256(address secret, "RoundTable/P2MR/salt/v3" ‖ 0x00 ‖ c ‖ l ‖ t)
```

The salt is used directly as the Merkle sibling of the main leaf. It is not a leaf hash: nobody knows a script whose `TapLeaf` hash equals it, so it can never be spent.

**Salts are recomputed, never accepted.** A raw sibling is indistinguishable from the hash of a hidden subtree. Anyone checking an address, a change output, a PSBT or a control block recomputes `salt(c,l,t)` from the address secret, and rejects any salt it cannot recompute.

### 2.2 Which static key a member uses at an address

Member j's key at (c, l, t) is `S_j(e)` for the newest epoch e whose device record gives, for (c, l), a start position at or below t. Epoch 0 starts at 0 everywhere.

- **History wins.** An address that has received coins keeps the script it had when it first received them, whatever later records say.
- **Both candidates.** From each start position onward, a wallet watches the script with the new key and the script with the previous one.

### 2.3 Leaf and output

```text
push(K)            = 0x31 ‖ K                                     push 49 bytes
multisig(k; K_1..K_m), keys ascending
                   = push(K_1) ‖ 0xac ‖ push(K_2) ‖ 0xba ‖ … ‖ push(K_m) ‖ 0xba ‖ (0x50 + k) ‖ 0x9c
L(c,l,t) = multisig(k; S_1, …, S_n)       each member's key at (c, l, t)     51n + 2 bytes
leaf(S)  = tagged("TapLeaf", 0xc2 ‖ compact_size(len(S)) ‖ S)
root     = tagged("TapBranch", min(leaf(L), salt(c,l,t)) ‖ max(leaf(L), salt(c,l,t)))
scriptPubKey = 0x52 0x20 ‖ root; address = bech32m witness v2, HRP "tb" on Shrincsnet
```

`k` is at least 1; this type uses 2 or 3. `k = 0` is refused, since `0x50` is not a number opcode in this leaf.

`compact_size` is 1 byte below 253, and `0xfd ‖ u16 little-endian` from 253. The 2-of-2 (104 bytes) and 2-of-3 (155 bytes) leaves take one byte; the 3-of-5 leaf (257 bytes) takes three. After building L, the wallet decodes it back and checks the keys, k and the opcodes before showing the address.

### 2.4 Spending

- **Witness:** `[w_n, …, w_1] ‖ L ‖ (0xc3 ‖ salt(c,l,t))`, where `w_i` is the signature for the i-th key of L, or empty.
- **Signature:** `shrincs_sign(sk, m, ctx = empty) ‖ 0x01`, where `m` is the 32-byte BIP342 signature hash with `ext_flag = 1`, the leaf hash, and `key_version = 0x01`. A stateful signature is 790 bytes with the hash type; a stateless one is 5,778.
- **Before release:** every signature is verified against the key and message, and its exact bytes are stored. A failed check burns the position, and the input is signed statelessly.
- **Finalizing:** exactly k verified signatures, the k smallest, with ties broken by key order. Every other item is empty.
- **Transaction:**
  - `nVersion = 2`;
  - `nLockTime` = the current height;
  - `nSequence = 0xfffffffd`;
  - outputs in random order;
  - confirmed inputs only, except that the table's own fee-bump child may spend its parent's change output, identified by outpoint, and nothing else unconfirmed, even at the same script;
  - every output at least the node's dust threshold: 330 sat for a P2MR output.

## 3. Device records

```text
body = u8 version (1) ‖ setup id (32) ‖ u8 seat ‖ u32 epoch ‖ device id (20) ‖ static key (49)
       ‖ for each lane l = 0..n−1: u32 receive start ‖ u32 change start
h    = tagged("RoundTable/P2MR/device/v3", body)
sig  = shrincs_sign(sk of I_j, h, ctx = "RoundTable/P2MR/device/v3", stateless, opt_rand = none)    5,777 bytes
```

A record is accepted only if all of these hold. Each depends only on the records already accepted, never on the chain, so every member reaches the same decision:

- the identity signature verifies;
- the epoch is exactly one more than the last accepted epoch for that seat;
- the device id has never appeared before in the table;
- the static key passes validation;
- no start position is lower than the same lane and keychain's start in the seat's previous record (0 for epoch 0).

A start position more than 20 beyond the highest position a member has seen raises a warning, not a rejection. Before publishing, a member reads every relay and scans the chain, and chooses starts beyond every position in use.

Two different valid records for one seat and epoch are a conflict. Members keep both, watch the scripts of both, and raise the compromised-words alarm.

## 4. Formation additions

| Item | Where | Value |
| --- | --- | --- |
| Device id | Offer | 20 bytes, stored before the Offer is built |
| `S_j(0)`, `I_j` | Offer | 49 bytes each |
| Fingerprint | approval screen | `F = tagged("RoundTable/P2MR/fingerprint/v3", configuration id)`. Shown as the 8 BIP39 English words of the first 88 bits of F, 11 bits per word. A convenience only. |
| First addresses compared | before approval | (0, l, 0) for every lane l |

## 5. State checkpoint

```text
key    = HKDF(salt = setup id, ikm = a, info = "RoundTable/P2MR/checkpoint/v3" ‖ seat ‖ device id, L = 32)
event  = nonce (12, random) ‖ ChaCha20-Poly1305(key, nonce, aad = setup id ‖ seat ‖ device id, plaintext = body)
body   = u8 version ‖ installation nonce (16) ‖ u64 sequence ‖ predecessor digest (32) ‖ u8 entry count
         ‖ entries: device id (20) ‖ u32 counter
digest = tagged("RoundTable/P2MR/checkpoint/v3", body)
installation nonce = HMAC-SHA256(marker root, "RoundTable/P2MR/installation/v3" ‖ setup id ‖ seat)[0:16]
```

- **Counter values:** `0` to `65535` is the number of stateful signatures issued; `0xFFFFFFFF` is exhausted. Exhaustion is recorded before the last position is used, so `65536` never occurs; a decoder rejects it and every other value.
- **Reservation:** each reservation binds a position to `tagged("RoundTable/P2MR/reserve/v3", setup id ‖ u32 input index ‖ m)`, where `m` is the input's 32-byte signature hash. The stateful SHRINCS path is deterministic, so a retry for the same message reproduces the same bytes.
- **Carrier:** the sealed `event` travels as Tally's checkpoint does: as table frame body kind 18 (`wallet id ‖ length-prefixed event`) inside the table's encrypted envelope and size classes, in an ordinary table event of kind 9389 signed by the member's table publisher, with the one tag `["c", hex(slot)]`, `slot = SHA256("RoundTable/P2MR/checkpoint-address/v3" ‖ setup id ‖ seat ‖ device id)`. The seal time and the event's `created_at` are equal: the checkpoint's journaled event time.
- **The exchange is Tally's:**
  - read from every relay in the table's list;
  - publish to every relay;
  - every relay must accept and return the new checkpoint as the newest.

  If any relay fails within the attempt, the signature is stateless.

## 6. Recovery file and watch-only export

```text
recovery file = "RTBLPQ03" ‖ u8 version (1) ‖ u8 network, as the invitation context code (6 Shrincsnet, 3 regtest) ‖ u8 rules version (1)
                ‖ u32 Agreement length ‖ Agreement ‖ u32 record count ‖ (u32 length ‖ device record) …
watch-only    = "RTBLPQW1" ‖ recovery file ‖ address secret (32)
```

- **The recovery file** is not encrypted: every part is public data, authenticated by its own signatures, and no address can be derived without the address secret. Its import limit for this type is 1 MiB.
- **The watch-only export** adds the address secret. It reveals every address of the table, past and future, but gives no power to spend and opens no relay traffic. It is handled like an xpub: shown only after a warning, never published. External signers need it to verify change.

## 7. Fees and limits

- **Worst-case input weight,** with every signature stateless:

  | Quorum | WU per input |
  | --- | ---: |
  | 2-of-2 | 11,866 |
  | 2-of-3 | 11,918 |
  | 3-of-5 | 17,804 |

  The general formula: `4·41 + 1 + (n − k) + k·(3 + 5,778) + cs(51n + 2) + 51n + 2 + 1 + 33`, where `cs` is the compact-size length of the leaf.
- **Expected sizes** (one input, two P2MR outputs): every signer stateful 569 / 582 / 807 vB; every signer stateless 3,063 / 3,076 / 4,548 vB, for 2-of-2, 2-of-3 and 3-of-5.
- **Limits:** at most 30 inputs (2-of-2, 2-of-3) or 20 (3-of-5), at most 32 outputs, and a worst-case weight of at most 400,000 WU.
- **Floor:** `fee ≥ ⌈max(min relay fee, mempool minimum) × ⌈worst-case weight / 4⌉⌉`, plus 0 to 2% random noise.
- **Replacement:** priced at the expected size. At finalizing, the k signatures used must give an absolute fee of at least the replaced transactions' fees plus the incremental relay fee times the vsize, and a fee rate above the chunk it evicts. Otherwise wait for another signer, or bump with CPFP.

## 8. Test vectors required

1. **Recovery words to keys.** Static and identity keys, with the structure bytes, and including a different setup id and a different device id. The identity key ends with 16 zero bytes and its stateless signatures verify; a stateful signature against it fails; an identity key without a zero root, and a static key with one, are rejected.
2. **Salts,** for each keychain, several lanes and positions, including t = 2^32 − 1.
3. **Leaves, roots and addresses** for 2-of-2, 2-of-3 and 3-of-5, across lanes, and across a device-record start position.
4. **Spends mined on the fork's regtest,** with P2MR active from height 1 (`-testactivationheight=p2mr@1`), with stateful and stateless signatures and the salt as the sibling. Negative spends, produced on the node, each labelled with the outcome expected (invalid in a block, or rejected by relay policy only):
   - a bare push of a key;
   - a key of the wrong size (invalid);
   - an undefined flag and a non-minimal push (policy only);
   - k + 1 signatures;
   - a hash type `0x00`, and an undefined hash type.

   The wallet also rejects a hybrid key `0x03` before anything reaches the node.
5. **Device records:** valid, wrong epoch, reused device id, a start position below the previous record's (rejected), a start position far ahead (accepted with a warning), conflicting; and an address with history keeping its script across a record.
6. **Checkpoint, recovery-file and watch-only round trips,** including a counter of 65,536 rejected.
7. **Fee floor, dust floor, replacement fee and weight limits** for each quorum, and a fee-bump child that refuses an unconfirmed output other than its parent's change.
8. **A table with stateful signing switched off,** from setup to spend.
9. **Stateful signing with the tree cache,** matching uncached signatures byte for byte, and a corrupted cache producing a rejected signature and a rebuild.
10. **Salt recomputation:** an address, change output or PSBT with a salt that cannot be recomputed is rejected.
