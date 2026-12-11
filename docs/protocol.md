# RoundTable protocol

## 1. Scope and status

This document describes the RoundTable protocol at design level: the parties and what each is trusted for, the keys, the event format carried by Nostr relays, how a table forms, how its members coordinate a Bitcoin payment, and how a member recovers. It describes what the code in this repository does today.

It does not cover the internals of Tally, the nonce and checkpoint mechanism used by the MuSig2 and FROST profiles. Those are in [Tally](tally.md). Components, storage and the browser runtime are in [architecture](architecture.md). The operating limits of the browser wallet are in [preview limits](preview-limits.md).

RoundTable is a research preview intended for test funds. Every format, label and constant here can change. The MuSig2 and FROST profiles are build features of `roundtable-core`, named `experimental-tally` and `experimental-frost`. FROST needs both. The `roundtable` crate enables both, so every build that includes it has them. The code is the authority. Formation messages, Tally values, limits and public spend verification are in `crates/roundtable-core/src/`. The event layers, frame codecs, stream keys, signing, storage and relay transport are in `crates/roundtable/src/`. The browser wallet under `web/` is the reference client. This document calls the `roundtable` library the coordinator. It runs inside each wallet, and no coordinator is shared between wallets. The code itself uses that word only for the coordinator role of ChillDKG, which section 7.4 describes.

### In brief

1. A founder creates a table: one multisig wallet and the group that controls it. The founder signs the table's parameters and gives each other member an invitation out of band.
2. Every member publishes signed setup messages to the formation relays. When all of them have approved the same configuration, each wallet derives the same descriptors on its own. This is formation, section 7.
3. From then on the members exchange encrypted messages on the table's relays. Any member can propose a transaction. Each wallet checks a proposal against its own coins and its own view of the chain before its owner approves, and then adds its signature. This is spending, section 8.
4. When enough signatures exist, any member broadcasts the transaction.
5. A member who loses a device restores from recovery words and a table recovery file, then reads the table's history back from the relays. This is recovery, section 9.

Sections 2 to 6 define the parties, keys and message format that these steps rely on.

## 2. Model

### Parties

| Party | Role | Trusted for |
| --- | --- | --- |
| Founder | Creates the table and holds seat 0. Signs the intent. Generates the formation secret, the table root and one invitation secret for every other seat. Later signs the candidate configuration. | Choosing the parameters and relays, and handing each invitation to the intended person. The founder cannot form a table alone. |
| Seat | A numbered position in the table. Seats from 1 are each authorized by one invitation secret. | Nothing. A seat is a slot until a member claims it. |
| Member | A seat bound to keys by a signed claim. Holds a coordination key, a publisher key, and a Bitcoin account key or FROST share. | Its own approvals. A member can read all table traffic, withhold its own messages, forward any message it retains, and decline a proposal. It cannot spend below the threshold. |
| Relay | A Nostr relay named in the intent. Stores and serves events. | Availability only. |
| Chain backend | The Electrum server a wallet uses. Supplies chain observations and accepts broadcasts. | Truthful, current chain data. The reference wallet checks Merkle inclusion against headers the server supplies, and that recent headers link together. It does not check proof of work, so this is not SPV validation. |

### Two kinds of signature

Nostr-side signatures authenticate communication. BIP-340 signatures by coordination keys, publisher keys, invitation keys and stream keys say who wrote or carried a message. They never authorize a spend. Bitcoin signatures authorize spending. ECDSA signatures for script multisig, and Schnorr partial signatures for MuSig2 and FROST, are made with the keys of the wallet descriptor and are the only thing that moves funds. The reference client derives the coordination key and the Bitcoin account key separately from the same recovery words.

### What a relay sees and can do

A relay sees the outer event of every message: the author key, kind `9389`, the timestamp, the tag list and a ciphertext in one of three size classes. It also sees the filters a client subscribes with. On the table stream those filters name every member's publisher key, so a relay can link the publisher keys of one table. On the formation stream all participants publish under one shared key per lane, so the outer author does not distinguish senders.

A relay cannot read content, which needs the stream's conversation key. It cannot see coordination keys, which appear only inside the ciphertext. It cannot produce an event that a wallet accepts, because the outer signature must come from a key in the stream's author set and the content must decrypt and carry a valid seal. A relay can drop, delay, reorder, replay or refuse events. Receivers ignore replays by outer event id and by seal id. Senders publish every event to every relay in the list, and members re-publish the messages they retain for proposals that are still open. A relay's answer is never treated as proof that its history is complete.

## 3. Terms

Founder, member, relay and chain backend are defined in section 2.

| Term | Meaning |
| --- | --- |
| table | One multisig wallet and the group that controls it, identified by a 32-byte wallet id fixed in the intent. |
| seat | A position in the table, from 0 to members − 1. The founder is seat 0. Code also says `slot`. |
| coordination key | A member's personal secp256k1 identity key. Signs seals and formation messages. Code also says `seal` key. |
| publisher key | A member's key for signing its outer relay events on the table stream. Derived from the coordination key. |
| formation secret | 32 random bytes shared by everyone who holds an invitation. Keys the formation stream. |
| table root | 32 random bytes shared by formed members. Keys the table stream. Code: `table_root`. |
| stream | The events encrypted under one symmetric key. The formation stream has two lanes, setup and control. The table stream carries spending traffic. Code: `Plane`. |
| profile | The wallet type: script multisig, MuSig2 or FROST. Code: `Choice`. |
| intent | The founder-signed statement of a table's parameters. Its hash is the setup id. |
| configuration | The exact roster, keys and limits that every seat approves. Its hash is the configuration id. |
| proposal | One proposed Bitcoin transaction, identified by its unsigned txid. Code: `motion`. |
| origin stamp | A member-signed attestation that binds a txid to the table and its configuration. Code: `terms`. |
| approval | A member's signature contribution to a proposal, made after local review. In formation, `Approval` is also the message by which a seat accepts the configuration. |
| decline | A member's signed, permanent refusal of one proposal. |
| nonce window | Public nonces a co-signer publishes ahead of time so that a proposer can fix a signing session. Key-path profiles only. Defined in [Tally](tally.md). |
| checkpoint | A Tally record published on the table stream under a `c` tag. Defined in [Tally](tally.md). |

## 4. Wallet profiles

The founder picks one profile for the table. It is a field of the intent and cannot change.

| Profile | Id | Quorum | Descriptor pair | Spend |
| --- | --- | --- | --- | --- |
| Script multisig (P2WSH HD) | 0 | threshold 1 to members, members 2 to 20 | `wsh(sortedmulti(k,[fp/origin]xpub/0/*,...))` and the same with `/1/*` | k ECDSA signatures, `SIGHASH_ALL` |
| MuSig2 | 7 | n-of-n, members 2 to 20. An intent whose threshold is lower than its member count still parses, and fails at selection. | `tr(<aggregate xpub>/0/*)` and `/1/*` | one Schnorr signature, key path |
| FROST | 8 | 2-of-2, 2-of-3 or 3-of-5 | `tr(<group xpub>/0/*)` and `/1/*` | one Schnorr signature, key path |

Ids 1, 2, 3, 5 and 6 are refused as unsupported wherever a profile id is parsed: in an intent and therefore an invitation, in an offer, and in a configuration and therefore a recovery file. Id 4 and ids above 8 are malformed.

Descriptors never travel in a message. Each wallet derives both from the network, the threshold and the keys in the approved configuration. The external keychain is `/0/*` and the internal keychain is `/1/*`. For script multisig each seat contributes an account xpub with its master fingerprint and origin path. For MuSig2 the seats' account public keys are sorted and aggregated with BIP-327, and the aggregate becomes a synthetic xpub at depth 0 with the BIP-328 chain code. For FROST the group xpub has the threshold key from key generation as its public key, and its chain code is a tagged hash of that key under the tag `Roundtable/FROST/BIP445/HDChain/v1`. That chain-code rule is specific to RoundTable.

The intent names the chain by network code (0 mainnet, 1 testnet3, 2 Signet, 3 regtest, 4 testnet4), genesis hash and Signet challenge. A custom Signet is identified by its challenge. FROST is accepted only on network codes 2 and 3. That is checked when FROST formation starts, not when an intent is parsed. The reference client supports regtest, Signet and Mutinynet, with quorums 2-of-2, 2-of-3 and 3-of-5 for script multisig and FROST, and 2-of-2, 3-of-3 and 5-of-5 for MuSig2.

## 5. Secrets and keys

### Root secrets

| Secret | Created by | Held by | Purpose |
| --- | --- | --- | --- |
| Formation secret | Founder, 32 random bytes | Founder and every invitation holder | Keys both formation lanes. The intent commits to it. |
| Table root | Founder, 32 random bytes, independent of the formation secret | Founder, and each other seat once it opens its root box | Keys the table stream. The intent commits to it. It is not in the invitation. |
| Invitation secret | Founder, one random secp256k1 key for each seat from 1 | Founder, and whoever holds that seat's invitation | Authorizes a claim of the seat, and a rejection or receipt in the seat's name. |
| Coordination key | Each member | That member | Signs seals, formation messages, origin stamps and declines. |
| Bitcoin key | Each member | That member | Signs spends. An HD account key for script multisig and MuSig2, a FROST share for FROST. |

### Derivations

HKDF is HKDF-SHA256 (RFC 5869) used as separate extract and expand steps. `‖` is concatenation. `CBOR` is the canonical encoding of section 7.2. The intent carries the formation commitment in its field `nonce` and the root commitment in its field `root_commitment`. In both commitments the secret is hashed as a CBOR byte string, not as raw bytes.

```text
H(kind, v)           = SHA256(T ‖ T ‖ CBOR(v)),  T = SHA256("Roundtable/Negotiation/" ‖ kind)
setup id             = H("Intent", intent core)
formation commitment = H("FormationSecret", formation secret)
root commitment      = H("TableRoot", table root)

prk          = HKDF-Extract(salt = setup id, ikm = formation secret)
setup root   = HKDF-Expand(prk, "Roundtable/FormationTransport", 32)
control root = HKDF-Expand(prk, "Roundtable/FormationControl", 32)

stream key(LABEL, root):
  prk  = HKDF-Extract(salt = LABEL, ikm = root)
  seed = HKDF-Expand(prk, LABEL ‖ 0x00 ‖ wallet id ‖ epoch as u32 BE ‖ counter as u8, 32)
  use the first counter in 0..=255 whose seed is a valid secp256k1 secret key
setup lane key   = stream key("MDK/FormationStream/v1", setup root)
control lane key = stream key("MDK/FormationStream/v1", control root)
table stream key = stream key("MDK/TableStream/v1", table root)
conversation key = NIP-44 v2 conversation key of a stream secret key with its own x-only public key

publisher key:
  prk  = HKDF-Extract(salt = "Roundtable/Negotiation/Publisher", ikm = coordination secret)
  seed = HKDF-Expand(prk, setup id ‖ counter as u8, 32), first valid counter in 0..=255
root box key = NIP-44 v2 conversation key of the founder's coordination key with a seat's coordination key
```

| Key | Held by | Used for |
| --- | --- | --- |
| Setup and control lane keys | Everyone who holds the formation secret | Signs outer events on its lane and is the lane's only author. Source of the lane's conversation key. |
| Table stream key | Everyone who holds the table root | Source of the table stream's conversation key. It does not sign outer events on the table stream. |
| Conversation key | The holders of its stream key | The NIP-44 key for both encrypted layers of every event on that stream. |
| Publisher key | The member | Signs the member's outer events and NIP-42 answers on the table stream. Its public half is in the member's claim and in the configuration. |
| Root box key | The founder and one seat | Encrypts the table root to that seat inside the candidate. |

The epoch is 0 in every derivation and in every rumor. The code has no stream key rotation, so a table's stream keys are fixed for its life. All Nostr-side signatures are BIP-340 signatures made without auxiliary randomness, so signing the same bytes again gives the same signature and the same event id.

A claim's coordination and publisher keys must differ. Across a configuration all coordination and publisher keys are pairwise distinct, and none may equal an invitation key. Invitation keys are distinct from each other and from the founder's key.

## 6. Events

### Layers

Every message travels as three nested JSON objects.

| Layer | Kind | Signed by | Tags | Content |
| --- | --- | --- | --- | --- |
| Outer event | 9389 | Table stream: the sender's publisher key. Formation stream: the lane key. | `[]` | base64 of the NIP-44 payload of the seal JSON |
| Seal | 20013 | The author's coordination key | `[]` | base64 of the NIP-44 payload of the rumor JSON |
| Rumor | 78 | Unsigned. It has no `id`, `pubkey` or `sig`. | `[["d","roundtable"],["w",<wallet id hex>],["e","0"]]` | base64 of the padded frame |

The three objects of one message look like this. Values in angle brackets are placeholders. Each object is shown on several lines here. On the wire it is a single line with no whitespace.

```text
Outer event, as a relay stores it
{
  "id": "<64 hex>",
  "pubkey": "<publisher key of the sender>",
  "created_at": 1765000000,
  "kind": 9389,
  "tags": [],
  "content": "<base64 of the encrypted seal>",
  "sig": "<128 hex>"
}

Seal, after decrypting the outer content
{
  "id": "<64 hex>",
  "pubkey": "<coordination key of the author>",
  "created_at": 1765000000,
  "kind": 20013,
  "tags": [],
  "content": "<base64 of the encrypted rumor>",
  "sig": "<128 hex>"
}

Rumor, after decrypting the seal content
{
  "created_at": 1765000000,
  "kind": 78,
  "tags": [["d", "roundtable"], ["w", "<wallet id hex>"], ["e", "0"]],
  "content": "<base64 of the padded frame>"
}
```

Both NIP-44 layers use the stream's conversation key, so the inner layer adds no secrecy against anyone who holds that key. On a table that uses Tally, and on a Post-quantum table, an outer event may carry exactly one `["c",<64 hex>]` tag instead of the empty list: a member's checkpoint at that slot. Events have one byte layout: the fields `id`, `pubkey`, `created_at`, `kind`, `tags`, `content`, `sig` in that order, lowercase hex, no whitespace and no JSON escapes. A received seal and rumor must equal that rendering byte for byte, so nothing can be added around the signed fields.

The outer signer need not be the seal author. Any member may wrap a seal it retains in a new outer event under its own publisher key. The seal keeps its author's signature and timestamp. Outer authentication says whose key carried an event to the relay. Authorship comes from the seal, and the seal's event id is the message's identity for deduplication.

### Frames and padding

The rumor carries a frame that is zero-padded to the smallest of three size classes. A frame that does not fit the largest class cannot be sent. Padding happens before both encryption layers, so the events of a stream fall into three sizes, with an event that carries a `c` tag 72 bytes longer. The class sizes are frame sizes. Two layers of NIP-44 and base64 make the outer event larger: with a ten-digit timestamp the largest class gives an event of 55,049 bytes, or 55,121 bytes when it carries a `c` tag.

- Table stream frame: one version byte, a 4-byte big-endian body length, the body, zero padding. The body starts with a kind byte (8 `PsbtWithTerms`, 9 `ProposalLifecycle`, 15 `FixedSigning`), repeats the wallet id, and ends with a reserved zero byte. It is a fixed-order, length-prefixed binary encoding.
- Formation frame: a 4-byte big-endian length, one canonical CBOR formation message, zero padding. It has no version byte.

A receiver refuses a frame whose length is not a class or whose padding is not all zero. Formation frames and `FixedSigning` frames must also be in their smallest fitting class. The NIP-44 profile is version 2 with one added rule: after decrypting, the payload is re-encrypted with the same nonce and must match, which refuses non-zero NIP-44 padding.

### Receiving

A receiver performs these checks in order. A failure drops the event and is counted. It is not a connection error.

1. Outer admission (`crates/roundtable/src/socket/event.rs`): size within the event cap; valid UTF-8; an object with exactly the seven NIP-01 event fields, each once, with no JSON escapes and the exact expected tag array; kind 9389; non-empty content; timestamp inside the window; a valid author key; author in the stream's author set; recomputed id equal to the `id` field; valid signature. The author check precedes the signature check.
2. On the table stream the outer id is looked up in a bounded set of seen ids and a bounded cache of rejected ids before anything is decrypted.
3. Seal: the outer content decrypts under the conversation key; the seal is within the event cap; kind 20013 and tags `[]`; the id is recomputed and the signature verified against the seal's own author key; the text must be the canonical rendering.
4. Rumor: the seal content decrypts under the same key; kind 78; the tags must equal the binding tags for this wallet id and epoch, otherwise the event belongs to another table; the text must be the canonical rendering.
5. Frame: class length, version, length prefix, zero padding, body. A seal whose id is already retained is a redelivery and changes nothing.
6. Authorization. On the table stream the verified seal author must be a coordination key on the roster, and the rules of section 8 apply. On the formation stream the seal is signed by the coordination key of the seat that carried the message, or by a key derived from the invitation secret when a seat rejects without ever claiming. Receivers do not use the seal's author: each formation message carries its own signatures, and section 7 applies.

An event that fails steps 3 to 5 is remembered by outer id in a bounded cache so that it is not opened again. The table stream opens a bounded number of events per turn and per publisher.

An outer event is inside the window if `table_created − backdate margin ≤ created_at ≤ now + future bound`. `table_created` comes from the intent. The three layers of a new message normally carry the same timestamp. A `FixedSigning` message is the exception: its seal is built once and saved, and the outer event is minted when it is sent, so the outer timestamp can be later. Receivers require equal timestamps only for Tally checkpoints. Senders use their current time, or 60 seconds earlier for script multisig proposals and signature updates, declines, repairs and re-wraps. A Tally checkpoint uses the later of the current time and one second after the previous checkpoint.

### Relays and publication

The intent fixes two ordered relay lists, one for the formation stream and one for the table stream. Each has 1 to 8 distinct `ws://` or `wss://` URLs, and the lists may overlap. An event counts as published only when every relay in the list has answered `OK` with `true`. The outbox keeps the exact event bytes and never rebuilds them. An unanswered attempt expires and is retried with exponential backoff. A relay refusal prefixed `auth-required`, `rate-limited`, `banned` or `error` is retried. Any other refusal blocks that event on that relay.

A client answers NIP-42 only when a relay asks. The answer is a kind 22242 event signed by the key that signs outer events on that stream. Besides the `relay` and `challenge` tags it carries a `request` tag that makes each answer's id unique. A relay must store kind 9389 as a regular event and serve it by author with NIP-01 filters on `kinds`, `authors`, `ids`, `since`, `until` and `limit`, plus `#c` for Tally and Post-quantum checkpoints.

### History

A returning wallet rebuilds its view from relay history. For every relay and every author in the stream's author set the client keeps a coverage record. A head query with `limit: 1` detects whether that author has published anything new. If so, the client walks backwards in pages from the present to the last event it knows, or on first contact to the floor `table_created − backdate margin`. Periodic audits re-read the recent overlap and, less often, the whole range from the floor. A live subscription delivers new events in between.

Coverage records are local hints and never authority. A page counts as covered only after the application has committed what it contained. An event that cannot be processed yet, for example a proposal whose inputs the wallet has not synced, is not marked seen and is requested again. Formed members also keep open proposals alive: each member periodically re-wraps the seals it retains for proposals that are still open, including other members' seals, in a fresh outer event under its own publisher key. This is rate-limited, and it does not cover settled history or nonce offers.

## 7. Formation

### 7.1 Invitation

An invitation is a canonical CBOR array of four items: the founder-signed intent, the seat number, that seat's invitation secret, and the formation secret. It has no magic and no version field.

The intent carries the commitment to the formation secret, the wallet id, the chain, the table name, both relay lists, the commitment to the table root, the threshold, the member count, the founder's coordination public key, the invitation public keys in seat order, the profile, the behavior list (always `[0]`), minimum input, output and PSBT capacities, required recipient script types, and the creation time.

An invitation is a per-seat bearer capability. Whoever holds it can claim the seat, read and write both formation lanes, and sign a rejection in the seat's name. Neither the invitation nor the intent has an expiry field. The founder delivers each invitation out of band. The reference client exports the raw invitation as a `.seat` file, or shows it as up to four QR codes when it is at most 2,678 bytes. It offers the export only for a seat that has not been claimed, and only until the table has formed or stopped.

A joiner checks the founder's signature over the intent, that the seat is in range and not 0, that the invitation secret's public key is the one the intent lists for the seat, and that the formation secret matches the intent's commitment.

### 7.2 Messages

Formation messages are canonical CBOR restricted to unsigned integers, byte strings, text strings and definite-length arrays. A decoder re-encodes what it read and requires the same bytes. Each signature is BIP-340 over `H("Sign/{Kind}/{role}", value)`. `{Kind}` is the message name from the table below, except that Frost messages use `FrostFormation/v1`. `{role}` is `founder` for the Intent and the Candidate, and otherwise `invitation`, `coordination` or `publisher` for the key that signs.

| Kind | Message | Sender | Signed by | Lane |
| --- | --- | --- | --- | --- |
| 0 | Intent | Founder | Founder's coordination key | setup |
| 1 | Claim | Every seat | The seat's invitation key (not seat 0), coordination key and publisher key | setup |
| 2 | Offer | Every seat | Coordination key | setup |
| 3 | Candidate | Founder | Founder's coordination key, over the configuration, the offer ids and the root boxes | setup |
| 4 | Approval | Every seat | Coordination key | setup |
| 5 | Reject | Any seat | Invitation key or coordination key | control |
| 6 | Receipt | Every seat | Invitation key or coordination key | control |
| 7 | Agreement | Assembled locally | Contains the signed messages above | never sent |
| 8 | Frost | Every seat, FROST only | Coordination key | actions 0, 2, 4, 6 setup; 1, 3, 5, 7 control |
| 9 | FrostAgreement | Assembled locally | Contains the signed messages above | never sent |

A message that arrives on the wrong lane is refused. Offer, Approval and Frost messages name the sender's claim id and are verified under the coordination key in that Claim. The Candidate is verified under the founder key in the intent.

### 7.3 Flow for script multisig and MuSig2

1. The founder generates the formation secret, the table root and the invitation secrets, signs the intent, and stores all of it before any invitation leaves the device.
2. Every seat, the founder included, publishes a Claim and then an Offer. The Claim binds the seat to a coordination key and a publisher key and proves possession of each, and of the invitation secret for seats from 1. The Offer carries the seat's account xpub with fingerprint and origin path, the origin patterns it accepts from other seats, its limits and its own minimums, the recipient script types it accepts and those it requires, and its behavior list. An Offer is frozen: repeating the step must reproduce the same Claim and Offer.
3. When every seat's Offer is present, each seat runs the same deterministic selection. An Offer with a different behavior list, or with no policy option, is incompatible as soon as it arrives, so a Reject can come before the full set. It projects the Bitcoin policy from the keys, checks every seat's origin patterns against every other seat's origin, intersects the accepted recipient types and requires every type that the intent or an Offer requires to be in that intersection, takes the component-wise minimum of the limits and the maximum of the minimums and requires the limits to be at least the minimums, and checks that the descriptors fit and that a PSBT with the required minimum number of inputs and outputs, signed by every seat's key, fits. A seat that finds a conclusive incompatibility publishes a Reject.
4. The founder publishes the Candidate: the selected configuration, the offer ids in seat order and one root box per seat, the founder's own included. A root box is the 32-byte table root as a NIP-44 v2 payload in binary, not base64. Sending the Candidate is not the founder's approval.
5. Each seat checks that the Candidate equals its own selection result and that its own key sits at its own seat. It also derives the first two receive and the first two change addresses of the wallet it would register, and requires them to match its selection result. It opens its root box and checks the table root against the intent's commitment. An undecided seat that finds a failure publishes a Reject.
6. The user approves the exact configuration id and the seat signs an Approval.
7. A seat that holds the Candidate and a matching Claim and Approval from every seat assembles the Agreement locally and verifies it. The Agreement is never sent.
8. Formation ends at a seat when its retained messages reduce to exactly one certificate and its own journaled decision approves that certificate. From then the seat reads only Receipts, and an Offer the Candidate names if it lacks one.

```mermaid
sequenceDiagram
    participant F as Founder seat 0
    participant R as Formation relays
    participant M as Member seat 1
    F-->>M: Invitation out of band
    F->>R: Intent, Claim, Offer
    M->>R: Claim, Offer
    R->>F: Claim and Offer of seat 1
    R->>M: Claim and Offer of seat 0
    Note over F,M: Each seat runs selection
    F->>R: Candidate with root boxes
    R->>M: Candidate
    F->>R: Approval
    M->>R: Approval
    R->>F: Approval of seat 1
    R->>M: Approval of seat 0
    Note over F,M: Each seat assembles the Agreement and sends Receipts
```

### 7.4 FROST

FROST does not use Offer, Candidate, Approval or Agreement. Every step is a `Frost` message with one of eight actions. Key generation is ChillDKG. There is no coordinator role: the coordinator steps of ChillDKG are deterministic public computations, and every seat runs them itself over the public messages of all seats.

| Action | Sent after | Content |
| --- | --- | --- |
| 0 HostOffer | The seat's own Claim | The seat's 33-byte host public key and a capability manifest. The manifest must equal the receiver's own byte for byte. |
| 1 SetupAccept | Every seat's Claim and HostOffer | The setup digest, a hash over the setup id, the manifest, all claim ids and all HostOffer ids. Every later action repeats it. |
| 2 Round1 | Every seat's SetupAccept | The seat's first ChillDKG message. |
| 3 Round2 | Every seat's Round1 | The seat's 64-byte certificate signature and the id of the coordinator message the seat recomputed. |
| 4 Recovery | Every seat's Round2, all naming the same coordinator message | The public recovery data. The seat's own private result must reproduce it. |
| 5 RecoveryAck | The seat's own check of the recovery data | A host-key signature acknowledging the recovery data. |
| 6 Candidate | Every seat's RecoveryAck. Founder only. | The configuration derived from the intent, the claims and the key generation output, with one root box per seat. |
| 7 FinalApproval | The Candidate, local admission and user approval | The setup digest, the recovery id, the configuration id and the candidate id. |

A seat stores each signed action, with its private continuation state where there is one, before releasing it. The wallet's signer returns its private round-two state as ciphertext, and that ciphertext is stored with the Round2 message. A seat that holds the complete set of actions assembles the FrostAgreement locally. FROST configurations have fixed limits and accept all five recipient types. After a conflict or a rejection, a seat that has already stored its Round2 still publishes Recovery and RecoveryAck, so that the recovery data is kept.

### 7.5 Decisions and rejection

Formation is unanimous regardless of the spending threshold. It needs every seat's Offer and every seat's Approval, or for FROST every seat's message at each step and every seat's FinalApproval.

Each seat makes one irreversible decision: it approves one configuration or it rejects the setup. The decision is written to the protected journal before the message can leave the device. A seat that has approved cannot reject, and the reverse. The journal refuses a different decision for the same setup and seat.

A Reject is valid under one of three authorities: the invitation key of the seat, for seats from 1 and with no claim named; the founder's coordination key, for seat 0 with no claim named; or the coordination key in the seat's Claim. The reason code is a diagnostic and does not affect validity. The invitation role remains valid after the seat has claimed. Whoever holds a seat's invitation secret can therefore sign a valid Reject in that seat's name: the invited person, anyone who obtained a copy of the invitation, and the founder, who generated every invitation secret and keeps them in its formation store. All Rejects for a seat share one identity whatever the role or reason. A Receipt uses the same authority rules.

Each seat reduces the messages it retains to one outcome. Conflict takes precedence: two different statements fill one slot, for example two Claims for one seat or two Candidates; or one key appears in the Claims of two seats; or more than one certificate exists; or a Reject exists beside a certificate. Otherwise the outcome is Rejected if any authenticated Reject is retained, Formed if exactly one certificate exists, and Pending if none of these holds.

A seat in Conflict or Rejected refuses to enrol, propose or approve. There is one exception: a FROST seat that has no Claim yet still signs and queues its Claim after a rejection, and withholds every later step. A seat that has ended formation no longer reads Rejects, while a seat that retains a Reject before it holds the certificate stops. Both rules are local, so one seat can end formed while another stops.

### 7.6 Receipts and retransmission

Every seat retains every authenticated message it receives, not only its own, and re-publishes each one until every other seat has acknowledged it. Outer events on the formation stream prove nothing about the sender, so any invitation holder can carry any message. A Receipt lists up to eight message identities the sender holds durably. It acknowledges storage and is never consent. A message identity excludes signatures, so a re-signed copy is the same message. The identity of a script multisig or MuSig2 Candidate also excludes its root box ciphertext. The identity of a FROST Candidate includes its root boxes, so a FROST Candidate that is encrypted again is a second statement and produces a conflict. A seat keeps at most one Intent and one Reject per slot, and at most two of any other message, which is enough to hold a conflicting pair.

A message that every other seat has acknowledged is not sent again unless the user asks for a retry. An unacknowledged message is re-sent after 30, 120, 600 and 3,600 seconds, and then every 6 hours. Each seat also publishes its own Receipt again every 6 hours. Publication is rate-limited. Automatic delivery runs under a service lease counted from the latest of the start, the seat's decision, the first terminal outcome and an explicit retry. For FROST only Conflict and Rejected count as that terminal outcome. Delivery also continues past the lease while the hosting application holds the table in the foreground. After a seat forms, its formation participant keeps running beside the wallet to serve seats that have not finished.

### 7.7 What the agreement commits to

Every Approval signs the setup id, the seat, the seat's claim id and the configuration id. The configuration id is `H("Configuration", [setup id, profile, [claim core, key binding] per seat, limits, recipient types, behaviors])`. A claim core is the setup id, seat, coordination key and publisher key. A key binding is an HD account (xpub, fingerprint, origin) or, for FROST, the seat's host key, the group key and the seat's public share. Through the setup id the configuration id also commits to every field of the intent, including both relay lists and the table-root commitment.

An Agreement contains the intent, the configuration, every seat's Claim and Approval, and the Candidate with its root boxes. Verification checks the founder's signatures, that each Claim equals the configuration's entry for its seat, and that each Approval names its seat, that claim and this configuration. A FrostAgreement contains the intent, the configuration, the claims and every Frost action in canonical order. Verification re-runs the public coordinator steps over the Round1 and Round2 messages and requires the published recovery data and configuration to be exactly what they produce.

### 7.8 Activation

A seat starts operating the wallet when it retains the certificate, has admitted the configuration locally, has approved it and, for FROST, has read its recovery data back. It then registers the wallet policy on the device, stores the configuration id as its proposal policy, installs the table root and the publisher roster from the configuration, switches to the wallet relay list and derives the table stream key. If the device already holds another wallet with the same scripts, registration fails, the seat records a conflict and does not activate. MuSig2 and FROST tables also enable Tally. Each seat switches on its own. There is no coordinated cut-over.

The FROST gate is a readback. The coordinator is handed the recovery archive it exported. It verifies the archive, checks the setup id and its own coordination key at its seat, recovers its share with its host key, opens its root box and compares the root with the stored one, and requires the bytes to equal the archive it retains. Until this succeeds the FROST wallet is not activated. The reference client performs the readback itself as soon as every seat has approved: it exports the archive and hands the same bytes straight back. The readback therefore shows that the stored recovery data restores this seat's share. It does not show that the person has saved a copy.

## 8. Spending

### 8.1 Proposal and origin stamp

A proposal is one unsigned Bitcoin transaction. Its identity is the unsigned txid. A change to the transaction is a different proposal. A proposal also has a header (a memo, a proposer seat and an optional replaced txid) and an origin stamp of 166 bytes.

| Bytes | Content |
| --- | --- |
| 0 | Version, 2 |
| 1..33 | Table context commitment |
| 33..37 | Epoch, u32 big-endian |
| 37..69 | Unsigned txid |
| 69 | Signer seat |
| 70..102 | Payment identity |
| 102..166 | BIP-340 signature by the signer seat's coordination key |

`tagged(tag, x)` is `SHA256(SHA256(tag) ‖ SHA256(tag) ‖ x)`. The signature is over `tagged("MDK/RoundtableProposalOrigin/v2", bytes 0..102)`. The payment identity is `tagged("MDK/RoundtablePaymentIdentity/v2", configuration id ‖ txid)`. The table context commitment is `tagged("MDK/RoundtableInvitationContext/v1", context)`, where the context is a fixed record built from the intent: setup id, wallet id, network, member count, threshold, creation time, table-root commitment, founder key, a hash of each relay list and a hash of the table name. Its exact 238-byte encoding is in `crates/roundtable/src/table/invitation.rs`. A txid in the stamp, the decline and the payment identity is the 32 hash bytes in internal order, not the reversed hex that block explorers show.

The stamp therefore signs the table, the configuration, the txid and the signer's seat. It does not cover the memo, the header's proposer seat or the replaced txid, and it has no timestamp or expiry. Any roster member can sign a stamp for any txid. A stamp shows that a member vouched for this transaction under this table and configuration. It does not show who proposed first. A wallet creates a proposal it does not yet hold only from a message whose stamp verifies against the roster for this txid and configuration. A `PsbtWithTerms` copy of a proposal it already holds needs no valid stamp, and its valid signatures still count. A MuSig2 or FROST manifest is rejected without a valid stamp, even for a proposal the wallet already holds.

### 8.2 Header

For script multisig the memo and proposer seat are fields of the `PsbtWithTerms` payload. The origin stamp does not cover them, and the receiver does not compare the payload's proposer seat with the stamp's signer seat or with the seat of the seal author. A wallet takes the header from the first copy it accepts and never changes it. A later copy with a different header has its header ignored. The seal author of the first copy must be on the roster, and the wallet stores that seat separately. The memo and proposer seat a wallet shows are therefore a claim by whichever member's copy it accepted first.

For MuSig2 and FROST the header comes from the proposer's manifest. The manifest's proposer seat must equal the seat of the coordination key that sealed its fragments. A wallet that first learns of a key-path payment from a finished transaction records the forwarding member's seat as the proposer.

### 8.3 Lifecycle

A proposal has no expiry. Stamps and declines that arrive before their transaction are staged within bounds and verified again when the transaction arrives.

- Decline. A member may decline a proposal it has not signed, while no quorum, broadcast or own signing intent is recorded. A decline is a 135-byte signed statement, laid out in the table below. It is permanent, one per seat, and verified against the roster whichever member forwards it. It travels in a `ProposalLifecycle` payload together with the origin stamp, if the sender holds one, and every other decline the sender holds.
- Closure. A proposal closes when declines from members − threshold + 1 distinct seats are held, because the threshold can no longer be reached. In an n-of-n table one decline closes a proposal. This is the only closure rule. A closed proposal permits no signing. Decline proofs can still be re-published.
- Pause. A confirmed spend of one of the proposal's inputs by another transaction pauses dispatch. Resuming is an explicit reviewed action. A competing mempool transaction pauses nothing.
- Settlement. A proposal settles when a fresh chain observation shows this transaction, or any transaction spending one of its inputs, at the settlement depth. It leaves live state and becomes a history record. Later messages about it are dropped once their seal has been verified, before any stamp, decline or Bitcoin signature is checked. No later chain answer, a reorganization included, reopens it.

The decline statement:

| Bytes | Content |
| --- | --- |
| 0 | Version, 1 |
| 1..33 | Table context commitment |
| 33..37 | Epoch, u32 big-endian |
| 37..69 | Unsigned txid |
| 69 | Declining seat |
| 70 | The byte `0x01` |
| 71..135 | BIP-340 signature by that seat's coordination key over `tagged("MDK/RoundtableProposalDeclined/v1", bytes 0..71)` |

### 8.4 Overlapping proposals

Proposals that spend the same inputs are not blocked. Each approval authorizes one exact txid and grants nothing to another transaction. When a wallet prepares a review it computes an overlap fingerprint over the competing proposals that name the same inputs, and over whether this wallet has signed or intends to sign each one. The competing proposals are those still open, together with any that this wallet has signed or authorized or that reached the threshold. Approval must echo the current fingerprint. A new competitor therefore invalidates a pending review until the user acknowledges it.

### 8.5 Checks before approving

A wallet approves only from a review it derived itself. At approval it performs these checks.

1. It derives the review again from the stored proposal and its own wallet data. The result must match what the user saw: wallet id, configuration, txid, input set, transaction facts, origin stamp identity and overlap fingerprint.
2. Previous outputs come from the wallet's own view, never from the PSBT a peer sent. A proposal with an input the wallet cannot resolve is not rejected. It is retried after the wallet syncs.
3. Outputs are classified locally and the fee is computed from the wallet's own input values. Every output that is not the wallet's own internal-keychain change must be a recipient script type the configuration allows. Input count, output count and PSBT size must be within the configuration's limits.
4. The proposal's state must permit signing: not declined here, not closed, not discarded, not stopped. If it is paused, the review must carry the current pause generation.
5. The chain observation must be marked fresh by the wallet that supplies it. The reference client requires the chain read to be at most 3 seconds old when it completes, and then treats the result as fresh for up to 30 seconds. The transaction must be unconfirmed, no input may have an observed spender, and the chain backend must report every input as spendable.

### 8.6 Durable write before action

The code names its durable-write orderings in `crates/roundtable/src/store/orderings.rs`. Four of them, F1 to F4, apply to spending. In each, the protected journal is written before the database. [Architecture](architecture.md) describes the stores and all five orderings. Formation follows the same rule: a seat's decision and each FROST action are stored before release.

- F1, before the signer runs: the exact authorization (txid, inputs, baseline commitment, review commitment, origin stamp identity) is appended to the journal.
- F2, after signing: the signed state is appended to the journal, then the verified transaction, the outbox row holding the exact event bytes and the retained seal commit together. Only then can the event reach a relay.
- F3, per inbound batch: merged proposals, retained seals, lifecycle records, the seen set and history coverage commit in one transaction.
- F4, before a broadcast: the attempt is recorded first, so an unanswered broadcast reads as possibly sent. The journal record is written for the first attempt only, and a retry updates the database.

### 8.7 Script multisig flow

1. The proposer's wallet admits the PSBT against its own inputs, signs the origin stamp and stores the proposal privately. Nothing is published and no Bitcoin signature exists yet.
2. The proposer approves. After the checks and F1, the signer produces one ECDSA signature per input under BIP-143 `SIGHASH_ALL`. The coordinator verifies each against the expected key and sighash, performs F2, and publishes a `PsbtWithTerms`: wallet id, txid, proposer seat, memo, an optional replaced txid, PSBT with partial signatures, origin stamp.
3. Each receiver requires the seal author to be on the roster and verifies the stamp. It rebuilds the transaction against its own inputs and verifies every signature against the script and amount it derives itself. Invalid signatures are dropped and counted. Only signatures are adopted from a peer's PSBT.
4. A member that approves adds its signatures to those it holds and publishes a `PsbtWithTerms` with all of them and the header and stamp it holds.
5. The transaction is complete when every input has the threshold number of signatures. A wallet that holds a complete transaction finalizes each input with the signatures of the first threshold keys, in ascending public-key order, that have signed. It then checks the txid, performs F4 and submits it through its chain backend. A retry waits for the retry spacing and a new chain observation.

```mermaid
sequenceDiagram
    participant A as Member A proposer
    participant R as Wallet relays
    participant B as Member B
    participant C as Chain backend
    Note over A: Admit PSBT and sign origin stamp
    A->>C: Check inputs unspent
    Note over A: Review, F1, sign, F2
    A->>R: PsbtWithTerms with signatures of A
    R->>B: PsbtWithTerms
    Note over B: Verify seal, stamp and signatures
    B->>C: Check inputs unspent
    Note over B: Review, F1, sign, F2
    B->>R: PsbtWithTerms with signatures of A and B
    R->>A: PsbtWithTerms
    Note over B: Threshold reached, F4
    B->>C: Broadcast transaction
    C->>A: Transaction observed, later settled
```

### 8.8 MuSig2 and FROST flow

Key-path profiles exchange `FixedSigning` payloads. A `PsbtWithTerms` carries only a finished transaction.

1. Ahead of any payment, members publish nonce offers on the table stream. These payloads carry a zero txid. MuSig2 and FROST tables use Tally for nonce supply and accounting.
2. The proposer reviews and consents locally, then fixes one signing session in a manifest. The manifest holds the proposal (proposer seat, PSBT, origin stamp, memo, optional replaced txid), the nonce offers it uses, and for each signer group and each input the nonce references of the other signers, the proposer's public nonce and the proposer's partial signature. Every group includes the proposer. The manifest is split into fragments, each sent as a `FixedSigning` payload that carries the payment's txid and is sealed by the proposer.
3. A receiver reassembles the manifest and holds the transaction against its own wallet view. It verifies the nonce offers, the proposer's partial signatures and the origin stamp. This is how other members first learn of a key-path payment. Checking a manifest is not consent.
4. Each co-signer that approves publishes one approval: its partial signatures for that manifest, in a `FixedSigning` payload with the payment's txid.
5. A wallet that holds the needed partial signatures aggregates them and publishes the finished transaction as a `PsbtWithTerms` with an empty memo. A receiver accepts a `PsbtWithTerms` on a key-path table only if every input carries a key-path signature in the PSBT field `tap_key_sig`, and verifies each one against the output key of its own resolved previous output.

One transaction can have more than one manifest. A member that has approved the transaction publishes a manifest of its own, with no further action by its owner, when none of the sessions it holds can finish. Such a manifest has an empty memo unless the payment was composed on that wallet. A wallet takes the proposal's header from whichever manifest it admits first.

A wallet that holds the finished transaction can broadcast it through its chain backend. Nonce windows, checkpoints and the steps a co-signer completes before it signs are described in [Tally](tally.md).

### 8.9 Received data is never approval

Nothing a wallet receives counts as its own approval. An approval exists only as the local record the approve path writes before signing, from a review the wallet derived itself. Receiving a proposal, a signature, a manifest or a finished transaction can advance a proposal, but it never writes that record. It calls the signer in one case only: once a wallet has approved a key-path transaction, it signs a later manifest for that same transaction without asking again, provided the manifest matches the review and the transaction that were approved. A restored or copied wallet can find signatures by its own key in relay history. It records them as recovered evidence: the record shows that the key signed in the past, is marked as recovered, and is not treated as a local review or approval.

## 9. Recovery

Restoring a seat takes two things: recovery words and a table recovery file. The reference client does not ask for either during setup. Backing up is voluntary, and both are available from the wallet's Members page: the words can be shown and the file saved at any time. The recovery words are a reference-client rule, not a protocol format, because the protocol crates take the coordination key as an input. The reference client keeps 12 English BIP-39 words per table. From them it derives the Bitcoin account key at `m/48'/1'/0'/2'`, with coin type `1'` on every network. The coordination key is not a BIP-32 child: the client signs a fixed message with the key at `m/48'/1'/0'/3'` and derives the coordination key from that signature with HMAC-SHA256. For FROST it also derives the ChillDKG host key.

| Profile | Magic | Layout | Content | Encrypted |
| --- | --- | --- | --- | --- |
| Script multisig, MuSig2 | `RTBLRCV1` | magic, then a NIP-44 v2 payload as raw bytes, not base64 | The Agreement | Yes, under a key the reference client derives from the recovery words. The Agreement itself is public data. |
| FROST | `RTBLF445` | magic, one version byte, then the archive | The FrostAgreement | No. It is authenticated by its signatures and the key generation transcript. |

Restoring a script multisig or MuSig2 seat requires all of the following. The file decrypts with the key from the words. The archive verifies as an Agreement for the expected chain. The reference client takes the expected chain from the archive and compares the user's chosen network in a separate step. The coordination key from the words equals a seat's coordination key, which identifies the seat. The publisher key derived from that coordination key equals the one in the seat's Claim. The account key from the words equals the seat's key binding. The seat's own Approval is in the archive. The seat's root box opens to a root that matches the intent's commitment.

Restoring a FROST seat requires the archive to verify, the coordination key and the host key from the words to belong to the same seat, the share to be recomputed from the host key and the public recovery data, and the seat's root box to open. The same public file restores any seat, each with its own words.

The reference client restores only into a location with no existing stores or journals. A restored seat holds no formation secret and no invitation secrets. It derives the table stream key from the recovered root and reads the table stream from the relays like any returning wallet. Its own earlier signatures reappear as recovered evidence (section 8.9). What the relays no longer hold is not recovered; see [preview limits](preview-limits.md).

## 10. Current values

Every value below is what the code uses today. The last column names the file that defines it.

### Events and encryption

| Item | Value | Defined in |
| --- | --- | --- |
| Outer event kind | 9389 | `crates/roundtable/src/addressing.rs` |
| Seal kind | 20013 | `crates/roundtable/src/envelope/build.rs` |
| Rumor kind | 78 | `crates/roundtable/src/envelope/build.rs` |
| NIP-42 answer kind | 22242 | `crates/roundtable/src/socket/auth.rs` |
| NIP-44 version | 2 | `crates/roundtable-core/src/crypto/nip44.rs` |
| NIP-44 plaintext | 1 to 65,535 bytes | `crates/roundtable-core/src/crypto/nip44.rs` |
| NIP-44 payload | 99 to 65,603 bytes | `crates/roundtable-core/src/crypto/nip44.rs` |
| Largest relay event | 65,536 bytes | `crates/roundtable-core/src/transport/limits.rs` |
| Frame size classes | 5,007, 10,383 and 21,135 bytes | `crates/roundtable/src/envelope/payload.rs`, `crates/roundtable/src/table/negotiation/carrier.rs` |
| Table frame version | 2 | `crates/roundtable/src/envelope/payload.rs` |
| Table frame body kinds | 8, 9 and 15 | `crates/roundtable/src/envelope/payload.rs` |
| Stream epoch | 0 | `crates/roundtable/src/crypto/stream.rs` |
| Backdate margin | 7,200 s | `crates/roundtable/src/table/member.rs`, `crates/roundtable/src/addressing.rs` |
| Future bound | 1,800 s | `crates/roundtable/src/addressing.rs` |
| Sender backdate for script multisig messages, declines, repairs and re-wraps | 60 s | `crates/roundtable/src/table/member.rs`, `crates/roundtable/src/table/member/maintenance.rs` |

### Relays and delivery

| Item | Value | Defined in |
| --- | --- | --- |
| Relays per list | 1 to 8 | `crates/roundtable-core/src/negotiation/types.rs`, `crates/roundtable/src/addressing.rs` |
| Relay URL length | 1 to 256 bytes | `crates/roundtable-core/src/negotiation/types.rs`, `crates/roundtable/src/addressing.rs` |
| Publishers in one author set | at most 20 | `crates/roundtable-core/src/negotiation/types.rs`, `crates/roundtable/src/addressing.rs` |
| Publish attempt timeout | 30 s | `crates/roundtable/src/socket/outbox.rs` |
| Publish retry backoff | 4 s, doubling to at most 300 s | `crates/roundtable/src/socket/outbox.rs` |
| Events opened per turn | 64 | `crates/roundtable/src/table/pump.rs` |
| Events opened per turn from one publisher | 16 | `crates/roundtable/src/table/pump.rs` |
| History page | 32 events | `crates/roundtable/src/socket/incremental_recovery.rs`, `crates/roundtable/src/socket/recovery_state.rs` |
| Largest history page | 256 events | `crates/roundtable/src/socket/incremental_recovery.rs`, `crates/roundtable/src/socket/recovery_state.rs` |
| Head query interval | 60 s, or 180 s when quiet | `crates/roundtable/src/socket/incremental_recovery.rs`, `crates/roundtable/src/socket/recovery_state.rs` |
| Overlap audit interval | 900 s | `crates/roundtable/src/socket/recovery_state.rs` |
| Deep audit interval | 6 h | `crates/roundtable/src/socket/recovery_state.rs` |
| Maintenance re-wrap, first | 60 to 120 s after retention | `crates/roundtable/src/table/republication.rs` |
| Maintenance re-wrap, recurring | 6 h plus up to 2,160 s | `crates/roundtable/src/table/republication.rs` |
| Maintenance re-wrap, retry lifetime | 15 min | `crates/roundtable/src/table/republication.rs` |
| Maintenance re-wrap, pending at once | 8 | `crates/roundtable/src/table/republication.rs` |
| Maintenance re-wrap, byte budget | 1 MiB per hour | `crates/roundtable/src/table/republication.rs` |

### Formation

| Item | Value | Defined in |
| --- | --- | --- |
| Members | 2 to 20 | `crates/roundtable-core/src/negotiation/types.rs` |
| Threshold | 1 to members | `crates/roundtable-core/src/negotiation/types.rs` |
| FROST quorums | 2-of-2, 2-of-3 and 3-of-5 | `crates/roundtable-core/src/negotiation/frost.rs` |
| FROST seats | at most 5 | `crates/roundtable-core/src/negotiation/frost.rs` |
| FROST networks | codes 2 and 3 | `crates/roundtable-core/src/negotiation/frost.rs` |
| Invitation | at most 8,448 bytes | `crates/roundtable/src/table/negotiation/messages.rs` |
| Configuration | at most 12,288 bytes | `crates/roundtable-core/src/negotiation/types.rs` |
| Table name | 1 to 64 bytes | `crates/roundtable/src/table/negotiation/messages.rs`, `crates/roundtable-core/src/negotiation/types.rs` |
| CBOR nesting depth | at most 12 | `crates/roundtable-core/src/negotiation/codec.rs` |
| CBOR items in one message | at most 4,096 | `crates/roundtable-core/src/negotiation/codec.rs` |
| Limit ceiling, inputs | 512 | `crates/roundtable-core/src/negotiation/types.rs` |
| Limit ceiling, outputs | 512 | `crates/roundtable-core/src/negotiation/types.rs` |
| Limit ceiling, PSBT | 16,384 bytes | `crates/roundtable-core/src/negotiation/types.rs` |
| Limit ceiling, descriptor | 8,192 bytes | `crates/roundtable-core/src/negotiation/types.rs` |
| FROST fixed limit, inputs | 32 | `crates/roundtable-core/src/negotiation/frost.rs` |
| FROST fixed limit, outputs | 32 | `crates/roundtable-core/src/negotiation/frost.rs` |
| FROST fixed limit, PSBT | 16,384 bytes | `crates/roundtable-core/src/negotiation/frost.rs` |
| Recipient type codes | 0 P2PKH, 1 P2SH, 2 P2WPKH, 3 P2WSH, 4 P2TR | `crates/roundtable-core/src/negotiation/selection.rs` |
| Root box | 99 to 1,024 bytes | `crates/roundtable-core/src/negotiation/messages.rs` |
| Re-send delays for an unacknowledged message | 30, 120, 600 and 3,600 s, then every 21,600 s | `crates/roundtable/src/table/negotiation/session.rs` |
| Receipt cycle | 6 h | `crates/roundtable/src/table/negotiation/session.rs` |
| Service lease | 7 days | `crates/roundtable/src/table/negotiation/session.rs` |
| Publication rate | 60 relay publications and 1 MiB per 60 s | `crates/roundtable/src/table/negotiation/session.rs` |
| Retained evidence | at most 4 MiB | `crates/roundtable/src/table/negotiation/session.rs` |

The largest size of each formation message, from `crates/roundtable-core/src/negotiation/messages.rs`:

| Kind | Message | Largest size |
| --- | --- | --- |
| 0 | Intent | 8,192 bytes |
| 1 | Claim | 512 bytes |
| 2 | Offer | 4,096 bytes |
| 3 | Candidate | 16,384 bytes |
| 4 | Approval | 256 bytes |
| 5 | Reject | 512 bytes |
| 6 | Receipt | 1,024 bytes |
| 7 | Agreement | 65,536 bytes |
| 8 | Frost | 8,192 bytes |
| 9 | FrostAgreement | 65,526 bytes |

### Spending

| Item | Value | Defined in |
| --- | --- | --- |
| Memo | at most 256 bytes | `crates/roundtable-core/src/limits.rs` |
| Origin stamp | 166 bytes | `crates/roundtable/src/table/proposal_lifecycle.rs` |
| Decline | 135 bytes | `crates/roundtable/src/table/proposal_lifecycle.rs` |
| Declines in one payload | at most 20 | `crates/roundtable/src/table/proposal_lifecycle.rs` |
| Key path, manifest | at most 256 KiB | `crates/roundtable-core/src/motion/sign_protocol.rs` |
| Key path, fragment | 16 KiB | `crates/roundtable-core/src/motion/sign_protocol.rs` |
| Key path, fragments in a manifest | at most 16 | `crates/roundtable-core/src/motion/sign_protocol.rs` |
| Key path, approval | at most 8,192 bytes | `crates/roundtable-core/src/motion/sign_protocol.rs` |
| Key path, PSBT | at most 16,384 bytes | `crates/roundtable-core/src/motion/sign_protocol.rs` |
| Key path, inputs | 1 to 32 | `crates/roundtable-core/src/motion/sign_protocol.rs` |
| Key path, outputs | 1 to 32 | `crates/roundtable-core/src/motion/sign_protocol.rs` |
| Key path, signer groups | at most 6 | `crates/roundtable-core/src/motion/sign_protocol.rs` |
| Own open proposals | 32 | `crates/roundtable/src/table/member/spending.rs`, `crates/roundtable/src/store/orderings.rs` |
| Unapproved proposals per peer | 32 | `crates/roundtable/src/table/member/spending.rs`, `crates/roundtable/src/store/orderings.rs` |
| Staged early records | at most 256 | `crates/roundtable/src/store/proposals.rs` |
| Staged early records, total size | 1 MiB | `crates/roundtable/src/store/proposals.rs` |
| Staged early records per signer | 32 | `crates/roundtable/src/store/proposals.rs` |
| Staged early records, lifetime | 60 days | `crates/roundtable/src/store/proposals.rs` |
| Chain evidence maximum age when the read completes | 3 s | `crates/roundtable-core/src/runtime/payment_chain.rs` |
| Reference client: how long a chain view counts as fresh | 30 s | `web/engine/src/wallet/session.rs` |
| Settlement depth | 6 confirmations | `crates/roundtable/src/store/latch.rs` |
| Broadcast retry spacing | 30 s | `crates/roundtable/src/table/member/spending.rs` |

### Recovery files

| Item | Value | Defined in |
| --- | --- | --- |
| FROST recovery file version | 1 | `crates/roundtable-core/src/app/files.rs` |
| FROST recovery file | at most 65,535 bytes | `crates/roundtable-core/src/app/files.rs` |
| Recovery file as an attachment | at most 128 KiB | `crates/roundtable-core/src/app/files.rs` |

## 11. Test vectors

| Path | Content | Checked by |
| --- | --- | --- |
| `crates/roundtable-core/tests/fixtures/negotiation/cbor_vectors.json` | Valid and invalid canonical CBOR encodings, with the depth and item-count convention | `crates/roundtable-core/src/negotiation/tests.rs`, `crates/roundtable/src/table/negotiation/tests.rs` |
| `crates/roundtable-core/tests/fixtures/negotiation/message_vectors.json` | One 2-seat script multisig example: formation messages of kinds 0 to 7, rejections in both roles, variants with the same identity and a different signature or root box, and the test secrets | The same two test files: exact re-encoding, signatures, message identities, both commitments, tamper cases |
| `crates/roundtable-core/tests/fixtures/negotiation/frost-2of2.hex`, `frost-2of3.hex`, `frost-3of5.hex` | One complete FrostAgreement per supported quorum | `crates/roundtable-core/src/negotiation/tests.rs`: byte-exact re-encoding, policy projection, a flipped signature in each action, dropped or reordered records |
| `crates/roundtable/tests/fixtures/nip44/` | The official NIP-44 vectors, and a second NIP-44 implementation kept only for tests with one captured event, described in its `README.md` | `crates/roundtable-core/src/app/recovery/tests.rs` reads the official vectors. No test in this repository reads the second implementation or the captured event. |

The message vectors state their own limits. They are evidence of canonical encoding and signature authority only. The example messages include contradictory decisions on purpose and are not one run of the state machine. The file lists what it does not check: descriptor and address derivation, complete policy selection, root box encryption, signer admission, and delivery and decision lifecycle. `tests/fixtures/relay` and `tests/fixtures/chain` are helper crates for the `roundtable` crate's tests, not vectors.
