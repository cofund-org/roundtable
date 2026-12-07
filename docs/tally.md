# Tally

Tally is the mechanism that lets a member of a MuSig2 or FROST table sign in a single visit. Each member publishes batches of public nonces in advance, and the member who starts a signing session picks from them, so no two members need to be online together. To keep a pre-published nonce from being used twice, each member keeps a signed, cumulative checkpoint on the table's relays that records which of its nonce positions are no longer available. Before any private signing call that uses pre-published nonces, the member must publish a new checkpoint naming the exact positions it is about to use and confirm that every relay holds it.

The MuSig2 Tally and FROST Tally wallet profiles use Tally. The P2WSH HD profile does not. Tally is a research preview: formats, limits and timings may change, and its safety argument depends on assumptions about relays that the client cannot check. See [preview limits](preview-limits.md).

[The protocol](protocol.md) introduces tables, seats, proposals and approvals, and [architecture](architecture.md) maps the crates. This document covers Tally only and describes what the code does today. The public types are in `crates/roundtable-core/src/motion/`, the journal rules in `crates/roundtable-core/src/store/`, and the relay exchange, supply and signing gate in `crates/roundtable/src/table/`.

## The problem

A MuSig2 ([BIP-327](https://github.com/bitcoin/bips/blob/master/bip-0327.mediawiki)) or FROST ([RFC 9591](https://www.rfc-editor.org/rfc/rfc9591)) partial signature combines the signer's long-term secret with a secret nonce chosen for that one signature. If the same secret nonce is used for two signatures with different challenges, the two partial signatures reveal the signer's secret key or share to anyone who sees both. BIP-327 forbids a second signing call with the same secret nonce for this reason. A nonce may be wasted. It must never be reused.

Both schemes allow the public half of a nonce to be produced before the message is known. Tally depends on that: public nonces are published ahead of time and matched to a transaction later. The secret half is not stored. The client derives it again each time it is needed. A seed comes from the member's coordination key (the code calls it the seal key), a random per-table secret kept encrypted in the local store, the window's header and the position. The signing backend combines that seed with the member's signing secret, which is its MuSig2 account key or its FROST share. The same inputs always give the same nonce, so the cryptography does not stop a second use. Only recorded state does.

The hard case is a wallet restored from an older copy of its local store. The copy is authentic and internally consistent. It holds everything needed to derive a nonce, together with a journal that says the nonce is unused. Encryption and signatures show where a copy came from, not that it is current. Some record of use has to live outside the store that was rolled back.

Script multisig does not have this problem. A P2WSH approval is an independent ECDSA signature that the wallet's own signer produces for its own key. No nonce is published in advance and no other member's signature depends on it, so Tally is not enabled for that profile.

## Design overview

Tally has three parts.

1. Nonces are published in windows. A nonce window is a batch of public nonce pairs that one member, the owner, publishes for exactly one other member as future proposer. The owner signs it. A window is tied to the block at which it was created and expires a fixed number of blocks later.
2. Each member keeps one cumulative checkpoint on the relays. It lists the member's active windows and, for each, a bitmask of positions that are unavailable. Every new checkpoint carries all earlier unavailable bits forward, and a window leaves the list only by being retired for good. A reader needs the newest checkpoint, not the history.
3. A member burns before it computes. Before a private signing call with pre-published nonces, the member reads its checkpoint from every relay, reconciles it with local state, publishes a successor that marks the exact positions it is about to use, and confirms that every relay accepted that event and returns it as the newest. Only then does it sign.

Marking a position unavailable is called a burn. A burn says the position can no longer be used. It does not say that a signature was made. A member that later starts from older local state begins with the same relay read, learns which positions are burned and which windows are gone, and records that locally before anything else.

Two terms recur below. A private signing call is the computation of one partial signature with a pre-published nonce. The marker is a second, local record of nonce use that the client keeps outside the table's own data. It is described under [the local nonce-use marker](tally.md#the-local-nonce-use-marker).

## Assumptions

The safety argument holds only under these assumptions.

- One writer per member. A member has one active signing installation. Inside a running client the code enforces one writer at a time: an exchange on the member's own checkpoint holds an exclusive lease from its first relay request until that attempt's private work ends, and supply maintenance does not run while a signing attempt is live. The browser client also lets only one tab hold the wallet at a time. Nothing stops a second copy of the wallet on another browser profile or computer.
- Relay retention and retrieval. For every position that can still be presented for signing, at least one relay in the policy keeps the checkpoint that burned it, or a later one, and returns the member's newest checkpoint when asked. The Tally Sticks paper (see the safety argument) calls this Assumption R. The client cannot verify it. What the client does enforce is that every relay in the policy takes part: each must answer the recovery read, accept the published checkpoint and return that exact event on readback. There is no quorum and no timeout shrinks the set, so a relay that satisfies the assumption is always among those consulted.
- A fresh, verified chain view. Expiry is measured in block heights, so the client needs a current view from the wallet's chain backend: the tip, the block hash at each relevant creation height, and a genesis block that matches the table's network. The tip is read before and after the headers and must not change. A view is trusted only for a short maximum age, counted from the start of its acquisition.
- Correct client code, fresh randomness and the usual cryptographic assumptions.

These cases are outside the model.

- Independent concurrent copies of a wallet. Two copies can each read the same unused state, publish their own successor and sign. Relays offer no compare-and-swap. A client that later sees two different checkpoints with the same sequence number records a conflict and stops, but that is detection after the fact.
- A whole-browser-profile restore. The browser client's local nonce-use marker lives in the same browser profile as the wallet. Restoring the whole profile to an older snapshot rolls the marker back with everything else, and the local checks pass. Protection then rests on the relay checkpoints alone, that is on the retention assumption. [Preview limits](preview-limits.md) states the same limit.
- Loss or rollback of the newer checkpoints on every relay. A client whose own journal is intact refuses to sign when no relay returns a checkpoint at or beyond the one it last confirmed. If the local state is rolled back as well, that check has nothing to compare against.

## Data

Integers are big-endian. Every decoder re-encodes its result and compares, so each object has one encoding. Identifiers are tagged SHA-256 hashes in the [BIP-340](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki) style. Sizes, counts and version numbers are listed under Current values.

Each member has three keys, defined in [the protocol](protocol.md#section-5): a signing key, which that document calls the Bitcoin key (its MuSig2 account key or FROST share), a coordination key that signs its messages, and a publisher key that signs the Nostr events it posts.

### Policy

The policy is the fixed Tally namespace of one table. Each member computes it from the formed table when formation ends and pins it in its local journal. There is no switch back. It contains a network identity (a hash of the network, genesis block and signet challenge), the wallet id, the configuration id, a table history id, the table's relay URLs in sorted order, the roster (the coordination key and publisher key of every seat, in seat order), read limits for one relay exchange, the exchange timeout, and three block counts: the lifetime of a window, the naming margin (how long before its expiry a window stops being named in new manifests) and the refill margin (how long before its expiry a replacement is created). The two margins must be equal, and shorter than the lifetime. The hash of its encoding is the policy id. Every header and checkpoint carries the policy id, so a window or checkpoint made under one relay list and timing is not valid under another. Nobody signs the policy itself. See `crates/roundtable-core/src/motion/tally_policy.rs`.

### Window, header and offer

A header is the fixed-size public description of one window. It names the scheme, the owner's seat, the proposer's seat and the number of pairs. It carries the network, wallet, configuration, table history and policy ids, the owner's coordination key and publisher key, a commitment to the owner's nonce domain, a random salt, a generation number, an anchor set to the creation time, the creation height and block hash, and the expiry height. The hash of the header is the window's identity. A plan refers to a window by the first 16 bytes of that hash. A manifest embeds the whole offers and refers to a nonce by offer index and pair index.

An offer is a header followed, for each position, by a public nonce pair and a resource tag, and then a BIP-340 signature by the owner's coordination key over the whole. Pairs must be distinct within an offer, and so must tags. Decoding an offer verifies the signature. The tag is derived from the same secrets as the nonce. Before signing, the owner recomputes each pair and tag from its own secrets and requires them to equal the offer's, so a valid signature over a relabeled window is not enough. See `crates/roundtable-core/src/motion/tally_nonce.rs`.

A window is bound to one proposer. The header names the proposer's seat, which must differ from the owner's. A receiver accepts an offer only under the owner and proposer seats its header names, and a manifest is rejected if any offer in it names a different proposer or scheme. A window is also bound to its creation block. The creation height and hash are the chain tip the owner saw when it made the window, and the expiry height must equal the creation height plus the policy lifetime. The window can be used only while the tip is at or above the creation height and below the expiry height, and the block at the creation height on the observed chain is the recorded one.

### Checkpoint and delta

A checkpoint is one owner's cumulative availability record. It carries the network, wallet, configuration and policy ids, the owner's coordination key, a sequence number, a timestamp, the digest of the previous checkpoint, a runtime id, an attempt id and the list of active windows. Each window entry is the header id, the pair count and an `unavailable` bitmask. The first checkpoint has sequence 1 and no predecessor. Each successor has the next sequence number, the digest of its predecessor and a strictly later timestamp. The runtime id is random per running owner and the attempt id is random per exchange.

The checkpoint travels as an ordinary RoundTable event. Its body is sealed by the owner's coordination key inside the table's encrypted payload, and the outer Nostr event is signed by the owner's publisher key. The outer event carries one tag, `["c", slot]`. The slot is a hash of the policy id, the owner's publisher key, the wallet id and the configuration id, so it is the same for all of that owner's checkpoints. The checkpoint timestamp, the seal time and the event's `created_at` must be equal. A reader asks each relay for the newest event with that author and `#c` value, using `limit: 1` ([NIP-01](https://github.com/nostr-protocol/nips/blob/master/01.md)). Relays store checkpoints as regular events and do not need to understand them. See `crates/roundtable/src/envelope/tally.rs`.

A delta names the positions reserved for one signing attempt. It is a short list of header id and mask, together with two ids in the checkpoint: the context, which is the manifest id, and the plan, which is the co-signer's plan id. Every delta mask must be a subset of that window's `unavailable` mask. A checkpoint published for supply maintenance has an empty delta and zero context and plan. Unavailable bits inherited from earlier checkpoints are not attributed to the current plan. Only the delta is. See `crates/roundtable-core/src/motion/tally_checkpoint.rs`.

As an illustration, suppose Bob has one active window of 8 pairs for Alice as proposer, and positions 0 and 1 are already unavailable. Alice's manifest assigns Bob positions 2 and 3. Before Bob signs he publishes a successor checkpoint. The masks are written with position 0 on the right.

```text
before   sequence 7   window W1   pairs 8   unavailable 00000011
after    sequence 8   window W1   pairs 8   unavailable 00001111   delta W1 00001100
```

The delta names only the two positions this attempt reserves. The two bits inherited from sequence 7 stay set, and say nothing about which payment used them.

Two checkpoints of the same owner are compatible when equal sequence numbers mean identical content, the older has the earlier timestamp, adjacent sequence numbers are linked by the predecessor digest, and every window present in both keeps its count and never loses an unavailable bit. A gap in sequence numbers is accepted. For the member's own slot, the local journal keeps up to four checkpoints: prepared (about to be published), observed (seen on a relay), confirmed (published and read back from every relay) and conflict. An authenticated checkpoint that is incompatible with the known ones is stored as a conflict. A conflict is never cleared automatically. While it stands, the client refuses to publish checkpoints, create supply or bind private work for that owner. See `crates/roundtable-core/src/store/tally_checkpoints.rs`.

### Sessions, groups and components

A signing session is one attempt to sign one transaction. It is fixed by a manifest, the object in which the proposer names the nonces every co-signer must use.

A signer group is a set of members who can produce the signature together. A MuSig2 table has one group: every member. A FROST table has one possible group for each threshold-sized set that contains the proposer. A manifest names as many of those groups as the proposer finds free nonces for, so that more than one set of co-signers can finish.

A component is one partial signature: one group and one input. A co-signer who is in three of the groups a manifest names, for a payment with two inputs, has six components.

A plan is one co-signer's part of a manifest. Its claims are the windows and positions assigned to that co-signer, and the code calls the whole set the vector.

### Journal records

The local journal holds four main families of Tally records. It also records the pinned policy and a reference to the encrypted nonce-domain secret. Three names occur in two families each: `Confirmed`, `Retired` and `Cleaned`. Only the private-work records are written strictly in the order shown, with `Entering` and `Saved` repeating for each component.

| Family | Records | What it tracks |
| --- | --- | --- |
| Checkpoint | `Prepared`, `Observed`, `Confirmed`, `Conflict` | The member's own checkpoint slot. Other owners' checkpoints are kept in the inventory, not in the journal. |
| Nonce window | `AllocationInitialized`, `Opened`, `Claimed`, `Skipped`, `Retired`, `Cleaned` | Which positions of a window are used, burned or gone |
| Supply | `Generated`, `Activated`, `Retired`, `Cleaned`, `NoticeAccepted` | The lifecycle of a window the member publishes |
| Private work | `Bound`, `Confirmed`, `Entering`, `Saved` | One signing attempt, from reservation to saved partial signatures |

## The co-signer's order of operations

A co-signer is a member whose windows a manifest names. It signs for every signer group in the manifest that contains its seat. The steps below run after the co-signer has verified the manifest against its own view of the payment and recorded its approval of the proposal. If the journal already holds every partial signature for this exact plan, the approval is rebuilt from them and none of the steps run. The order is enforced by the journal, which rejects records out of order, and by in-memory tokens that each step consumes.

1. Open an exchange on the member's own slot with every relay in the policy. Supply work in progress is dropped. The exchange has a fresh attempt id and a deadline one exchange timeout away. Nothing is journaled.
2. Recover. Request the slot from every relay and authenticate what each returns. Journal: each returned checkpoint with a higher sequence number than the last one observed, as `Observed`, or as `Conflict` if it contradicts the known ones. The attempt continues only if every relay returned a checkpoint and at least one is at or beyond the sequence this client last confirmed.
3. Reconcile supply with the newest checkpoint now known. A local window that the checkpoint does not list is retired. Positions it marks unavailable that the journal does not know are burned locally. Journal: `Retired` and `Skipped` records.
4. Check the whole vector, that is every window and position the plan assigns to this member. Each window must be activated locally and not retired, identical to the stored offer, listed in the recovered checkpoint with the positions free, eligible on a fresh chain view, and reproducible from the member's own secrets. The marker and the journal are compared for each window, and the positions must be unused in both. Journal: any burn or retirement that the comparison produces.
5. Bind. Journal: `Bound`, holding the plan id, runtime id, attempt id, policy id, the windows with their masks, and the ordered list of components, one per group and input. From this record on, the attempt cannot be resumed or restarted by a later process.
6. Claim each window in turn. Advance the window's marker by compare-and-swap from the known used mask to the mask that includes the new positions, then journal `Claimed` with the mask, manifest id and plan id. Once the marker has moved, the journal record is owed even if the attempt is canceled.
7. Build the successor checkpoint: next sequence number, predecessor digest, later timestamp, every active window with its updated mask, and a delta naming exactly this attempt's positions. Journal: `Prepared`, with the exact signed event, before anything is sent.
8. Publish the event to every relay. Each relay must answer `OK` with acceptance for that event id.
9. Read back. Request the slot again from every relay. Each must return that exact event. Journal: the published event as `Observed` when the first relay returns it, then the checkpoint record `Confirmed`.
10. Journal the private-work record `Confirmed`, naming the checkpoint event. The journal accepts it only if that event is the confirmed and newest checkpoint, carries this runtime id, attempt id, manifest id, plan id and delta, and every local claim stands for exactly this manifest and plan.
11. For each component in order: journal `Entering` with its ordinal, derive the nonce and compare its public pair and tag with the offer, recheck under the final gate that the attempt is still live and the window still eligible on the chain view, run the signing call once and verify the result, then journal `Saved` with the partial signature.
12. When every component is saved, assemble the approval from the saved partial signatures without any nonce or signer call, save it, and send it as an ordinary table message.

Steps 1 to 10 are the private-entry barrier. No signing call with a pre-published nonce happens before step 11. The in-memory state of a component is marked stopped before its `Entering` record is written, so an uncertain write or a later revocation never makes that component retryable. After step 9 the attempt reads nothing more from a relay. The code is in `crates/roundtable/src/table/tally_exchange.rs`, `crates/roundtable/src/table/tally_reservation.rs` and `crates/roundtable/src/table/tally_signing.rs`. The order of the private-work records is in `crates/roundtable-core/src/store/tally_private.rs`, and the conditions for accepting each one are in `crates/roundtable/src/store/journal_tally_private.rs`.

```mermaid
sequenceDiagram
    participant C as Co-signer
    participant J as Journal and marker
    participant R as Every relay
    participant S as Wallet signer
    C->>R: Request own checkpoint slot
    R-->>C: Newest checkpoint
    C->>J: Observed heads and burns learned
    C->>J: Bound, the whole vector
    C->>J: Advance marker, then Claimed
    C->>J: Prepared, successor with delta
    C->>R: Publish checkpoint
    R-->>C: OK
    C->>R: Request slot again
    R-->>C: The same event
    C->>J: Confirmed
    loop Each group and input
        C->>J: Entering
        C->>S: Sign once
        C->>J: Saved
    end
```

## The proposer

The proposer of a session is the member who publishes its manifest. It need not be the member who created the proposal. It learns of other members' supply in two ways. Owners announce each activated window by sending the offer and a copy of their checkpoint as ordinary table messages, and the proposer keeps these in an inventory per owner: the newest authenticated checkpoint, a bounded set of offers, and any recorded conflict. Before proposing, it also reads each other member's checkpoint slot from every relay in the policy. That read uses the proposer's own publisher identity and cannot publish or sign. Both sources are advisory. The co-signer's own barrier is the final check.

A position is a candidate only if the cached offer, the proposer's local records and the fresh read all show it free. A window missing from the fresh read contributes nothing. Until one exchange timeout has passed since discovery began, the proposer waits for a current read of every other member, except a member whose read failed in the last 30 seconds. After that it selects from the reads it has, so an absent member cannot stall a FROST threshold.

Selection keeps only offers that can still be named: the tip plus the naming margin must be below the window's expiry height. It uses a bounded number of windows per owner. It then considers every subset of the possible signer groups and keeps those in which each co-signer has one free pair per input for each group it belongs to. It prefers more groups, then more distinct members, and assigns positions to groups and inputs in order. See `crates/roundtable/src/motion/nonce_selection.rs`.

The proposer's own nonces do not come from Tally supply. For each group and input it draws fresh randomness, binds the nonce to the message and to the co-signer nonces it selected, and signs immediately.

The manifest fixes the proposal, the full offers it draws on, and for each group and input the offer and position each co-signer must use, together with the proposer's public nonce and partial signature. No position may be referenced twice, and no public nonce pair may appear twice for a seat. Each co-signer's positions follow from the manifest. That list of window ids and masks is its claim. Before publication the proposer binds the manifest id in its local marker under the wallet, configuration, transaction id and proposer seat. The marker keeps one manifest id per key and refuses a different one.

## Supply over time

Each member maintains supply for every other member as proposer. The work runs in the background after each new block and on a short timer, and never while a signing attempt is live. It opens an exchange on the member's own slot, recovers and reconciles as a co-signer does, and then, if anything must change, publishes a checkpoint. A supply checkpoint drops retired windows, adds one new window, or brings the relays up to date with positions that are already used or retired locally. Unlike a signing exchange, a supply exchange accepts a relay that holds no checkpoint for this member yet. That is how a member's first checkpoint comes to be published. Such an exchange can create fresh windows and can never authorize existing ones. There is a target number of available pairs per proposer. The proposer with the largest shortfall is served first.

A new window is created in a fixed order. The client allocates it locally: it advances the marker's allocation counter by compare-and-swap, journals the window as `Opened`, and sets the window's marker to zero. It derives every pair and tag, signs the offer and journals `Generated`. It publishes a successor checkpoint that lists the new window with no unavailable bits and confirms it on every relay. Only then does it journal `Activated` and announce the offer. A window that was generated but never activated is retired, not resumed.

Existing windows are carried into a new checkpoint only if recovery was complete: every relay returned a checkpoint, and at least one was at or beyond the sequence the client last confirmed. Otherwise the client retires its existing windows and creates fresh ones.

Expiry is by block height. A window can be used while the tip is below its expiry height and its creation block is still on the observed chain. It can be named in a new manifest only while the tip plus the naming margin is below the expiry height. Refill is due when the remaining life is at most the refill margin, and a window that is due no longer counts towards the target. With ten-minute blocks a window can be named for about three days and used for about four. The number of active windows per owner and proposer is limited, and a refill is capped by that limit.

A window is retired when it has no free position, has expired or lost its creation block, is missing from the newest checkpoint, or was never activated. An expired or exhausted window that still backs unfinished work is kept until that work ends. Retirement is local first, and it finishes before the next checkpoint. The journal records the supply `Retired`, the window's marker is raised to a retired value, the journal records the nonce-window `Retired`, and the marker is removed. If the window still backs unfinished work, the marker is only raised, and the remaining steps wait for a later maintenance run. The next checkpoint omits the window, and omission is permanent. After that checkpoint is confirmed, the owner sends peers a notice, which is the checkpoint that first listed the window and the one that omits it, as ordinary table messages. A peer treats a window that an earlier checkpoint lists and a later one omits as retired.

If a relay refuses a supply checkpoint, the next attempt waits and the wait doubles up to a maximum. See `crates/roundtable/src/table/tally_supply.rs` and `crates/roundtable/src/table/member/tally.rs`.

## The authority rule

Public Tally data can only remove options. An offer, a checkpoint, a delta, an inventory, a readiness assessment or a journal record can make a position unavailable, retire a window or mark a session blocked. None of them can make a position usable, and none can stand in for a member's approval or signature. The checkpoint module states it in one line: "A burn is neither consent nor a signature."

The same rule governs how peers read a checkpoint. A delta is a reservation made before computing, so it shows intent to sign and nothing more. Inherited unavailable bits say nothing about which payment used them. A member counts as having signed in a session only when its partial signatures are held and verified. Evidence that is missing counts as unknown, never as available.

Permission to run a private signing call with a pre-published nonce exists only in the running process. It is a token for one component, created after the member's approval, the local claims and the all-relay confirmation, and consumed by one call. It cannot be cloned or serialized. It ends with the process, with the exchange deadline, or when the hosting application signals that the network or the device is going away. No journal record, saved confirmation or stored offer can recreate it.

## Failure behavior

- An interrupted attempt is forfeited. Once `Bound` is journaled, an attempt that ends for any reason cannot be resumed, and a later process refuses to start another for the same plan. Its claimed positions stay burned, and the session shows this member's contribution as unavailable. A nonce may be wasted this way. It is never reused.
- A component that was entered but not saved is lost. The `Entering` record is written before the signing call, so a crash between the two leaves a position that is never computed again.
- Saved work survives. A computed partial signature is kept until its `Saved` record is written, and that write needs neither the deadline nor the relays. When all of a plan's components are saved, the approval can be rebuilt from the journal.
- An attempt that ends before `Bound` reserves nothing and can be started again.
- Time limits apply. One exchange timeout covers the whole attempt, from the first relay request to the last signing call. Each signing call also needs a chain view within its maximum age. The client fetches a new view when the old one is about to expire. Before a component's `Entering` record, a stale view only delays the attempt. After `Entering`, a view that fails the final check costs that component and ends the attempt. A payment with many inputs or groups must fit all of its components inside that window.
- A relay that is unreachable or refuses stops the exchange, because every relay in the policy must take part in recovery, publication and readback. No private work happens. Supply maintenance retries later. For signing, the outcome depends on whether `Bound` was already written.
- When supply runs out, a member that wants to propose sees a readiness value in place of a manifest: `InsufficientSupply` when no group can be covered, `Checking` while reads are missing, `EvidenceUnavailable` when an owner's records conflict or reads failed. An existing session is assessed as `Blocked` when every group needs a member whose positions are known to be unavailable, and as `Unknown` when evidence is missing.
- A member that has approved the proposal, and for whom every session it holds is unusable or blocked, can start its own session as proposer, with a new manifest drawn from the windows published for it.

## Safety argument

The claim is narrow. Under the assumptions above, each pre-published nonce position enters a private signing call at most once, including after the member's local state has been restored to an older consistent copy. The argument comes from the paper "Tally Sticks: Cumulative Nonce Checkpoints on Public Relays" by Jarol Rodriguez (research draft, 2 October 2026). That paper is not part of this repository and predates the current code. This section summarizes its reasoning against the behavior described above.

The argument has two steps. First, a correct successor checkpoint never makes a burned position available again: a window that stays listed keeps its unavailable bits, a retired window is omitted for good, and a new window is new material with its own salt, generation and creation block. Second, suppose a position was used. Before that use, a checkpoint marking it unavailable was confirmed as the newest on every relay. Before any later use the member must read every relay, and by the retention assumption at least one returns that checkpoint or a successor. By the first step the position is unavailable there or its window is absent, so the vector check refuses it. Within the original attempt, the one-use token prevents a second call.

Four premises carry the argument: a single serialized writer per member; relay retention and retrieval; a client that always reads before it writes, burns before it computes and binds each nonce to its exact header; and signing permission that exists only in memory and is used once.

The argument does not claim that relays behave this way. The retention assumption is adopted, not verified, and the client cannot detect every violation of it. If two copies of a wallet run at once, or every relay loses the newer checkpoints while an old local state is restored, a nonce can be reused without any check failing. The argument also says nothing about liveness: nonces can be wasted and sessions can block.

## MuSig2 and FROST

| | MuSig2 Tally | FROST Tally |
| --- | --- | --- |
| Profile id | 7 | 8 |
| Quorums | n-of-n, with n from 2 to 20 | 2-of-2, 2-of-3 and 3-of-5 |
| Signer groups in a manifest | 1: all members | one or more of the threshold-sized sets that contain the proposer: at most 1, 2 or 6 |
| Nonce pairs a co-signer uses per approval | one per input: at most 32 | one per input for each group it is in: at most 96 (3 groups and 32 inputs in 3-of-5) |
| Active windows per owner and proposer | 4 | 8, because two generations overlap: a replacement is created one refill margin before a window expires, while the old window can still be used |
| One member unavailable | the only group is blocked | another group can still complete, except in a 2-of-2 table, which has only one group |
| Secret used with the nonce | account secret key | the member's share from key generation |
| Signing backend | BIP-327 | a pinned BIP-445 draft with ChillDKG |

The policy, header, offer, checkpoint, exchange, marker and journal records are shared code selected by the scheme value. The supply target per proposer is the same for both schemes. The proposer signs with fresh nonces in both, so only co-signers consume Tally supply.

## The local nonce-use marker

The marker is a second record of nonce use, kept by the hosting application outside the table's own data. It holds one number per stream: an allocation counter for each table history and, for each window, the bitmask of used positions, with one value beyond any valid mask reserved to mean retired. It also keeps, for each proposer payment, the one manifest id bound to it. Its operations are read, advance (never lowers a value), consume (an exact compare-and-swap to a larger value, not repeatable), remove, bind a manifest, and return the installation binding, a stable value that ties a table history to this marker store. A window records the installation it was opened under. A client with no marker installed does not open or spend nonce windows. The contract is in `crates/roundtable/src/table/nonce_marker.rs`.

The browser client implements the marker as one small file per stream in a folder of the site's storage that sits beside the app's data, not inside it. Writes go to a temporary file that is flushed and renamed into place, under a lock file. A random root, created once and kept only in that folder, keys the installation binding. See `web/engine/src/marker.rs` and `web/engine/src/stored_marker.rs`.

The marker and the journal are compared before every claim. The comparison catches these cases.

- The table's data was rolled back but the marker was not. The marker shows positions the journal does not, and they are journaled as burned.
- The marker is missing, behind the journal or out of range. The window is retired.
- The table is opened against a different marker store. The installation binding differs and the window is refused.
- A second claimant uses the same marker store. Its compare-and-swap fails.

The marker does not catch a restore or copy that includes the marker itself. In the browser a whole-profile restore puts the marker folder back together with the wallet, the two agree, and every local check passes. That case is left to the relay checkpoints.

## Current values

| Value | Setting | Defined in |
| --- | --- | --- |
| Profile ids | MuSig2 Tally 7, FROST Tally 8 | `crates/roundtable-core/src/negotiation/types.rs` |
| Encoding versions | policy 3 (mode 5), header 2, offer prefix 2 3, checkpoint 1 (body prefix 3 7 on the wire), manifest 2 | `crates/roundtable-core/src/motion/` |
| Nostr event kind | 9389 | `crates/roundtable/src/addressing.rs` |
| Seats in a roster | 2 to 20 | `crates/roundtable-core/src/motion/tally_policy.rs` |
| Relays in a policy | 1 to 8, `wss` only (`ws` for 127.0.0.1) | same |
| Nonce lifetime | 345,600 seconds of blocks: 576 blocks at 600 s, 11,520 at 30 s (Mutinynet) | same |
| Naming margin and refill margin | 86,400 seconds of blocks each: 144 blocks at 600 s, 2,880 at 30 s | same |
| Regtest block interval | supplied by the caller; this client passes 600 s | `crates/roundtable/src/table/member/negotiated.rs` |
| Nonce pairs per window | 1 to 32 | `crates/roundtable-core/src/motion/tally_nonce.rs` |
| Header size | 345 bytes | same |
| Public nonce pair, resource tag, offer signature | 66, 32 and 64 bytes | same |
| Offer size | at most 3,547 bytes | same |
| Window id | first 16 bytes of the header id | `crates/roundtable-core/src/motion/manifest_offer.rs` |
| Active windows per owner and proposer | MuSig2 4, FROST 8 | `crates/roundtable-core/src/motion/tally_nonce.rs` |
| Active windows per checkpoint | 76 | `crates/roundtable-core/src/motion/tally_checkpoint.rs` |
| Delta entries per checkpoint | 4 | same |
| Checkpoint size | 335 bytes, plus 37 per window and 36 per delta entry: at most 3,291 | same |
| Windows of one owner in one manifest | 4 | `crates/roundtable-core/src/motion/signing_layout.rs` |
| Signer groups per manifest | 6 | `crates/roundtable-core/src/motion/sign_protocol.rs` |
| Inputs per transaction | 32 | same |
| Components per approval | 96 | `crates/roundtable-core/src/store/tally_private.rs` |
| Offers cached per owner and proposer | 8 | `crates/roundtable-core/src/motion/tally_inventory.rs` |
| Supply target | 96 available pairs per proposer | `crates/roundtable/src/table/tally_supply.rs` |
| Exchange timeout | 30 s | `crates/roundtable/src/table/member/tally.rs` |
| Exchange read limits | 16,384 relay messages and 64 MiB | same |
| Supply check when idle | every 60 s, and on each new block | same |
| Wait after a relay refuses a supply checkpoint | 30 s, doubling to 300 s | same |
| Chain view maximum age | 3 s | `crates/roundtable-core/src/runtime/tally_chain.rs` |

## Terms

| Term | Meaning in the code |
| --- | --- |
| allocation | Opening a new local window: the marker's allocation counter is advanced, the window is journaled as `Opened` and its marker is set to zero. In supply records, `allocation` is the window's 16-byte local id. |
| burn | Making a position unavailable. In a checkpoint it is an `unavailable` bit. In the local journal, a position learned to be unavailable from the relays or the marker is recorded as `Skipped`. A burn does not show that a signature exists. |
| checkpoint | One owner's signed, sequence-numbered, cumulative record of its active windows and their unavailable positions, stored on every relay in the policy. |
| claim | Two senses. In a plan, the window ids and masks that a manifest assigns to one co-signer. In the journal, the `Claimed` record written after the marker has been advanced, binding a mask to one manifest id and plan id. |
| delta | The part of a checkpoint that names the positions reserved for one signing attempt, with the manifest id and plan id. |
| domain | The nonce domain: a random secret, one per owner, wallet configuration and table history, from which nonce seeds and resource tags are derived together with the coordination key. It is stored only as [NIP-44](https://github.com/nostr-protocol/nips/blob/master/44.md) ciphertext, and its hash appears in each header. |
| header | The fixed-size public description of one window. Its hash identifies the window. |
| inventory | A proposer's cache for one owner: the newest authenticated checkpoint, a bounded set of offers and any conflict. Advisory only. |
| manifest | The proposer's immutable object for one session: the proposal, the offers used, and the nonce assignment and proposer signature for every group and input. |
| nonce window | A batch of public nonce pairs from one owner for one proposer and scheme, with one consumed bit per position. |
| notice | The pair of checkpoints, one listing a window and a later one omitting it, that an owner sends peers to show the window is retired. |
| offer | A header, its public nonce pairs and resource tags, and the owner's signature. |
| plan | One co-signer's exact act under a manifest: the manifest id, an id of the payment facts the co-signer verified, the author's seat, the groups it signs for and its claims. Its hash is the plan id. |
| readiness | An advisory assessment. For a member that wants to propose, whether a plan can be selected. For an existing session, one of `Pending`, `Unknown`, `Blocked` or `ContributionsComplete`. |
| retirement | Permanent removal of a window. Locally the journal records it and the marker is raised to the retired value. Publicly the window is omitted from the owner's next checkpoint and never listed again. |
| slot | The relay address of one owner's checkpoints: the publisher key as author and one `c` tag value. |
| supply | An owner's set of windows and their lifecycle: generated, activated, retired, cleaned. |
