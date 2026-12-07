# Roundtable protocol — current implementation

Protocol behavior reviewed on **13 September 2026**; NIP-44 implementation and
compatibility qualification updated on **14 September 2026**.
Base Git commit: `fde2550056700598abb672a2712c7abead342bcd`.
The checkout contains uncommitted implementation changes; the commit alone does
not identify the code described here. The [original source snapshot](evidence/PROTOCOL_SOURCE_SNAPSHOT.json)
retains the September 13 review; the [migration snapshot](evidence/NIP44_MIGRATION_SOURCE_SNAPSHOT.json)
records the encryption migration and its supporting files.

This is an implementation guide to the active native Roundtable protocol in
`crates/bitcoin-mdk-roundtable` and its shared mobile binding. It describes
implemented behavior, including multiple proposals and proposal lifecycle rules.
It is not a frozen interoperability specification. The crate is experimental and
has `publish = false`. The Golden Protocol documents describe design goals and
successive candidate refinements. The current implementation shares many of
their central principles: explicit signing of reviewed payments, independent
verification, durable local authority, threshold-based broadcast, retained
message recovery and Bitcoin-authoritative settlement. The latest Golden
candidate additionally specifies different peer bytes and authorization/release
semantics. It is not an exact specification of the current wire format, and
shared principles alone do not establish full Golden conformance. See section 12.

The [feature-negotiation audit and design](FEATURE_NEGOTIATION_DESIGN.md) examines
hardware signers, mixed fixed/HD keys and additional script policies. The completed
[bounded negotiation specification](FEATURE_NEGOTIATION_SPEC.md) defines that
future setup extension; those capabilities are not implemented by this guide's
current Roundtable flow.

**Review status:** the September 14 migration run passed all 218 library tests,
including the bulk offline-return scenario that failed in the
[September 13 review](evidence/PROTOCOL_REVIEW_2026-09-13.md). This migration did
not repair recovery logic; an isolated original-crypto build also passed the
scenario. These runs do not explain the earlier failure.
A separate durability test fails with both old and new crypto. See the
[current qualification evidence](evidence/NIP44_MIGRATION_2026-09-14.md).

## 1. What Roundtable does

Roundtable lets participants form a shared Bitcoin wallet and exchange payment
proposals and signatures without an always-on coordinator. Every wallet validates
the membership, transaction evidence and signatures for itself. Nostr relays carry
messages; the participant's local durable state governs its own actions; its
Bitcoin backend supplies spendability and chain observations.

There are two different agreement rules:

- **Formation requires every original participant.** All `n` seats must approve
  the same membership and wallet policy before formation completes.
- **A payment requires the Bitcoin threshold on every input.** The current
  profile uses ranged P2WSH `sortedmulti`, PSBTs and ECDSA `SIGHASH_ALL`
  signatures. It does not use MuSig2 or FROST for this spend path.

The native formation context permits `2 ≤ n ≤ 20` and `1 ≤ m ≤ n`. It does **not**
require a strict majority. The shared application binding offers the narrower
presets **2-of-2, 2-of-3 and 3-of-5**. Message-size and Bitcoin-policy validation
still apply; admitting a seat count is not a guarantee that every possible roster
or transaction fits the transport.

The founder distributes invitations and constructs the roster. That role cannot
approve for another seat, change an already approved policy, or confer Bitcoin
signing authority on a relay. Formation is not live if a required participant
withholds its contribution.

Sources: [context validation](../../crates/bitcoin-mdk-roundtable/src/table/invitation.rs),
[member implementation](../../crates/bitcoin-mdk-roundtable/src/table/member.rs),
[application quorum selection](../../bindings/bitcoin-mdk-mobile/src/roundtable_v3.rs),
[P2WSH validation](../../crates/bitcoin-mdk-script/src/wsh/psbt.rs).

### Participant trust assumption

Trust-model clarification agreed on **14 September 2026**; the implementation
review and test evidence above remain dated 13 September.

A table is an intentionally chosen group of trusted peers. Participants trust
one another to handle shared information responsibly and cooperate in operating
the table. Every participant has equal standing; the founder is not a privileged
administrator. An open group of arbitrary, mutually hostile participants is
outside this operating assumption.

Trust does not replace verification: each wallet still authenticates messages,
checks transaction evidence and requires its own explicit signing authorization.
Resource limits and recovery should tolerate ordinary faults and a reasonable
degree of adversarial behavior, including a compromised participant. The present
bounds are described below; sustained adversarial tolerance has not yet been
qualified. Uninterrupted availability against a participant determined to
sabotage the table is not a guarantee. Cooperation also does not require every
participant to approve every payment; the agreed spending threshold applies.

## 2. Identities, keys and authority

| Item | Purpose |
| --- | --- |
| Session ID and wallet ID | Bind one formation attempt and its wallet. |
| Seat | An original participant's position; the founder occupies seat zero. |
| Invitation bearer secret | Authorizes claiming one seat and participates in cancellation authority. The invitation is confidential. |
| Bitcoin account key | Proves control of the enrolled BIP-129 account and signs Bitcoin inputs. |
| Member seal key | Authenticates original protocol messages and compact statements. |
| Personal publisher key | Signs outer Nostr messages for this member and table after formation. |
| Table root | Supplies stable shared encryption for the formed wallet's messages. |

The personal publisher is derived from the member's seal secret under the
`MDK/RoundtablePublisher/v1` domain, bound to session and wallet IDs. It is not
derived from the shared table root. Knowing the group encryption material does
not give one participant another participant's publisher or seal private key.

There are separate **formation** and **table** encryption planes. Formation uses
a common rendezvous derived from the immutable session ID and wallet ID. This
keeps founder branches visible on the same formation stream. The table plane uses
the table root and wallet ID. The current epoch is fixed at **zero**; there is no
implemented key-rotation history, member replacement, forward secrecy or
post-compromise secrecy in this profile.

An outer publisher identifies who delivered an envelope. The signed inner seal
identifies who originally authored its payload. These can be different members:
a participant can republish another member's authentic retained seal without
gaining that member's signing authority.

Sources: [stream and publisher derivation](../../crates/bitcoin-mdk-roundtable/src/crypto/stream.rs),
[invitation and account proofs](../../crates/bitcoin-mdk-roundtable/src/table/invitation.rs),
[envelope opening](../../crates/bitcoin-mdk-roundtable/src/envelope/open.rs).

## 3. Forming a wallet

The immutable formation context binds the session, wallet, exact network,
participant count, spending threshold, creation time, founder seal key, table
stream commitment, ordered formation and wallet relay-list commitments, and table
name commitment. Formation and wallet relay sets may differ. Each set contains
one to eight validated URLs, within the invitation's combined size bound.

The founder creates one confidential invitation per non-founder seat. Current
invitation files use `RTI3`; decoding also supports the retained `RTI2` form.
The file carries the exact table name and relay sets. The table name is required,
bounded to 64 UTF-8 bytes and authenticated by its context commitment.

The core sequence is:

```mermaid
sequenceDiagram
    participant F as Founder
    participant R as Nostr relays
    participant M as Each invitee
    F->>M: Confidential seat invitation, out of band
    M->>R: JOIN with seat, account, seal and publisher proofs
    R->>F: Available JOINs
    F->>R: ROSTER with founder approval and sealed table roots
    R->>M: ROSTER
    M->>R: APPROVE the exact draft
    R->>F: Available APPROVEs
    R->>M: Available APPROVEs
    Note over F,M: Each device forms after verifying all n approvals
```

1. **JOIN:** the invitee proves possession of the invitation capability, Bitcoin
   account key, seal key and personal publisher key for the same exact claim.
   A copied BIP-129 record alone is insufficient. Acceptance saves the claim and
   outgoing obligation so a restart resumes the same seat.
2. **ROSTER:** after all seats are claimed, the founder packages original claims
   in seat order with the BIP-129 round-2 record. Each receiver validates all
   claims, distinct member and publisher identities, its own account and keys,
   and the resulting policy. The approved draft binds the context, canonical
   roster and native event kind. The founder encrypts a copy of the table root
   for each invitee using the founder/invitee seal-key conversation secret.
   Invitees verify the root against the invitation's commitment.
3. **APPROVE:** each invitee approves that exact draft; the founder's approval
   travels with the roster. The reference member automatically emits the
   invitee's approval after validating the roster. All `n` approvals are required.

Exact replays are idempotent. Conflicting valid claims for a seat or incompatible
drafts stop the local formation; arrival order does not elect a winner. The
three main waves produce `2n − 1` original envelopes, before retries, repair and
outcome receipts.

The portable success evidence is the original signed ROSTER and the `n − 1`
original signed APPROVEs. A formed member can expose the wallet policy/address.
The main courier switches to the table plane after its original formation sends
drain, or verified all-seat success receipts discharge those obligations.
The spend API additionally requires that table-plane switch.

Optional initial member names are independently signed cosmetic statements
attached to existing formation messages. They are limited to 64 UTF-8 bytes and
do not change seat identity or Bitcoin authority. Contradictory valid names are
retained as display conflicts; they do not cancel formation. Names are
self-descriptions, not verified human identities.

Sources: [formation reducer](../../crates/bitcoin-mdk-roundtable/src/table/formation.rs),
[roster verification and plane switch](../../crates/bitcoin-mdk-roundtable/src/table/member.rs),
[relay sets](../../crates/bitcoin-mdk-roundtable/src/table/relays.rs),
[member names](../../crates/bitcoin-mdk-roundtable/src/table/member_name.rs).

## 4. Formation outcomes and cancellation

**Success receipts acknowledge durable receipt of a complete certificate.**
They are signed over context, draft and seat, and can be combined or forwarded
without changing who signed them. Their compact format is `RTFR1` and their
signature domain is `roundtable/formation-received/v1`. Once all seats are covered,
the member performs a finite final publication and stops its formation delivery.
Collecting those receipts adds no new Bitcoin threshold or membership vote.

**One authorized rejection cancels an uncertified attempt.** Authority comes
from the founder, the relevant invitation bearer, or the bearer's public
delegation to the joined member's seal key. A locally canceled attempt cannot
resume. A rejection arriving after local certification does not revoke the
certified wallet. This local precedence does not promise simultaneous agreement
about a cancellation racing certification on different devices.

Cancellation uses a dedicated known-author feed: kind **5** deletion requests
referencing a reconstructible kind **9388** formation-control marker, with `e`
and `k` tags. Its encrypted payload contains the original rejection proof and,
for cancellation-state packets, independently verifiable seat receipts. This
is separate from ordinary kind-9389 table messages. Cancellation availability
depends on relays retaining the cancellation requests; disappearance of the
marker does not destroy the material needed to verify the proof.

Outcome delivery is bounded. New local JOIN, ROSTER, APPROVE and outcome-receipt
obligations get finite send episodes of at most fifteen minutes. Duplicate
messages and reopening do not renew those episodes. Historical repair runs when
the application already has execution time. A complete receipt set proves that
all seats saved an outcome, but finite final delivery cannot ensure that every
device learns the entire receipt union under unlimited message loss.

Sources: [success receipts](../../crates/bitcoin-mdk-roundtable/src/table/delivery.rs),
[cancellation carrier](../../crates/bitcoin-mdk-roundtable/src/table/notice.rs),
[cancellation decisions](../../crates/bitcoin-mdk-roundtable/src/table/member/cancellation.rs),
[durable delivery policy](../../crates/bitcoin-mdk-roundtable/src/store/formation_delivery.rs).

## 5. Ordinary message format

The active native transport uses regular Nostr event **kind 9389**, with an empty
outer tag array. Formation uses its shared bootstrap author; a formed table uses
the approved original participants' personal publishers. This profile is not
NIP-59 gift wrapping or Marmot/MLS, even though some inner event shapes resemble
earlier designs. Kind 9389 is a custom implementation choice, not a claim of
standardized allocation.

```text
Nostr event: kind 9389, publisher signature, tags=[]
  content = base64(NIP-44 v2 encryption of original signed seal JSON)
    seal: kind 20013, original member signature, tags=[]
      content = base64(NIP-44 v2 encryption of rumor JSON)
        rumor: kind 78; d=roundtable, w=wallet ID, e=0
          content = base64(canonical padded binary payload)
```

Both encryption layers use the stable plane conversation key with independent
nonces. The recipient checks the outer event ID, publisher signature, allowed
author, kind, tags, timestamp window and size before opening the payload. Inner
signature, wallet/epoch bindings and action-specific membership proofs are also
validated. A valid outer envelope alone does not authorize an action.

**Encryption qualification:** the [adapter](../../crates/bitcoin-mdk-roundtable/src/crypto/nip44.rs)
delegates NIP-44 to `nostr` 0.45.5 with a [documented local patch](../../vendor/README.md)
that uses `constant_time_eq` 0.3.1 for MAC verification. The adapter retains
version 2, 1–65,535 plaintext bytes, an early 99–65,603-byte raw payload bound,
and strict zero padding. Canonical padding is checked by reconstructing the
authenticated payload through the library, without another transmitted message.
The [independent vector and legacy compatibility tests](../../crates/bitcoin-mdk-roundtable/tests/nip44_vectors.rs)
cover official key derivation, message keys, padding, encryption, long messages
and invalid inputs, as well as old/new binary compatibility. Saved session and
invitation-decision files retain their existing formats. See the
[migration evidence](evidence/NIP44_MIGRATION_2026-09-14.md) for exact results and
limits. The library patch and Roundtable construction are not independently audited.

Payloads use a custom length-prefixed binary codec, **not CBOR**. The current
encoder writes version **2**; the decoder also accepts version **1**. The body
is framed with a version byte and big-endian length, then zero-padded to exactly
5,007, 10,383 or 21,135 bytes. Oversized payloads and nonzero padding are refused.
Ordinary events are bounded at 65,536 bytes. Memos are limited to 256 UTF-8 bytes.

| Payload discriminator | Meaning and admission context |
| --- | --- |
| 1 | JOIN; formation. |
| 2 | ROSTER and sealed roots; formation. |
| 3 | APPROVE; formation. |
| 4 | PSBT evidence without an independent origin stamp; compatibility path. |
| 5 | Invitation rejection proof; dedicated cancellation carrier. |
| 6 | Formation success receipts. |
| 7 | Cancellation state and receipts; dedicated cancellation carrier. |
| 8 | PSBT evidence plus independently signed original proposal terms. |
| 9 | Original terms and/or proposal declines for one exact transaction. |

Ordinary minted envelopes are timestamped `now − 60 seconds`, saturating at zero.
Admission allows table creation minus 7,200 seconds through current time plus
1,800 seconds. Exact retry preserves the saved event ID, timestamp and bytes.
Republication creates a fresh outer event while preserving the original seal.
Neither timestamp is the proposal's deadline authority.

Sources: [addressing](../../crates/bitcoin-mdk-roundtable/src/addressing.rs),
[outer admission](../../crates/bitcoin-mdk-roundtable/src/socket/event.rs),
[envelope construction](../../crates/bitcoin-mdk-roundtable/src/envelope/build.rs),
[opening](../../crates/bitcoin-mdk-roundtable/src/envelope/open.rs),
[payload codec](../../crates/bitcoin-mdk-roundtable/src/envelope/payload.rs).

## 6. Proposing, reviewing and signing a payment

A proposal is identified by **the table and the unsigned Bitcoin transaction
ID**. Changing a memo, envelope, signature set or local review handle does not
create another transaction identity.

**Preparation** validates a local unsigned PSBT against the wallet's own input
evidence and policy, fixes its header and stores it for review. It creates and
pins a signed origin stamp with a seven-day deadline. It produces no Bitcoin
signature and no relay publication. The reference native API allows at most
32 unresolved local preparations/proposals per member.

**Receipt of peer evidence** independently resolves every input's amount, script
and derivation through the wallet. The immutable transaction baseline must match
the claimed txid and local P2WSH policy. Signature merging admits verified
`partial_sigs`, discards invalid cells and preserves previously verified cells;
peer metadata cannot replace the locally validated baseline. Completion is the
minimum valid signature count across inputs, not a sum across the transaction.
Each input must reach its threshold; different inputs can use different valid
signer subsets.

Memo and proposer attribution require original-author evidence. If a forwarded
signature update arrives first, unproven proposal prose is withheld. Original
evidence can establish an as-yet-unprotected header; later forwarding cannot
rewrite an already authenticated or locally authorized header.

**Review** derives amounts, outputs, ownership, fees and input facts from retained
evidence. The returned review is bound to the wallet, formation draft, exact
baseline, header, origin terms and local preparation incarnation. It also records
known competing proposals and any dispatch-pause generation.

**Explicit approval** rechecks that review, lifecycle eligibility and fresh input
availability. It records exact signing intent durably before the Bitcoin signer
runs. It then commits the verified signature accumulation, retained original seal
and exact outgoing envelope before allowing publication. Repeating approval when
the member's complete contribution is already present does not mint another
signature envelope. A crash after intent can leave uncertain signing progress;
the intent remains part of recovery.

Relays and automatic message processing cannot initiate this new Bitcoin signing
step. A threshold-complete transaction can, however, be broadcast by a holder
that did not personally contribute a signature, subject to its local lifecycle
and fresh chain checks.

Sources: [payment review and approval](../../crates/bitcoin-mdk-roundtable/src/table/member/spending.rs),
[signature accumulation](../../crates/bitcoin-mdk-roundtable/src/motion/merge.rs),
[authenticated intake](../../crates/bitcoin-mdk-roundtable/src/table/pump.rs),
[P2WSH signature rules](../../crates/bitcoin-mdk-script/src/wsh/psbt.rs).

## 7. Multiple proposals and overlapping inputs

Several proposals may coexist in one table. Input reservations are advisory coin
selection preferences. They are **not exclusive locks** in the current code.
A member may explicitly authorize two different transactions spending the same
input. Each authorization remains bound to its own exact transaction and inputs.

Approval of a proposal with known competitors requires an acknowledgement of the
current overlap fingerprint. A changed competitor set invalidates a stale
acknowledgement. Historical signing evidence remains relevant even after a
proposal leaves the active list, because its issued signatures may still exist.
Unknown or withheld competing proposals cannot be covered by a local warning.

A currently observed competing spend suppresses ordinary actions. A confirmed
competing spend additionally creates a durable dispatch pause tied to its chain
evidence. If a reorg later makes those inputs available again, clearing that pause
requires explicit review/resumption. Old signing evidence does not itself grant
fresh permission to dispatch.

The current explicit signing path rejects `replaces` metadata. Coexisting
transactions and overlap acknowledgement do not constitute an implemented
automatic fee-bump or replacement protocol. Bitcoin ultimately determines which
conflicting transaction executes; Roundtable does not guarantee that participants
can never issue conflicting valid signatures.

Sources: [exact authorization history](../../crates/bitcoin-mdk-roundtable/src/store/latch.rs),
[overlap acknowledgement and resumption](../../crates/bitcoin-mdk-roundtable/src/table/member/proposals.rs),
[lifecycle state](../../crates/bitcoin-mdk-roundtable/src/store/proposals.rs).

## 8. Proposal declines and seven-day expiry

The independently signed **OriginStamp** binds formation context, epoch, txid,
original proposer seat, immutable header digest, creation time and expiry.
Expiry is exactly `created_at + 604800 seconds`. New origin terms permit at most
five minutes of future creation skew. Modern PSBT messages repeat the exact
original stamp, so another member can forward it without becoming the proposer.

The deadline is pinned at initial preparation. Retry, replay, republication,
signature updates and private-draft recreation do not renew it. Once recorded,
expiry is sticky across backward clock changes. An undated recovered proposal
cannot simply be relabeled as a new preparation. Recognized legacy local evidence
has a separate pinned migration deadline; it is not a peer-signed creation date.

**Decline** is a signed, final refusal for the exact table/txid. The native action
requires valid retained review evidence and durable storage, but no fresh Bitcoin
backend query. It is refused after local signing intent, verified own signature
cells, known threshold completion, a local broadcast attempt, observed broadcast
or lifecycle closure. Private unpublished preparations use guarded discard instead.
A successful local decline prevents this member from later signing or
automatically broadcasting the same proposal.

Distinct authenticated declines close shared application coordination at
`n − m + 1` seats: one for 2-of-2, two for 2-of-3, three for 3-of-5. Duplicate
delivery or a different forwarding publisher adds no vote. Signatures and
declines are independently retained when contradictory evidence arrives.

**Closure does not revoke a Bitcoin signature.** Another device may already hold
enough signatures to execute the transaction. Decline closure and expiry stop
ordinary coordination; actual later Bitcoin execution must still be observed.
Unbroadcast closure is not a confirmed payment or Bitcoin activity entry.

At the deadline, no new proposal publication, retry, repair or automatic dispatch
is authorized; there is no additional recovery grace period. Before expiry,
compact lifecycle proofs can still be repaired after decline closure, while
ordinary PSBT publication stops for the closed proposal. Passive authenticated
evidence can still be retained after expiry. The workflow does not automatically
rebuild or re-sign an expired payment.

Sources: [signed lifecycle records](../../crates/bitcoin-mdk-roundtable/src/table/proposal_lifecycle.rs),
[action eligibility](../../crates/bitcoin-mdk-roundtable/src/store/proposals.rs),
[durable decisions](../../crates/bitcoin-mdk-roundtable/src/store/proposal_store.rs),
[decline action](../../crates/bitcoin-mdk-roundtable/src/table/member/proposals.rs),
[publication deadlines](../../crates/bitcoin-mdk-roundtable/src/store/proposal_delivery.rs).

## 9. Broadcast and Bitcoin observations

An eligible complete holder can attempt broadcast immediately after verifying
the retained transaction, lifecycle and current input availability. The reference
`Member` retries no more often than once per **30 seconds**, after fresh checks.
It does not use the separate seat-staggered planner in `motion/broadcast.rs`.

The attempt is durably recorded **before** calling the backend. A timeout means
possibly sent. An attempt or a node's response is not confirmation. The phase
projection consults fresh chain evidence first: the exact transaction may already
be in the mempool or confirmed through another participant, or its inputs may
have been spent by a competitor. Stale chain evidence produces `Unknown`.

The implementation uses **six confirmations** for its settled/release-depth
projection. This is a local policy threshold, not irreversible consensus finality.
Reorgs can change current observations; retained signing history, decline and
expiry fences do not disappear with those observations.

Sources: [active broadcast composition](../../crates/bitcoin-mdk-roundtable/src/table/member/spending.rs),
[phase projection](../../crates/bitcoin-mdk-roundtable/src/motion/phase.rs),
[backend interface](../../crates/bitcoin-mdk-roundtable/src/table/seams.rs).

## 10. Delivery, offline return and privacy

Formed-wallet subscriptions select kind 9389 and the authenticated publisher
list. Standing delivery requests no initial stored prefix (`limit: 0`);
separate bounded queries recover history. NIP-42 authentication is supported when
a relay requests it, using the plane's publishing identity. Authentication gives
connection access, not wallet membership. Refused or unauthenticated queries do
not establish history coverage.

Intake is bounded: at most 64 envelope openings per turn and 16 per publisher.
Incomplete, unapproved peer proposals are limited to 32 per authenticated intake
member; locally verified threshold completion can bypass and release that quota.
Existing obligations and valid signature improvements are retained. Unknown
lifecycle records use a separate bounded passive store; they cannot establish a
proposal before its transaction is independently validated. Capacity or missing
input evidence defers work without pretending that it was processed.

The current formed-wallet recovery schedule is:

| Work | Default behavior |
| --- | --- |
| Latest-message discovery | Batch one newest-event filter per publisher every 60 seconds. |
| Incremental recovery | Walk changed ranges inclusively from prior reconciled heads; preserve unfinished work even if the head is unchanged. |
| Overlap audit | Every 15 minutes, starting from the previous completed observation minus a two-hour margin. |
| Deep audit | Every six hours, to look for older backdated insertions. |
| Finite query allowance | One request per second, burst six, shared across a courier's relays. |
| Unfinished formation/outcome recovery | Back off through 5, 15, 30 and 60 seconds; committed protocol progress rearms the short interval. |

One history planner owns a publisher's ranges and gaps. Independent head and
range slots prevent old stalled history from blocking discovery of current work.
Checkpoints are scoped by normalized relay URL, publisher and wallet/roster
context, and commit with application outcomes. Deferred events and timestamp
boundary gaps remain explicit; an EOSE is not proof that a relay disclosed
everything. These schedules require application execution and relay availability.

Useful original seals are retained separately from retry envelopes. Another
member can encrypt them into fresh outer publications, preserving original
authorship and logical identity. Default maintenance first becomes eligible
60–120 seconds after retention, then recurs every six hours plus bounded jitter,
subject to lifecycle deadlines and shared byte/generation budgets. Maintenance
does not call the Bitcoin signer. Original publication tracks exact saved bytes
and configured relay ACKs; retirement by expiry is not an ACK.

A retained installation can decrypt available current messages without replaying
encryption-key transitions or obtaining a new invitation. It still needs usable
messages and intact local authority records. Relays cannot recover data that
every holder lost, prove that no signature was ever issued, or reconstruct an
unpublished signing intention. Seed-only restoration and safe recovery from a
potentially stale lost-installation backup are not established by this protocol.

Relays can see stable per-table publisher pseudonyms, their association in
author-list queries, timing, sizes and connection metadata. Ciphertext retrieval
may be public. Size classes reduce detail but do not hide all traffic shape.
Ordinary message retention does not assume relays refuse deletion: a publisher
may request deletion of its own events, and an operator may discard any event.
Neither an ACK nor EOSE is a durable retention guarantee.

Sources: [courier](../../crates/bitcoin-mdk-roundtable/src/socket/courier.rs),
[incremental history](../../crates/bitcoin-mdk-roundtable/src/socket/incremental_recovery.rs),
[recovery schedules](../../crates/bitcoin-mdk-roundtable/src/socket/recovery_schedule.rs),
[checkpoint bounds](../../crates/bitcoin-mdk-roundtable/src/socket/recovery_state.rs),
[republication](../../crates/bitcoin-mdk-roundtable/src/table/republication.rs).

## 11. Local durability and compatibility

Each member/table has an exclusive writer lease, SQLite state and a separate
install-bound chained journal. The journal protects exact authorizations and
final lifecycle decisions, including state needed to detect or replay a database
rollback. An inconsistent or damaged store is refused rather than silently reset.

| Ordering | Required before the corresponding effect |
| --- | --- |
| F0 | Persist formation commitments and witness state before signing a draft commitment. |
| F1 | Append durable exact-transaction authorization before Bitcoin signing. |
| F2 | Commit signed accumulation, retained evidence and outgoing obligation before publication. |
| F3 | Commit inbound application changes together with handled-event and recovery progress. |
| F4 | Commit broadcast intent before sending the Bitcoin transaction. |

The journal can legitimately be ahead of the database after a crash; that tail
is replayed. A journal behind the sequence claimed by the database is refused.
This is not a claim that restoring every file and external custody component to
a mutually consistent old snapshot can always be detected.

Current SQLite schema is **15**, with explicitly recognized migrations from
schemas **10 through 14**. Those are local storage versions, distinct from payload
version 2, `RTI3` invitations and filenames or APIs containing `v3`.
Legacy wire decoding does not imply a second active transport or unrestricted
compatibility with old unshipped implementations.

Sources: [durability orderings](../../crates/bitcoin-mdk-roundtable/src/store/orderings.rs),
[proposal journal](../../crates/bitcoin-mdk-roundtable/src/store/proposal_journal.rs),
[open/refusal rules](../../crates/bitcoin-mdk-roundtable/src/store/open.rs),
[writer lease](../../crates/bitcoin-mdk-roundtable/src/store/lease.rs),
[schema and migrations](../../crates/bitcoin-mdk-roundtable/src/store/sqlite.rs).

## 12. Relationship to older documents

Use this document as the implementation entry point. The following corrections
matter when reading earlier narratives, plans and code comments:

| Older description | Current implementation |
| --- | --- |
| Kind-1059/NIP-59-shaped per-recipient delivery slots | Native kind-9389 author-list messaging, plus the dedicated cancellation feed. |
| Strict-majority tables only | Native `1 ≤ m ≤ n`, `2 ≤ n ≤ 20`; narrower application presets. |
| Exclusive outpoint lock prevents approving another transaction | Exact per-transaction history and explicit acknowledgement of known overlaps. |
| A single active proposal, or no proposal deadline/refusal | Multiple proposals, signed final declines and fixed seven-day expiry. |
| Round-robin recent-32 query every five seconds for formed wallets | Sixty-second batched publisher heads and persistent incremental recovery. |
| Store schema 10 or 14 | Schema 15 with recognized migrations. |
| Latest Golden structured-request / Authorization / ThresholdAssembly candidate | Many central principles are implemented, but the exact successor format and semantics are not adopted; current native spend carriers contain PSBT evidence. |

The [older protocol narrative](../ROUNDTABLE_PROTOCOL.md),
[Roundtable overview](README.md), [native event profile](NATIVE_EVENT_PROFILE.md)
and [golden synthesis](GOLDEN_PROTOCOL_SYNTHESIS.md) remain useful context, but
their status and historical claims must be read accordingly.

In particular, “Golden” should not be read as an unrelated, wholly unimplemented
design. The [original product target](GOLDEN_PROTOCOL_RESEARCH.md#product-level-target)
and current implementation overlap substantially: the normal send flow signs
before publication; each member validates the transaction independently; signing
intent and signed outgoing artifacts are durable; a complete holder may broadcast
without another approval round; and Bitcoin observations determine settlement.
Retained original evidence also supports offline return. These are implemented
mechanisms, with the qualification limits recorded in the test evidence.

The [latest selected candidate](GOLDEN_PROTOCOL_MINIMAL_PEER_LIFECYCLE_DECISION.md)
goes further. It specifies core-bearing coordination ratifications and flattened
structured-request authorizations, with PSBT as a local adapter. Current formation
uses Join/Roster/Approve messages and current spending carries PSBT evidence.
It also derives threshold from `m` distinct complete all-input authorizations;
the current merger counts verified signatures per input and can accept different
signer subsets on different inputs. The candidate's exact release-domain,
effect-domain and replacement rules are further obligations, not established by
the presence of the current signing journal or broadcast checks. Therefore this
guide makes no percentage-complete or full-conformance claim for Golden.

Sources: [current carriers](../../crates/bitcoin-mdk-roundtable/src/envelope/payload.rs),
[reviewed signing and durable queueing](../../crates/bitcoin-mdk-roundtable/src/table/member/spending.rs),
[current threshold rule](../../crates/bitcoin-mdk-roundtable/src/motion/merge.rs),
[Golden synthesis and selected decisions](GOLDEN_PROTOCOL_SYNTHESIS.md).

## 13. Verification and maintenance

This review followed executable validation and action paths, not only module
comments or prior implementation reports. Source links above identify the owners
of each behavior. The accompanying [review evidence](evidence/PROTOCOL_REVIEW_2026-09-13.md)
records the exact checks and their results. Local tests are not public-relay,
hardware-wallet, physical-device, independent-implementation or security-audit
qualification.

When changing formation, envelope codecs, proposal lifecycle, signing authority,
recovery or schema versions, update the corresponding section here and refresh
the source snapshot and relevant test evidence. Keep proposed behavior in its
design document until the active implementation supports it.

## 14. Privacy and spam assessment

For a formed table with uncompromised keys, an unrelated observer has no intended
way to decrypt content or author an accepted new message. Public relays may still
serve the ciphertext to anyone. The relays handling subscriptions can correlate
the publisher set and observe timing, sizes and connection metadata.

Every participant holding the shared encryption key can read the table's messages
and disclose them to someone else. Compromise of that stable key exposes available
past and future ciphertext under the same key. There is no implemented removal
or rekeying procedure to exclude that reader from the existing table. A leaked
invitation exposes the common formation context and its rendezvous capabilities;
the formed wallet's table root is separately delivered to enrolled seal keys.

Fresh, authenticated table-message spam requires an enrolled participant's
publisher private key, whether used by that participant or someone who has
compromised it. An accepted original protocol action additionally needs a valid
inner author signature; an outer publisher cannot impersonate another inner
author. This is distinct from transport flooding and replay.

Outsiders fail publisher admission before decryption. A hostile relay can still
send garbage, replay authentic events, withhold valid events or stop serving the
table. A malicious member can sign fresh junk as its legitimate publisher and
consume work within the intake limits. Fair scheduling helps members whose
events actually reach the bounded batch; it cannot force a relay to supply them.
Per-turn opening budgets and pending-proposal quotas are not a lifetime storage
bound or a guarantee of useful throughput under sustained attack. Sender-side
maintenance budgets cannot constrain a hostile implementation.

Under the trusted-peer assumption in section 1, completeness means preserving
independent authorization, protecting content from outsiders and bounding the
effect of faults or abusive traffic. It does not require a privileged moderator
or guarantee uninterrupted operation against actively sabotaging members or
relays. Absence of administrative expulsion is therefore a scope choice, not
automatically a protocol defect. The lack of rekeying remains a limitation if a
participant's key is compromised; equal standing does not preclude a future
collectively agreed recovery procedure.

The implementation supplies authenticated, encrypted coordination with local
resource bounds. Official-vector and legacy-codec compatibility checks are now
part of the encryption migration. Remaining qualification includes independent
crypto and parser review, broader application interoperability and adversarial
load tests against an explicit tolerance target, and resolution of the durability
failure and inconsistent historical recovery results. Those gaps remain relevant even when participants
are trusted. Anonymity, confidentiality from members and recovery after key
compromise are not established by the current profile.
