//! One turn of a table: read the relays, understand what arrived, write once.
//!
//! # The order, and why it is this order
//!
//! ```text
//! courier.pump()  ──▶  open each wrap  ──▶  merge  ──▶  F3 (one transaction)  ──▶  cursor_committed()
//! ```
//!
//! The cursor is told to the courier **after** the transaction commits, never
//! before. The courier proposes an advance; this layer stores the events that
//! advance stands for and moves the cursor in the same transaction; only then
//! does the courier learn it may stop asking for that ground. A cursor advanced
//! before the commit is a cursor that survives a crash the events did not, and
//! a cursor past an unread event never comes back.
//!
//! # Original artifacts are applied once, outer envelopes delivered many times
//!
//! A bounded outer-ID cache avoids redundant decryptions. Useful original seals
//! are retained with the merge, and their verified inner IDs deduplicate fresh
//! outer publications even after a restart or outer-cache eviction. Rejected
//! ciphertext uses only a bounded memory cache. Relay delivery order and history
//! retention never supply the signing journal or authorize a second signature.
//!
//! `Progress` comes back from the courier once and is then gone. So everything
//! in it has to reach durable state within this turn or be re-derivable. The
//! per-relay acknowledgement masks and the rows every relay has taken are
//! written in the same F3 transaction as everything else, and on start
//! [`reseed_outbox_at`] hands the store's owed rows back to the courier — because
//! a device that crashed between a pump and its own commit would otherwise
//! forget that a wrap is still owed, or republish to a relay that already has
//! it.
//!
//! # What a relay can cost
//!
//! Bounded. A turn processes at most what the courier's budget allowed, and
//! anything inadmissible is counted rather than raised — a relay serving
//! nonsense costs a device some counters and not its table.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, VecDeque};

use bitcoin::bip32::Xpub;
use bitcoin::hashes::{sha256, Hash as _};
use bitcoin::secp256k1::XOnlyPublicKey;
use bitcoin::Txid;

use super::negotiation::OperatingPolicy;
use crate::crypto::stream::{Plane, StreamKey};
use crate::envelope::open::{open_wrap, OpenError};
use crate::envelope::payload::Payload;
use crate::motion::header::{Adopted, Header};
use crate::motion::merge::{hold, merge_signatures, HeldMotion, Merge, MergeRefusal};
use crate::socket::courier::Progress;
use crate::store::orderings::{
    Ledger, LedgerError, RetainedArtifact, Sighting, MAX_PENDING_MOTIONS_PER_MEMBER,
};
use crate::store::proposals::{
    DeclineProof, ExactAuthorization, MotionIndexUpdate, OriginTerms, ProposalControlUpdate,
    StagedProposalControl,
};
use crate::table::invitation::Context;
use crate::table::proposal_lifecycle::{DeclineStatement, OriginStamp};
use crate::table::seams::WalletView;

/// Maximum authenticated envelopes decrypted by one table turn.
pub const MAX_OPENS_PER_TURN: usize = 64;
/// A single publisher cannot consume all the expensive work in a mixed turn.
pub const MAX_OPENS_PER_PUBLISHER: usize = 16;

/// Public diagnostic of this exact ordinary-table stage's native completion. A
/// newly-added receipt distinguishes retained supply from archived/wrong-seat
/// no-ops and cache-evicted old offers. This says nothing about checkpoint
/// coverage or unused-slot authority. Replays produce no diagnostic observation.
#[cfg(any(test, any(test, feature = "test-support"), debug_assertions))]
pub(crate) fn tally_received_offer(
    opened: &crate::envelope::open::Opened,
    local: u8,
    outcome: &crate::store::TallyIntakeOutcome,
) -> Option<String> {
    use crate::store::orderings::tally_inventory_store::Intake;
    if outcome.result() != Intake::Added || outcome.receipts().len() != 1 {
        return None;
    }
    let Payload::FixedSigning {
        body,
        unsigned_txid,
        ..
    } = &opened.payload
    else {
        return None;
    };
    if *unsigned_txid != Txid::all_zeros() {
        return None;
    }
    let offer = crate::motion::tally_nonce::Offer::decode(body).ok()?;
    if offer.header.proposer != local || offer.header.owner == local {
        return None;
    }
    Some(format!(
        "Tally received owner={} proposer={} generation={} count={} header={} offer_sha256={}",
        offer.header.owner,
        local,
        offer.header.generation,
        offer.header.count,
        crate::socket::event::lower_hex(&offer.header.id().ok()?),
        sha256::Hash::hash(body),
    ))
}

/// Why this exact, still-unhandled envelope needs another application turn.
/// Optional inbox refusals that are already handled never enter this map.
#[derive(Clone, Copy, Debug)]
enum RetryCause {
    Capacity,
    UnknownInput,
}
impl RetryCause {
    fn seconds(self) -> u64 {
        match self {
            Self::Capacity => 30,
            Self::UnknownInput => 5,
        }
    }
}

/// Process-local application outcomes, bounded by MAX_OPENS_PER_TURN. Dates
/// use the original courier observation even if its application is delayed.
#[derive(Debug, Default)]
pub(crate) struct ReceiveRetries {
    observed_at: u64,
    causes: BTreeMap<[u8; 32], RetryCause>,
}
impl ReceiveRetries {
    /// Unopened/otherwise unresolved bodies default to the next fair turn.
    pub(crate) fn for_ids(&self, ids: impl IntoIterator<Item = [u8; 32]>) -> u64 {
        let delay = ids
            .into_iter()
            .filter_map(|id| self.causes.get(&id))
            .map(|cause| cause.seconds())
            .max()
            .unwrap_or(1);
        self.observed_at.saturating_add(delay)
    }
    pub(crate) fn pending_at(&self, budget_deferred: usize) -> Option<u64> {
        (!self.causes.is_empty() || budget_deferred > 0)
            .then(|| self.for_ids(self.causes.keys().copied()))
    }
}

/// What one turn produced.
#[derive(Debug, Default)]
pub struct Turn {
    pub(crate) retries: ReceiveRetries,
    pub(crate) recovery: Vec<crate::socket::recovery_state::RecoveryCheckpoint>,
    pub(crate) handled: std::collections::BTreeSet<[u8; 32]>,
    /// New envelopes deferred to keep expensive work fair and bounded.
    pub budget_deferred: usize,
    /// Formation messages whose semantic effects must commit before their
    /// seen rows and the formation cursor. The member completes this ordering.
    pub deferred_seen: Vec<[u8; 32]>,
    /// The cursor actually made durable by this pump. A transient unresolved
    /// input prevents advancing it; formation's member commits its own cursor.
    pub committed_cursor: Option<u64>,
    /// Wraps that could not be opened, by reason.
    pub unopened: Unopened,
    /// Wraps every relay has now taken.
    ///
    /// Already pruned from the store in this turn's transaction; reported so a
    /// caller can count.
    pub published: Vec<[u8; 32]>,
    /// Relays that answered and refused this table's key.
    ///
    /// Surfaced because a person has to change something: waiting fixes a relay
    /// that is down and never fixes one that said no.
    pub relays_refused: usize,
    /// Relays not currently reachable.
    pub relays_down: usize,
    /// Motions this turn touched, and what each arrival's header did.
    pub motions: Vec<MotionArrival>,
    /// Authenticated lifecycle packets committed with this turn.
    pub lifecycle_arrivals: usize,
    /// Post-quantum proposals admitted and members' signatures verified and kept.
    pub p2mr_arrivals: usize,
    /// Proposal arrivals the merge would not take, counted rather than raised.
    pub refused: Refused,
    /// Signature cells, stored or arriving, that stopped proving out.
    pub cells_dropped: usize,
    /// Wraps already in the seen-set, refused before decrypt.
    ///
    /// Ordinary and expected to move: the standing subscription, the backfill
    /// ladder, a reconnect and every additional relay all serve the same
    /// history, and the courier's own dedupe covers one turn.
    pub redelivered: usize,
}

/// One proposal arrival, after the merge and the set-once rule.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MotionArrival {
    /// Verified outer publisher; attribution continues to use the inner author.
    pub publisher: XOnlyPublicKey,
    /// Which transaction.
    pub txid: Txid,
    /// Who sealed the arrival this verdict is for.
    ///
    /// Checked against the authenticated roster before any motion is stored.
    /// If a forwarder is the first source, the stored header attributes that
    /// forwarder and carries an empty memo and no replacement claim. Valid PSBT
    /// evidence can arrive through a peer without authenticating relayed prose.
    pub author: XOnlyPublicKey,
    /// What this arrival's header did.
    pub header: Adopted,
    /// Signature cells now held.
    pub cells: usize,
    /// Whether anything new was adopted, or this was a re-delivery.
    pub changed: bool,
}

/// Why proposal arrivals were discarded.
///
/// One member sending something that does not prove out costs this device a
/// counter, not its table.
///
/// The first three are about an arrival and should be expected to move: a
/// member can cause any of them at will. The fourth is about this device and
/// should never move at all, which is why it is counted apart from them rather
/// than folded in — a single counter that a peer can drive is not an alarm
/// about local damage, however it is labelled.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Refused {
    /// New peer proposals deferred because that original member's pending
    /// intake is full. No signing obligation or original artifact is evicted.
    pub pending_capacity: usize,
    /// Independently signed lifecycle records that did not authenticate.
    /// Valid Bitcoin cells in the same packet remain admissible.
    pub invalid_lifecycle: usize,
    /// Proposals for a payment this device does not hold that carried no
    /// verified stamp from their proposer for their exact header. Nothing is
    /// created from them, and they are not retried.
    pub unstamped: usize,
    /// The verified seal author is absent from the authenticated table roster.
    pub foreign_author: usize,
    /// Named a coin this wallet cannot account for.
    pub unknown_input: usize,
    /// Not a transaction this table's policy could have produced.
    pub not_ours: usize,
    /// Claimed to be a transaction its bytes are not.
    pub identity_mismatch: usize,
    /// This device's own stored artifact would not pick up.
    ///
    /// Should be zero. Nothing a member sends can raise it.
    pub held_unusable: usize,
    /// Arrived on a plane that does not carry spends.
    ///
    /// A message on the wrong stream. Storing it would fix a header for a table
    /// that does not have a roster yet.
    pub wrong_plane: usize,
    /// About a payment already settled on this device (S17). Handled without
    /// verification or storage, so nobody is charged for it.
    pub settled: usize,
    /// A member's nonce offer this device used up, or older than every offer
    /// it keeps from that member, often a forwarded copy (FR15). Nothing was
    /// stored or charged.
    pub stale_offer: usize,
    /// Post-quantum proposals or signatures that did not review or verify.
    pub p2mr: usize,
}

/// Everything a turn needs that is not the turn itself.
///
/// The policy and the wallet view are not optional rigour. Without them a row
/// would be created for bytes this device has not proved: `hold` refuses an
/// arrival whose bytes are not the transaction it claims to be — which is what
/// stops a member pre-claiming a transaction identifier it does not hold in
/// order to make the real proposal arrive as an alteration — and it resolves
/// every input through this wallet's own view rather than the arrival's.
pub(crate) struct Absorbing<'a, W: WalletView> {
    /// Agreed operation limits for negotiated wallets.
    pub negotiated: Option<&'a super::negotiation::Configuration>,
    /// This table's stream key.
    pub stream: &'a StreamKey,
    /// Which wallet this table is.
    pub wallet_id: &'a [u8; 32],
    /// Which plane this turn is reading.
    ///
    /// Names the cursor row, and decides whether a spend arriving here is a
    /// spend at all.
    pub plane: Plane,
    /// Certified Bitcoin policy used to check this batch.
    pub(crate) policy: Option<&'a super::negotiation::OperatingPolicy>,
    /// This device's own view of its coins.
    pub wallet: &'a W,
    /// Seat-to-seal bindings authenticated by the self-contained formation
    /// roster. Empty only during formation, which carries no proposals.
    pub roster: &'a [(u8, XOnlyPublicKey)],
    /// Authenticated formation context. Without it no stamp verifies, so no
    /// payment can be created.
    pub context: Option<&'a Context>,
    /// This device's authenticated formation seat.
    pub my_slot: Option<u8>,
    /// Owned account, used to recognize durable signature recovery evidence.
    pub own_account: Option<Xpub>,
    /// Current ordered relay-list commitment for validating dormant receipts.
    pub relay_list_hash: Option<[u8; 32]>,
    /// Width of the current authenticated relay mask; zero disables dormant receipts.
    pub relay_count: u8,
    /// A Post-quantum table's own P2MR database, which admits its proposals and signatures.
    pub p2mr: Option<&'a crate::table::p2mr_state::P2mrStore>,
}

/// Why wraps were discarded, counted rather than raised.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Unopened {
    /// Not decryptable with this table's key.
    ///
    /// An authorized publisher can submit unreadable ciphertext, and a faulty
    /// relay can supply a misplaced envelope. Neither becomes a durable row.
    pub not_ours: usize,
    /// Decrypted and then failed its shape or its payload.
    ///
    /// Worth watching. Something holds this table's key and is sending
    /// malformed messages with it.
    pub malformed: usize,
    /// Decrypted, well-formed, and signed by nobody who could have signed it.
    ///
    /// A member of this table putting another member's name on a message. It
    /// does not let anyone forge an approval or a signature — those carry their
    /// own — but it does mean attribution cannot be trusted, and it should
    /// never be nonzero.
    pub forged: usize,
}

/// Run one turn's worth of arrivals into the store.
///
/// The courier's `Progress` is consumed here because it is delivered once.
///
/// # Errors
///
/// [`LedgerError`] if the single transaction cannot be committed. Nothing is
/// half-applied: either the seen-set and the cursor both moved or neither did.
pub(crate) fn absorb<W: WalletView>(
    ledger: &mut Ledger,
    table: &Absorbing<'_, W>,
    progress: Progress,
) -> Result<Turn, LedgerError> {
    absorb_with_tally_repair(
        ledger,
        table,
        progress,
        None,
        None,
    )
}

pub(super) fn absorb_with_tally_repair<W: WalletView>(
    ledger: &mut Ledger,
    table: &Absorbing<'_, W>,
    mut progress: Progress,
     mut repair: Option<
        &mut crate::table::member::tally::repair::Scope,
    >,
     mut execution: Option<(
        &mut crate::store::TallyIntakeExecution,
        &dyn crate::store::TallyStorageAdmission,
    )>,
) -> Result<Turn, LedgerError> {
    if let Some(repair) = &mut repair {
        repair.pages(progress.recovery_pages.len());
    }

    // A relay can answer after a committed dormant row left the memory window:
    // a payment row, or a nonce offer or retirement notice waiting out a
    // back-off on disk. Unknown IDs, formation rows and receipt bits from a
    // different relay list have no authority.
    if table.plane == Plane::Table && (1..=8).contains(&table.relay_count) {
        if let Some(relay_hash) = table.relay_list_hash {
            let full_mask = crate::socket::outbox::route_mask(usize::from(table.relay_count));
            let mut masks: BTreeMap<_, _> = progress.acknowledged.iter().copied().collect();
            for (id, relay) in progress.dormant_acknowledged.iter().take(64) {
                if *relay >= table.relay_count {
                    continue;
                }
                let Some((row_hash, row_mask)) = ledger.late_receipt_row(id)? else {
                    continue;
                };
                if row_hash != relay_hash {
                    continue;
                }
                let old = u8::try_from(row_mask).map_err(|_| LedgerError::Io)?;
                if old & !full_mask != 0 {
                    continue;
                }
                let mask = masks.entry(*id).or_insert(old);
                *mask |= old | (1 << relay);
                progress
                    .publication_updates
                    .push(crate::socket::outbox::PublicationUpdate {
                        event_id: *id,
                        relay: *relay,
                        state: crate::socket::outbox::PublicationState::Acknowledged,
                    });
                if *mask == full_mask && !progress.published.contains(id) {
                    progress.published.push(*id);
                }
            }
            progress.acknowledged = masks.into_iter().collect();
        }
    }
    let mut turn = Turn {
        retries: ReceiveRetries {
            observed_at: progress.observed_at,
            ..ReceiveRetries::default()
        },
        published: progress.published,
        relays_refused: progress.relays_refused,
        relays_down: progress.relays_down,
        ..Turn::default()
    };

    // Query prior decisions before any cache eviction in this F3 batch.
    for id in progress.recovery_pages.iter().flat_map(|p| p.event_ids()) {
        if repair.as_ref().is_some_and(|r| r.wants(&id)) && !ledger.rejected(&id) {
            continue;
        }
        if ledger.seen(&id)? || ledger.rejected(&id) {
            turn.handled.insert(id);
        }
    }
    let mut seen: Vec<[u8; 32]> = Vec::new();
    let mut key_path_merges = std::collections::BTreeMap::new();
    let mut fixed_completions = std::collections::BTreeMap::new();
    let mut fixed_indices = std::collections::BTreeMap::new();
    let mut artifacts: Vec<RetainedArtifact> = Vec::new();
    let mut controls: Vec<ProposalControlUpdate> = Vec::new();
    let mut work_by_publisher: BTreeMap<XOnlyPublicKey, usize> = BTreeMap::new();
    let mut work = 0_usize;
    let mut pending_delta: BTreeMap<u8, isize> = BTreeMap::new();
    let mut pending_owners: BTreeMap<Txid, Option<u8>> = BTreeMap::new();
    let mut introducers: BTreeMap<Txid, u8> = BTreeMap::new();
    let mut admission_tickets = std::collections::BTreeSet::new();
    let mut peer_sql_charges = Vec::<crate::store::orderings::resource_usage::PeerSqlCharge>::new();
    let mut pending_comments = std::collections::BTreeSet::new();
    // Working state for this turn only, discarded when it ends. It never
    // adjudicates a header: every header decision, within a batch or across a
    // restart, goes through the one statement in the store.
    let mut held: BTreeMap<Txid, HeldMotion> = BTreeMap::new();
    // Owned, because a `Sighting` borrows bytes that would otherwise live in
    // the collection being mutated in the same loop. Borrowed once at the end.
    let mut sighted: Vec<(Header, Vec<u8>, bool)> = Vec::new();
    let mut effective_headers: BTreeMap<Txid, Header> = BTreeMap::new();

    // Interleave publishers before spending the global crypto budget. Even a
    // relay that places a member's entire backlog first cannot starve another
    // member whose event is present in this bounded courier batch.
    let mut publishers: BTreeMap<XOnlyPublicKey, VecDeque<_>> = BTreeMap::new();
    for admitted in progress.admitted {
        publishers
            .entry(admitted.author)
            .or_default()
            .push_back(admitted);
    }
    let mut fair = Vec::new();
    while !publishers.is_empty() {
        publishers.retain(|_, queue| {
            if let Some(admitted) = queue.pop_front() {
                fair.push(admitted);
            }
            !queue.is_empty()
        });
    }
    for admitted in fair {
        // Across turns and restarts. The courier dedupes within one turn; this
        // is the store's seen-set, and it is asked before the decrypt because
        // the answer is one indexed read and the decrypt is a NIP-44 open plus
        // a signature check.
        let already_seen = ledger.seen(&admitted.id)?;
        let repair_attempt = repair.as_ref().is_some_and(|r| r.wants(&admitted.id));
        if already_seen && !repair_attempt || ledger.rejected(&admitted.id) {
            turn.redelivered += 1;
            turn.handled.insert(admitted.id);
            continue;
        }
        if repair_attempt
            && repair
                .as_ref()
                .is_some_and(|r| r.waiting_for_other_replay(&admitted.id))
        {
            turn.budget_deferred += 1;
            continue;
        }
        // Signature checks and two decryptions are bounded independently of
        // relay frame parsing. Skip exhausted publishers while continuing to
        // inspect other members; hold the cursor so deferred work can replay.
        let publisher_work = work_by_publisher.entry(admitted.author).or_default();
        if work == MAX_OPENS_PER_TURN || *publisher_work == MAX_OPENS_PER_PUBLISHER {
            turn.budget_deferred += 1;
            continue;
        }
        work += 1;
        *publisher_work += 1;
        let repair_attempt = repair_attempt
            && repair
                .as_mut()
                .is_some_and(|r| r.admit(admitted.id, admitted.content.len().saturating_add(512)));
        if already_seen && !repair_attempt {
            turn.redelivered += 1;
            turn.handled.insert(admitted.id);
            continue;
        }

        let opened = match open_wrap(table.stream, table.wallet_id, &admitted.content) {
            Ok(opened) => opened,
            Err(OpenError::NotThisTable | OpenError::Undecryptable) => {
                turn.unopened.not_ours += 1;
                ledger.remember_rejected(admitted.id);
                turn.handled.insert(admitted.id);
                continue;
            }
            Err(OpenError::ForgedSeal) => {
                turn.unopened.forged += 1;
                ledger.remember_rejected(admitted.id);
                turn.handled.insert(admitted.id);
                continue;
            }
            Err(OpenError::SealShape | OpenError::RumorShape | OpenError::Payload(_)) => {
                // Something holding this table's key sent a malformed message.
                // Counted separately because it means a member is broken or
                // hostile, which is a different problem from a stranger's
                // traffic.
                turn.unopened.malformed += 1;
                ledger.remember_rejected(admitted.id);
                turn.handled.insert(admitted.id);
                continue;
            }
        };

        let repair_match = if repair_attempt {
            match repair.as_mut().map(|r| r.matches(admitted.id, &opened)) {
                Some(std::task::Poll::Pending) => {
                    turn.budget_deferred += 1;
                    continue;
                }
                Some(std::task::Poll::Ready(matched)) => matched,
                None => false,
            }
        } else {
            false
        };
        if already_seen && !repair_match {
            turn.redelivered += 1;
            turn.handled.insert(admitted.id);
            continue;
        }

        crate::socket::observation::emit_authenticated(
            &admitted.id,
            &opened.logical_id,
            &opened.payload,
        );

        // Outer rewrapping cannot make the same original action apply twice,
        // including across a restart or after its outer-ID cache entry expires.
        if !repair_match
            && (ledger.has_artifact(&opened.logical_id)?
                || artifacts
                    .iter()
                    .any(|artifact| artifact.logical_id == opened.logical_id))
        {
            turn.redelivered += 1;
            seen.push(admitted.id);
            continue;
        }
        seen.push(admitted.id);
        // Unshipped round/restart formats are not an alternate spending path.
        // Fixed manifests, approvals and owner offers use the common carrier.

        // S17: a settled payment is local history. Its later messages are
        // handled here, before stamp or signature checks, admission, inbox
        // intake or any SQL, so they cost no member anything. The seen row
        // makes the refusal permanent. Nonce offers carry a zero txid.
        let payment = match &opened.payload {
            Payload::FixedSigning { unsigned_txid, .. }
            | Payload::PsbtWithTerms { unsigned_txid, .. }
            | Payload::ProposalLifecycle { unsigned_txid, .. }
            | Payload::P2mrSignatures { unsigned_txid, .. } => *unsigned_txid,
            Payload::P2mrDeviceRecord { .. } | Payload::P2mrCheckpoint { .. } => Txid::all_zeros(),
        };
        if payment != Txid::all_zeros() {
            let txid = payment;
            if ledger.is_settled(&txid)? {
                turn.refused.settled += 1;
                continue;
            }
        }

        // A Post-quantum table's state checkpoint shares the table's stream, as Tally's does.
        // Only its own member's exchange reads it, at its slot (`crate::table::p2mr_relays`):
        // here it is history this device has seen, neither a fault nor work.
        if matches!(opened.payload, Payload::P2mrCheckpoint { .. })
            && matches!(table.policy, Some(OperatingPolicy::P2mr { .. }))
        {
            continue;
        }

        let artifact = RetainedArtifact::from_opened(&opened);

        // A Post-quantum table's proposals and signatures go to its own P2MR database,
        // before this turn's F3 commit; the intake is idempotent.
        if matches!(table.policy, Some(OperatingPolicy::P2mr { .. }))
            && matches!(
                opened.payload,
                Payload::PsbtWithTerms { .. }
                    | Payload::P2mrSignatures { .. }
                    | Payload::P2mrDeviceRecord { .. }
            )
        {
            let Some(store) = table.p2mr else {
                turn.refused.wrong_plane += 1;
                continue;
            };
            if !table.plane.carries_proposals() {
                turn.refused.wrong_plane += 1;
                continue;
            }
            let Some((author_slot, _)) = table
                .roster
                .iter()
                .find(|(_, author)| *author == opened.author)
            else {
                turn.refused.foreign_author += 1;
                continue;
            };
            use crate::table::member::p2mr_spend::{intake, P2mrIntake};
            match intake(
                store,
                table,
                ledger.current_configuration_id()?,
                *author_slot,
                &opened.payload,
                progress.observed_at,
            )? {
                P2mrIntake::Proposal | P2mrIntake::Signatures | P2mrIntake::Record => {
                    turn.p2mr_arrivals += 1
                }
                P2mrIntake::Duplicate => turn.redelivered += 1,
                P2mrIntake::Pending => {}
                P2mrIntake::Refused => turn.refused.p2mr += 1,
            }
            continue;
        }

        let (wallet_id, unsigned_txid, proposer_slot, memo, replaces, psbt, origin_stamp) =
            match opened.payload {
                Payload::P2mrSignatures { .. }
                | Payload::P2mrDeviceRecord { .. }
                | Payload::P2mrCheckpoint { .. } => {
                    turn.refused.wrong_plane += 1;
                    continue;
                }
                Payload::FixedSigning { wallet_id, .. } => {
                    use crate::store::orderings::fixed_inbox::{
                        Candidate, Intake, Table as FixedTable,
                    };
                    let scheme = match table.policy {
                        Some(OperatingPolicy::KeyPath(policy)) => Some(policy.scheme()),
                        _ => None,
                    };
                    let (Some(scheme), Some(configuration)) =
                        (scheme, ledger.current_configuration_id()?)
                    else {
                        turn.refused.wrong_plane += 1;
                        continue;
                    };
                    if wallet_id != *table.wallet_id || !table.plane.carries_proposals() {
                        turn.unopened.malformed += 1;
                        continue;
                    }
                    let mut roster = table.roster.to_vec();
                    roster.sort_by_key(|(seat, _)| *seat);
                    if roster
                        .iter()
                        .enumerate()
                        .any(|(i, (seat, _))| i != usize::from(*seat))
                    {
                        return Err(LedgerError::ContextMismatch);
                    }
                    let owners = roster.iter().map(|(_, key)| *key).collect::<Vec<_>>();
                    let scope = FixedTable {
                        wallet: wallet_id,
                        configuration,
                        scheme,
                        owners: &owners,
                        local: table.my_slot,
                    };
                    if let Some(local) = table.my_slot {
                        use crate::store::orderings::tally_inventory_store::Intake as TallyIntake;
                        // A record met while reading new history comes back while the cursor
                        // is held behind it. One replayed by a repair read does not.
                        ledger.allow_record_hold(!repair_match);
                        let intake = ledger
                            .prepare_tally_table_intake(table.stream, &opened, local)
                            .and_then(|intake| {
                                intake
                                    .map(|intake| {
                                        let (execution, admission) =
                                            execution.as_mut().ok_or(LedgerError::Pending)?;
                                        execution.run_observed(
                                            intake,
                                            ledger,
                                            *admission,
                                            |_continuation, _flight| {
                                                #[cfg(any(
                                                    any(test, feature = "test-support"),
                                                    debug_assertions
                                                ))]
                                                if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                                                    if let Some(outcome) = _continuation
                                                        .completion_observation(_flight)
                                                    {
                                                        if let Some(observation) =
                                                            tally_received_offer(
                                                                &opened, local, &outcome,
                                                            )
                                                        {
                                                            eprintln!("{observation}");
                                                        }
                                                    }
                                                }
                                            },
                                        )
                                    })
                                    .transpose()
                            });
                        match intake.map(|outcome| outcome.map(|o| o.result())) {
                            Ok(Some(TallyIntake::Added)) => {
                                if repair_match {
                                    if let Some(r) = &mut repair {
                                        r.applied();
                                    }
                                }
                                continue;
                            }
                            Ok(Some(TallyIntake::Duplicate)) => {
                                turn.redelivered += 1;
                                continue;
                            }
                            Ok(Some(TallyIntake::Conflict)) | Err(LedgerError::ContextMismatch) => {
                                turn.unopened.malformed += 1;
                                continue;
                            }
                            Ok(Some(TallyIntake::Full)) => {
                                if repair_match {
                                    if let Some(r) = &mut repair {
                                        r.unavailable();
                                    }
                                }
                                // A session record the store is holding for another offer
                                // is not read yet: keep it eligible and hold the cursor, as
                                // for any other temporary lack of room.
                                if ledger.take_record_held() {
                                    seen.pop();
                                    turn.retries
                                        .causes
                                        .insert(admitted.id, RetryCause::Capacity);
                                }
                                turn.refused.pending_capacity += 1;
                                continue;
                            }
                            Ok(None) => {}
                            Err(e) => return Err(e),
                        }
                    }
                    let candidate = match Candidate::prepare(&opened, &scope) {
                        Ok(Some(candidate)) => candidate,
                        Ok(None) => continue,
                        Err(LedgerError::ContextMismatch) => {
                            turn.unopened.malformed += 1;
                            continue;
                        }
                        Err(e) => return Err(e),
                    };
                    // Durable inbox first, then the common F3 seen/cursor commit.
                    // Capacity refusal applies to this optional copy, never to
                    // the Bitcoin payment or another author's contribution slot.
                    match ledger.fixed_intake(candidate, owners.len() as u8, progress.observed_at) {
                        Ok(Intake::Duplicate) => turn.redelivered += 1,
                        Ok(Intake::Full) => {
                            if repair_match {
                                if let Some(r) = &mut repair {
                                    r.unavailable();
                                }
                            }
                            turn.refused.pending_capacity += 1;
                        }
                        Ok(Intake::Conflict) => turn.unopened.malformed += 1,
                        Ok(Intake::Settled) => turn.refused.settled += 1,
                        Ok(Intake::Stale) => turn.refused.stale_offer += 1,
                        Ok(Intake::Added) =>
                        {
                            if repair_match {
                                if let Some(r) = &mut repair {
                                    r.applied();
                                }
                            }
                        }
                        Err(LedgerError::ContextMismatch) => turn.unopened.malformed += 1,
                        Err(e) => return Err(e),
                    }
                    continue;
                }
                Payload::PsbtWithTerms {
                    wallet_id,
                    unsigned_txid,
                    proposer_slot,
                    memo,
                    replaces,
                    psbt,
                    origin_stamp,
                } => (
                    wallet_id,
                    unsigned_txid,
                    proposer_slot,
                    memo,
                    replaces,
                    psbt,
                    origin_stamp,
                ),
                Payload::ProposalLifecycle {
                    wallet_id,
                    unsigned_txid,
                    origin_stamp,
                    declines,
                } => {
                    if wallet_id != *table.wallet_id {
                        turn.unopened.malformed += 1;
                    } else if !table.plane.carries_proposals() || table.policy.is_none() {
                        turn.refused.wrong_plane += 1;
                    } else if !table
                        .roster
                        .iter()
                        .any(|(_, author)| *author == opened.author)
                    {
                        turn.refused.foreign_author += 1;
                    } else if let Some(mut update) = verified_controls(
                        table,
                        ledger.current_configuration_id()?,
                        unsigned_txid,
                        origin_stamp.as_deref(),
                        &declines,
                        None,
                        progress.observed_at,
                        &mut turn.refused.invalid_lifecycle,
                    ) {
                        if !held.contains_key(&unsigned_txid)
                            && ledger.motion(&unsigned_txid)?.is_none()
                            && !ledger.can_stage_proposal_controls(&update, &controls)?
                        {
                            seen.pop();
                            turn.retries
                                .causes
                                .insert(admitted.id, RetryCause::Capacity);
                            turn.refused.pending_capacity += 1;
                            continue;
                        }
                        // The store admits only a useful complete carrier for
                        // the current semantic proof set. A full union can be
                        // useful even when every constituent proof is known.
                        // Unknown/orphan envelopes are never archived there.
                        update.artifact = Some(RetainedArtifact {
                            logical_id: opened.logical_id,
                            author: opened.author,
                            seal_json: opened.seal_json.clone(),
                            txid: unsigned_txid,
                        });
                        if ledger.motion(&unsigned_txid)?.is_some() {
                            let owner = table
                                .roster
                                .iter()
                                .find(|(_, key)| *key == opened.author)
                                .map(|(slot, _)| *slot)
                                .ok_or(LedgerError::ContextMismatch)?;
                            let claim=crate::store::orderings::resource_usage::PeerSqlCharge{id:opened.logical_id,owner,bytes:crate::store::orderings::resource_usage::peer_control_sql_charge(opened.seal_json.len(),&declines)?};
                            match ledger.preflight_peer_sql_charge(
                                &claim,
                                &peer_sql_charges,
                                table.roster.len() as u8,
                            ) {
                                Ok(true) => peer_sql_charges.push(claim),
                                Ok(false) => {}
                                Err(LedgerError::Capacity) => {
                                    seen.pop();
                                    turn.retries
                                        .causes
                                        .insert(admitted.id, RetryCause::Capacity);
                                    turn.refused.pending_capacity += 1;
                                    continue;
                                }
                                Err(e) => return Err(e),
                            }
                        }
                        controls.push(update);
                        turn.lifecycle_arrivals += 1;
                    }
                    continue;
                }
            };
        if wallet_id != *table.wallet_id {
            turn.unopened.malformed += 1;
            continue;
        }
        if !table.plane.carries_proposals() {
            turn.refused.wrong_plane += 1;
            continue;
        }
        let Some(policy) = table.policy else {
            turn.refused.wrong_plane += 1;
            continue;
        };
        let Some((author_slot, _)) = table
            .roster
            .iter()
            .find(|(_, author)| *author == opened.author)
        else {
            turn.refused.foreign_author += 1;
            continue;
        };
        // Any member may forward a transaction attestation. Later arrivals
        // cannot replace the first stored display header.
        let stored_motion = ledger.motion(&unsigned_txid)?;
        let first_header = !sighted
            .iter()
            .any(|(header, _, _)| header.txid == unsigned_txid)
            && stored_motion.is_none();
        let incoming_header = Header {
            txid: unsigned_txid,
            proposer_slot,
            memo: memo.clone(),
            replaces,
        };
        let mut proposal_control = verified_controls(
            table,
            ledger.current_configuration_id()?,
            unsigned_txid,
            Some(&origin_stamp),
            &[],
            Some(&incoming_header),
            progress.observed_at,
            &mut turn.refused.invalid_lifecycle,
        );
        // A payment this device does not hold is created only from its
        // authenticated member's attestation for this exact transaction and
        // configuration. Invalid authentication is never retried, so it cannot
        // hold the reading position. A copy of a payment already held needs no stamp;
        // its signatures count whatever it carries.
        if first_header
            && proposal_control
                .as_ref()
                .is_none_or(|update| update.origin.is_none())
        {
            turn.refused.unstamped += 1;
            continue;
        }
        let new_comment = !incoming_header.memo.trim().is_empty()
            && !pending_comments.contains(&(unsigned_txid, opened.author.serialize()))
            && !ledger
                .proposal_comments(&unsigned_txid)?
                .iter()
                .any(|comment| comment.author == opened.author.serialize());

        if let OperatingPolicy::KeyPath(policy) = policy {
            use crate::motion::{signing_context::Context, signing_layout::Profile};
            // The common PSBT carrier is public completion only. Each input
            // signature is checked against locally resolved coins and policy.
            if !bitcoin::Psbt::deserialize(&psbt).is_ok_and(|p| {
                !p.inputs.is_empty() && p.inputs.iter().all(|i| i.tap_key_sig.is_some())
            }) {
                turn.refused.wrong_plane += 1;
                continue;
            }
            let held = match policy.hold(table.wallet, &psbt, &unsigned_txid) {
                Ok(h) => h,
                Err(MergeRefusal::UnknownInput) => {
                    seen.pop();
                    turn.retries
                        .causes
                        .insert(admitted.id, RetryCause::UnknownInput);
                    turn.refused.unknown_input += 1;
                    continue;
                }
                Err(MergeRefusal::IdentityMismatch) => {
                    turn.refused.identity_mismatch += 1;
                    continue;
                }
                Err(_) => {
                    turn.refused.not_ours += 1;
                    continue;
                }
            };
            if table
                .negotiated
                .is_some_and(|c| super::negotiation::check_operating_key_path(c, &held).is_err())
            {
                turn.refused.not_ours += 1;
                continue;
            }
            let owners = (0..table.roster.len())
                .map(|seat| {
                    table
                        .roster
                        .iter()
                        .find(|(s, _)| usize::from(*s) == seat)
                        .map(|(_, key)| key.serialize())
                        .ok_or(LedgerError::ContextMismatch)
                })
                .collect::<Result<Vec<_>, _>>()?;
            let seat = table.my_slot.ok_or(LedgerError::ContextMismatch)?;
            let configuration = ledger
                .current_configuration_id()?
                .ok_or(LedgerError::ContextMismatch)?;
            let threshold = policy.threshold() as u8;
            let profile = Profile {
                wallet: *table.wallet_id,
                configuration,
                owners,
                scheme: policy.scheme(),
                threshold,
                proposer: seat,
                inputs: held.evidence.len() as u8,
            };
            let network = table.context.ok_or(LedgerError::ContextMismatch)?.network;
            let context = Context::for_policy(profile, network, policy.clone(), &held);
            let verified = match context.and_then(|c| c.verify_completion(&held.psbt)) {
                Ok(verified) => verified,
                Err(_) => {
                    turn.refused.not_ours += 1;
                    continue;
                }
            };
            let old = ledger.proposal_lifecycle(&unsigned_txid)?;
            let index = MotionIndexUpdate {
                txid: unsigned_txid,
                inputs: held.evidence.iter().map(|e| e.outpoint()).collect(),
                amount_sat: None,
                recipient: None,
                signatures: u32::from(threshold),
                threshold: u32::from(threshold),
                own_cells: old.as_ref().is_some_and(|s| s.own_cells),
                own_complete: old.as_ref().is_some_and(|s| s.own_complete),
                quorum_complete: true,
                details_available: true,
                summary: None,
                recovered_authorization: None,
            };
            if ledger.fixed_payment(&unsigned_txid)?.is_some() {
                ledger.fixed_save_completion(&verified, seat)?;
                ledger.fixed_project_completion(&unsigned_txid)?;
                ledger.fixed_enrich_completion_projection(&verified)?;
                ledger.update_motion_index(&index)?;
            } else {
                // The sender speaks only for the copy it carries. An unbound
                // proposer-seat claim must not poison later public verification.
                let header = Header {
                    txid: unsigned_txid,
                    proposer_slot: *author_slot,
                    memo: memo.clone(),
                    replaces,
                };
                let body = held.psbt_bytes();
                let artifact = artifact.as_ref().ok_or(LedgerError::ContextMismatch)?;
                let ticket = match ledger.prepare_admission(
                    *table.wallet_id,
                    *author_slot,
                    table.roster.len() as u8,
                    &header,
                    &body,
                    artifact,
                    &held.evidence,
                    &crate::store::orderings::admission::ProtocolPlan::FixedCompletion,
                    false,
                ) {
                    Ok(ticket) => ticket,
                    Err(LedgerError::Capacity) => {
                        seen.pop();
                        turn.retries
                            .causes
                            .insert(admitted.id, RetryCause::Capacity);
                        turn.refused.pending_capacity += 1;
                        continue;
                    }
                    Err(e) => return Err(e),
                };
                admission_tickets.insert(ticket);
                if first_header {
                    introducers.entry(unsigned_txid).or_insert(*author_slot);
                }
                effective_headers.entry(unsigned_txid).or_insert_with(|| {
                    stored_motion
                        .as_ref()
                        .map_or(header.clone(), |m| m.header.clone())
                });
                sighted.push((header, body.clone(), true));
                key_path_merges.insert(unsigned_txid, body);
                artifacts.push(artifact.clone());
                if let Some(mut control) = proposal_control {
                    control.origin_carried = control.origin.is_some();
                    controls.push(control);
                    turn.lifecycle_arrivals += 1;
                }
                fixed_completions.entry(unsigned_txid).or_insert(verified);
                fixed_indices.insert(unsigned_txid, index);
            }
            turn.motions.push(MotionArrival {
                publisher: admitted.author,
                txid: unsigned_txid,
                author: opened.author,
                header: Adopted::Same,
                cells: 0,
                changed: true,
            });
            continue;
        }
        let Some(OperatingPolicy::Script(profile)) = table.policy else {
            turn.refused.wrong_plane += 1;
            continue;
        };

        // What this device already holds for the motion, from this turn if it
        // has been touched already, otherwise rebuilt from the store.
        if let Entry::Vacant(slot) = held.entry(unsigned_txid) {
            if let Some(stored) = ledger.motion(&unsigned_txid)? {
                match hold(profile, table.wallet, &stored.psbt, &unsigned_txid) {
                    Ok((picked, dropped)) => {
                        turn.cells_dropped += dropped;
                        slot.insert(picked);
                    }
                    Err(refusal) => {
                        // Named, not lumped. A wallet that cannot yet account
                        // for the coin is an unsynced device; bytes that are
                        // not the transaction they claim to be are a damaged
                        // store. Only the second is an alarm.
                        match refusal {
                            MergeRefusal::UnknownInput => {
                                // A coin this wallet cannot *yet* account for is an
                                // unsynced device, not a verdict on the wrap. A seen
                                // row would make that refusal permanent now that the
                                // seen-set is honoured. The push at the top of this
                                // iteration is the last push, so this removes exactly
                                // this wrap.
                                seen.pop();
                                turn.retries
                                    .causes
                                    .insert(admitted.id, RetryCause::UnknownInput);
                                turn.refused.unknown_input += 1;
                            }
                            MergeRefusal::IdentityMismatch => {
                                turn.refused.identity_mismatch += 1;
                            }
                            MergeRefusal::NotOurs(_) | MergeRefusal::HeldUnusable(_) => {
                                turn.refused.held_unusable += 1;
                            }
                        }
                        continue;
                    }
                }
            }
        }

        // `hold` rather than `admit_proposal` for a first sighting: admission
        // goes through an unsigned baseline, so a proposer who signed their own
        // proposal would have that signature stripped off it.
        let merged = match held.get(&unsigned_txid) {
            None => hold(profile, table.wallet, &psbt, &unsigned_txid)
                // `hold` calls a structural failure `HeldUnusable` because its
                // other caller hands it this device's own stored bytes. These
                // are a peer's, so the same failure is theirs, and folding it
                // into the one counter that means "this device is damaged"
                // would hand every member a way to raise that alarm.
                .map_err(|refusal| match refusal {
                    MergeRefusal::HeldUnusable(error) => MergeRefusal::NotOurs(error),
                    other => other,
                })
                .map(|(picked, dropped)| {
                    let cells = picked.cells();
                    (picked, dropped, cells > 0)
                }),
            Some(current) => merge_signatures(profile, current, &psbt).map(|(what, next)| {
                let changed = matches!(what, Merge::Merged { changed: true, .. });
                let dropped = match what {
                    Merge::Merged { discarded, .. } => discarded,
                    Merge::NewProposal { .. } => 0,
                };
                (next, dropped, changed)
            }),
        };

        // A member sending nonsense costs a counter, not the table -- and it
        // costs it before any sighting is minted, so it cannot fix a header.
        let (next, dropped, changed) = match merged {
            Ok(outcome) => outcome,
            Err(refusal) => {
                match refusal {
                    MergeRefusal::UnknownInput => {
                        // As above: an unsynced device, not a verdict; the wrap
                        // must be asked for again once the coin is known.
                        seen.pop();
                        turn.retries
                            .causes
                            .insert(admitted.id, RetryCause::UnknownInput);
                        turn.refused.unknown_input += 1;
                    }
                    MergeRefusal::NotOurs(_) => turn.refused.not_ours += 1,
                    MergeRefusal::IdentityMismatch => turn.refused.identity_mismatch += 1,
                    MergeRefusal::HeldUnusable(_) => turn.refused.held_unusable += 1,
                }
                continue;
            }
        };
        if table.negotiated.is_some_and(|configuration| {
            super::negotiation::check_operating(configuration, profile, &next).is_err()
        }) {
            turn.refused.not_ours += 1;
            continue;
        }
        let signing_complete = next.signatures() >= usize::from(profile.threshold());
        let own_cells = table.own_account.as_ref().is_some_and(|account| {
            crate::table::member::verified_account_contribution(profile, &next, account)
                .is_ok_and(|(any, _)| any)
        });
        if first_header
            && !own_cells
            && !signing_complete
            && ledger
                .pending_peer_motions(*author_slot)?
                .saturating_add_signed(pending_delta.get(author_slot).copied().unwrap_or_default())
                >= MAX_PENDING_MOTIONS_PER_MEMBER
        {
            // Capacity is temporary backpressure, not an invalid-message
            // verdict. Keep the event eligible and hold the history cursor.
            seen.pop();
            turn.retries
                .causes
                .insert(admitted.id, RetryCause::Capacity);
            turn.refused.pending_capacity += 1;
            continue;
        }

        let staged_terms = match proposal_control.as_ref() {
            Some(update) => controls_add_evidence(
                ledger,
                update,
                &controls,
                effective_headers
                    .get(&unsigned_txid)
                    .or_else(|| stored_motion.as_ref().map(|m| &m.header))
                    .or(Some(&incoming_header)),
            )?,
            None => false,
        };
        if first_header || changed || staged_terms || new_comment {
            // A normalized carrier is independent of previously merged local
            // cells, so a relay rewrap keeps the same immutable request.
            let source = match hold(profile, table.wallet, &psbt, &unsigned_txid) {
                Ok((source, _)) => source,
                Err(_) => {
                    seen.pop();
                    turn.retries
                        .causes
                        .insert(admitted.id, RetryCause::UnknownInput);
                    turn.refused.unknown_input += 1;
                    continue;
                }
            };
            let staged = artifact
                .as_ref()
                .ok_or(LedgerError::ContextMismatch)
                .and_then(|artifact| {
                    ledger.prepare_admission(
                        *table.wallet_id,
                        *author_slot,
                        u8::try_from(table.roster.len()).map_err(|_| LedgerError::Capacity)?,
                        &incoming_header,
                        source.psbt_bytes(),
                        artifact,
                        source.baseline().input_evidence(),
                        &crate::store::orderings::admission::ProtocolPlan::P2wsh,
                        own_cells,
                    )
                });
            match staged {
                Ok(ticket) => {
                    admission_tickets.insert(ticket);
                }
                Err(LedgerError::ReopenRequired) => return Err(LedgerError::ReopenRequired),
                Err(_) => {
                    seen.pop();
                    turn.retries
                        .causes
                        .insert(admitted.id, RetryCause::Capacity);
                    turn.refused.pending_capacity += 1;
                    continue;
                }
            }
        }

        turn.cells_dropped += dropped;

        let stored_obligation = ledger.has_signing_intent(&unsigned_txid)
            || ledger
                .proposal_lifecycle(&unsigned_txid)?
                .is_some_and(|state| state.own_cells);
        let pending_owner = pending_owners.entry(unsigned_txid).or_insert_with(|| {
            stored_motion
                .as_ref()
                .filter(|stored| {
                    stored.first_seen_from == crate::motion::header::FirstSeenFrom::Peer
                        && !stored_obligation
                        && stored.signed_by_me_at.is_none()
                        && !stored.signing_complete
                })
                .map(|stored| stored.intake_member)
        });
        if first_header && !signing_complete && !own_cells {
            *pending_owner = Some(*author_slot);
            *pending_delta.entry(*author_slot).or_default() += 1;
        }
        if signing_complete || own_cells {
            if let Some(owner) = pending_owner.take() {
                *pending_delta.entry(owner).or_default() -= 1;
            }
        }
        if first_header {
            introducers.entry(unsigned_txid).or_insert(*author_slot);
            effective_headers.insert(
                unsigned_txid,
                Header {
                    txid: unsigned_txid,
                    proposer_slot,
                    memo: memo.clone(),
                    replaces,
                },
            );
        } else if let Some(stored) = stored_motion.as_ref() {
            effective_headers
                .entry(unsigned_txid)
                .or_insert_with(|| stored.header.clone());
        }
        let new_terms = match proposal_control.as_ref() {
            Some(update) => controls_add_evidence(
                ledger,
                update,
                &controls,
                effective_headers.get(&unsigned_txid),
            )?,
            None => false,
        };
        sighted.push((
            Header {
                txid: unsigned_txid,
                memo,
                proposer_slot,
                replaces,
            },
            next.psbt_bytes().to_vec(),
            signing_complete,
        ));
        // Repeated valid envelopes that add no evidence do not grow the
        // archive. A first proposal and each verified signature improvement do.
        if first_header || changed || new_terms || new_comment {
            if let Some(artifact) = artifact {
                if let Some(update) = &mut proposal_control {
                    // The independently verified original terms are present in
                    // these exact retained modern PSBT bytes. No extra origin-
                    // only seal is needed; declines retain their separate lane.
                    update.origin_carried = update.origin.is_some();
                }
                if new_comment {
                    pending_comments.insert((unsigned_txid, artifact.author.serialize()));
                }
                artifacts.push(artifact);
            }
        }
        if let Some(update) = proposal_control {
            controls.push(update);
            turn.lifecycle_arrivals += 1;
        }
        turn.motions.push(MotionArrival {
            publisher: admitted.author,
            txid: unsigned_txid,
            author: opened.author,
            // Replaced with the store's verdict once the batch commits.
            header: Adopted::Same,
            cells: next.cells(),
            changed,
        });
        held.insert(unsigned_txid, next);
    }

    // A stored compact proof is not trusted merely because it survived a
    // restart. Reverify it with this table's roster and the now-admitted header
    // before F3 promotes a control that arrived before its PSBT.
    for txid in held.keys() {
        let staged = ledger.staged_proposal_controls(txid)?;
        for record in staged {
            let (origin, declines) = match record {
                StagedProposalControl::Origin { terms, .. } => (Some(terms.proof), vec![]),
                StagedProposalControl::Decline(proof) => (None, vec![proof.proof]),
            };
            if let Some(update) = verified_controls(
                table,
                ledger.current_configuration_id()?,
                *txid,
                origin.as_deref(),
                &declines,
                effective_headers.get(txid),
                progress.observed_at,
                &mut turn.refused.invalid_lifecycle,
            ) {
                controls.push(update);
                turn.lifecycle_arrivals += 1;
            }
        }
    }

    // An altered same-txid header cannot pin lifecycle authority for the header
    // this device actually retained. Keep declines and all verified Bitcoin
    // evidence independent of this origin admission decision.
    for update in &mut controls {
        if let Some(origin) = &update.origin {
            let stored = ledger.motion(&update.txid)?;
            if let Some(header) = effective_headers
                .get(&update.txid)
                .or_else(|| stored.as_ref().map(|motion| &motion.header))
            {
                if !crate::table::proposal_lifecycle::header_digest_for_profile(
                    header,
                    ledger.current_configuration_id()?,
                )
                .is_ok_and(|digest| digest == origin.header_digest)
                {
                    update.origin = None;
                }
            }
        }
    }
    controls.retain(|update| update.origin.is_some() || !update.declines.is_empty());

    // Reconstruct exact local obligations only from independently verified own
    // signature cells. This evidence carries no claim that a local review took
    // place, and it cannot mint fresh lifecycle terms for undated history.
    let mut indices = fixed_indices.into_values().collect::<Vec<_>>();
    for (txid, motion) in &held {
        let Some(OperatingPolicy::Script(profile)) = table.policy else {
            continue;
        };
        let (own_cells, own_complete) = match table.own_account.as_ref() {
            Some(account) => {
                crate::table::member::verified_account_contribution(profile, motion, account)
                    .map_err(|_| LedgerError::Io)?
            }
            None => (false, false),
        };
        let inputs: Vec<_> = motion
            .baseline()
            .psbt()
            .unsigned_tx
            .input
            .iter()
            .map(|input| input.previous_output)
            .collect();
        let recovered_authorization = if own_cells
            && !ledger.has_signing_intent(txid)
            && ledger.exact_authorization(txid)?.is_none()
        {
            let baseline_commitment =
                sha256::Hash::hash(motion.baseline().psbt_bytes()).to_byte_array();
            let mut evidence = txid.to_byte_array().to_vec();
            evidence.extend_from_slice(&baseline_commitment);
            Some(ExactAuthorization {
                txid: *txid,
                outpoints: inputs.clone(),
                baseline_commitment,
                review_commitment: crate::table::invitation::tagged(
                    b"MDK/RoundtableRecoveredEvidence/v1",
                    &evidence,
                ),
                terms_id: None,
                incarnation: ledger
                    .proposal_lifecycle(txid)?
                    .map_or(1, |state| state.incarnation),
                recovered: true,
                state: crate::store::latch::LatchState::Signed,
            })
        } else {
            None
        };
        indices.push(MotionIndexUpdate {
            txid: *txid,
            inputs,
            amount_sat: None,
            recipient: None,
            signatures: motion.signatures() as u32,
            threshold: u32::from(profile.threshold()),
            own_cells,
            own_complete,
            quorum_complete: motion.signatures() >= usize::from(profile.threshold()),
            details_available: true,
            summary: None,
            recovered_authorization,
        });
    }

    let sightings: Vec<Sighting<'_>> = sighted
        .iter()
        .map(|(header, psbt, complete)| Sighting {
            header,
            psbt,
            signing_complete: *complete,
        })
        .collect();
    // Every motion this turn touched, whether it was created here or merged
    // into: a redundant update for a row created in the same transaction costs
    // nothing and removes a class of bug.
    let mut merges: Vec<(Txid, &[u8])> = held
        .iter()
        .map(|(txid, motion)| (*txid, motion.psbt_bytes()))
        .collect();

    merges.extend(
        key_path_merges
            .iter()
            .map(|(txid, bytes)| (*txid, bytes.as_slice())),
    );

    // Nothing new: no seen row, no sighting, no merge, no cursor. A
    // transaction here would write nothing and still spend a barrier, and
    // "one fsync per inbound batch" is only true if a batch of re-deliveries
    // is not a batch.
    turn.handled.extend(seen.iter().copied());
    turn.retries
        .causes
        .retain(|id, _| !turn.handled.contains(id));
    let committed_cursor = if table.plane == Plane::Formation
        || turn.retries.pending_at(turn.budget_deferred).is_some()
    {
        None
    } else {
        progress.proposed_cursor
    };
    let mut recovery_changes = Vec::new();
    for candidate in &progress.recovery_pages {
        let checkpoint =
            candidate.resolve(&turn.handled, turn.retries.for_ids(candidate.event_ids()));
        if candidate.changed(&checkpoint) {
            recovery_changes.push(checkpoint.clone());
        }
        turn.recovery.push(checkpoint);
    }
    if seen.is_empty()
        && sightings.is_empty()
        && merges.is_empty()
        && committed_cursor.is_none()
        && progress.acknowledged.is_empty()
        && progress.publication_updates.is_empty()
        && turn.published.is_empty()
        && recovery_changes.is_empty()
        && progress.transport_credits.is_empty()
    {
        return Ok(turn);
    }

    // One transaction: the sightings, the merges, the seen-set and the cursor
    // together. The cursor moves only with the merge, or it can outrun the
    // events it stands for.
    let adopted = ledger.commit_inbound(crate::store::orderings::CommitBatch {
        sighted: &sightings,
        merged: &merges,
        seen: &seen,
        cursor: committed_cursor.map(|at| (table.plane.cursor_key(), at)),
        acknowledged: &progress.acknowledged,
        published: &turn.published,
        updates: &progress.publication_updates,
        artifacts: &artifacts,
        recovery: &recovery_changes,
        controls: &controls,
        indices: &indices,
        introducers,
        tickets: &admission_tickets.into_iter().collect::<Vec<_>>(),
        peer_sql_charges: &peer_sql_charges,
    })?;
    for (txid, verified) in fixed_completions {
        // Admission already pins the exact verified witness before the cursor.
        // Public recovery can reconstruct delivery after a crash or capacity
        // pause here; no relay history or fresh signing is needed.
        ledger.fixed_public_recovery_register(txid);
        match ledger.fixed_save_completion(
            &verified,
            table.my_slot.ok_or(LedgerError::ContextMismatch)?,
        ) {
            Ok(_) => ledger.fixed_project_completion(&txid)?,
            Err(LedgerError::Capacity) => {}
            Err(e) => return Err(e),
        }
    }
    // This hook proves only that this exact batch transaction succeeded. SQL
    // deliberately ignores missing/already processed delivery rows, so its
    // input counts must never be described as affected rows or new receipts.
    crate::socket::observation::emit_protocol(
        "",
        None,
        crate::socket::observation::RelayAction::DeliveryBatchCommitted,
        None,
        || crate::socket::observation::ProtocolObservation {
            commit: Some(crate::socket::observation::CommitObservation {
                acknowledgement_inputs: progress.acknowledged.len(),
                publication_state_inputs: progress.publication_updates.len(),
                published_inputs: turn.published.len(),
                retained_artifact_inputs: artifacts.len(),
                pending_inbox_inputs: 0,
                seen_inputs: seen.len(),
                cursor_unix: committed_cursor,
            }),
            ..Default::default()
        },
    );
    for credit in &progress.transport_credits {
        if turn.budget_deferred > 0 {
            credit.retire_incomplete();
        } else {
            credit.committed();
        }
    }
    turn.committed_cursor = committed_cursor;
    for (arrival, verdict) in turn.motions.iter_mut().zip(adopted) {
        arrival.header = verdict;
    }
    Ok(turn)
}

/// Retain a carrier only when it adds semantic evidence for a known proposal.
/// New Schnorr randomness or a new transport seal is not a new decision.
fn controls_add_evidence(
    ledger: &Ledger,
    update: &ProposalControlUpdate,
    pending: &[ProposalControlUpdate],
    header: Option<&Header>,
) -> Result<bool, LedgerError> {
    let stored = ledger.motion(&update.txid)?;
    let Some(header) = header.or_else(|| stored.as_ref().map(|motion| &motion.header)) else {
        return Ok(false);
    };
    let state = ledger.proposal_lifecycle(&update.txid)?;
    let prior = |slot| {
        state
            .as_ref()
            .is_some_and(|state| state.declines.iter().any(|proof| proof.slot == slot))
            || pending
                .iter()
                .filter(|item| item.txid == update.txid)
                .any(|item| item.declines.iter().any(|proof| proof.slot == slot))
    };
    if update.declines.iter().any(|proof| !prior(proof.slot)) {
        return Ok(true);
    }
    let Some(origin) = &update.origin else {
        return Ok(false);
    };
    let digest = crate::table::proposal_lifecycle::header_digest_for_profile(
        header,
        ledger.current_configuration_id()?,
    )
    .map_err(|_| LedgerError::Io)?;
    let already_pinned = state.as_ref().is_some_and(|state| state.origin.is_some());
    let already_pending = pending
        .iter()
        .filter(|item| item.txid == update.txid)
        .any(|item| {
            item.origin
                .as_ref()
                .is_some_and(|terms| terms.header_digest == digest)
        });
    let may_fill = !ledger.has_signing_intent(&update.txid)
        || ledger
            .exact_authorization(&update.txid)?
            .is_some_and(|authority| authority.recovered && authority.terms_id.is_none());
    Ok(may_fill && !already_pinned && !already_pending && origin.header_digest == digest)
}

/// Authenticate each compact record independently before handing facts to F3.
/// A terms-only packet cannot check its header until a PSBT is available; the
/// store compares the verified digest with its immutable admitted header before
/// pinning or promoting staged terms.
#[allow(clippy::too_many_arguments)]
fn verified_controls<W: WalletView>(
    table: &Absorbing<'_, W>,
    configuration: Option<[u8; 32]>,
    txid: Txid,
    origin: Option<&[u8]>,
    declines: &[Vec<u8>],
    header: Option<&Header>,
    now: u64,
    refused: &mut usize,
) -> Option<ProposalControlUpdate> {
    let (Some(context), Some(my_slot)) = (table.context, table.my_slot) else {
        *refused += usize::from(origin.is_some()) + declines.len();
        return None;
    };
    if context.wallet_id != *table.wallet_id
        || context.members > 20
        || context.threshold == 0
        || context.threshold > context.members
        || u16::from(my_slot) >= context.members
    {
        *refused += usize::from(origin.is_some()) + declines.len();
        return None;
    }
    let mut origin_slot = 0;
    let origin = origin.and_then(|proof| {
        match OriginStamp::verify_for_profile(proof, context, table.roster, now, configuration) {
            Ok(stamp)
                if stamp.txid() == txid
                    && header.is_none_or(|header| stamp.matches_header(header)) =>
            {
                origin_slot = stamp.slot();
                Some(OriginTerms {
                    proof: proof.to_vec(),
                    terms_id: stamp.terms_id(),
                    header_digest: stamp.header_digest(),
                })
            }
            _ => {
                *refused += 1;
                None
            }
        }
    });
    let mut accepted = BTreeMap::new();
    for proof in declines {
        match DeclineStatement::verify(proof, context, table.roster) {
            Ok(decision) if decision.txid() == txid => {
                accepted
                    .entry(decision.slot())
                    .or_insert_with(|| DeclineProof {
                        slot: decision.slot(),
                        proof: proof.clone(),
                    });
            }
            _ => *refused += 1,
        }
    }
    if origin.is_none() && accepted.is_empty() {
        return None;
    }
    Some(ProposalControlUpdate {
        origin_carried: false,
        txid,
        origin,
        origin_slot,
        declines: accepted.into_values().collect(),
        now,
        members: context.members as u8,
        threshold: context.threshold as u8,
        my_slot,
        artifact: None,
    })
}

/// The hash F2 stores with a wrap and a restart checks.
///
/// Over the ORDERED relay list, because the acknowledgement mask's bits are
/// positional over it: a reordered list makes a stored bit name a different
/// relay. F2 callers and [`reseed_outbox_at`] must use this same function.
#[must_use]
pub fn relay_list_hash(urls: &[String]) -> [u8; 32] {
    use bitcoin::hashes::{sha256, Hash as _, HashEngine as _};
    let mut engine = sha256::Hash::engine();
    for url in urls {
        engine.input(url.as_bytes());
        engine.input(&[0]);
    }
    sha256::Hash::from_engine(engine).to_byte_array()
}

/// Refill the table courier from due payments, retirement notices and eligible
/// nonce offers. A route set owns its positional relay receipts. A changed
/// route set starts each wrap without acknowledgements.
///
/// Returns the number of restored wraps. Formation uses its own outbox.
pub fn reseed_outbox_at<A, L>(
    ledger: &Ledger,
    courier: &mut crate::socket::courier::Courier<A, L>,
    plane: Plane,
    relay_list_hash: &[u8; 32],
    now: u64,
) -> Result<usize, LedgerError>
where
    A: crate::Addressing,
    L: crate::socket::seams::RelayLink,
{
    if plane != Plane::Table {
        return Ok(0);
    }
    courier.enable_proposal_window();
    for id in courier.publication_events() {
        if ledger.proposal_publication_chain_paused(&id)? {
            courier.retire_proposal(&id);
            continue;
        }
        if ledger.tally_notice_send_allowed(&id)? {
            continue;
        }
        match ledger.proposal_publication_policy(&id)? {
            Some(true) => {}
            None => match ledger.own_nonce_window_usable(&id)? {
                Some(true) => {}
                Some(false) => {
                    courier.retire_proposal(&id);
                    ledger.retire_nonce_window(&id)?;
                }
                None => {
                    courier.retire_proposal(&id);
                }
            },
            _ => {
                courier.retire_proposal(&id);
            }
        }
    }
    // Offers from nonce windows that can no longer be used leave the
    // outbox whether or not they are due (a relay that refused one never
    // makes it due again). IDs only: no envelope bytes are read.
    for id in ledger.unusable_nonce_window_rows()? {
        courier.retire_proposal(&id);
        ledger.retire_nonce_window(&id)?;
    }
    let resident = courier.publication_events();
    let room = crate::socket::outbox::PROPOSAL_RESIDENT_LIMIT.saturating_sub(resident.len());
    let owed = if room == 0 {
        Vec::new()
    } else {
        let mut owed = ledger.due_proposal_outbox(now, room, &resident, courier.relay_count())?;
        // Existing payment work retains priority. Then rows with no
        // payment: retirement notices, public table obligations even
        // without a proposal or new supply, and offers from usable nonce
        // windows. The courier's cache drops rows it did not send, and a
        // restart empties it, so they come back here. Only rows due at a
        // relay that lacks them are read: a row backed off or refused
        // everywhere stays on disk. Between relay turns nothing else
        // wakes the loop for them; the host polls while a relay is up,
        // and none can be sent while every relay is down.
        for id in ledger.due_unpaid_outbox(now, &resident, courier.relay_count())? {
            if owed.len() >= room {
                break;
            }
            let allowed = ledger.tally_notice_send_allowed(&id)?
                || ledger.own_nonce_window_usable(&id)? == Some(true);
            if !allowed {
                continue;
            }
            if let Some(row) = ledger.owed_unpaid(&id)? {
                owed.push(row);
            }
        }
        owed
    };
    let mut restore = Vec::with_capacity(owed.len());
    let mut count = 0;
    for wrap in owed {
        if wrap.txid.is_some() && ledger.proposal_publication_policy(&wrap.event_id)? != Some(true)
        {
            courier.retire_proposal(&wrap.event_id);
            continue;
        }
        if let crate::socket::outbox::PublicationPurpose::Maintenance { expires_at, .. } =
            wrap.purpose
        {
            if now >= expires_at {
                courier.retire_proposal(&wrap.event_id);
                continue;
            }
        }
        let restore_receipts = wrap.relay_list_hash == *relay_list_hash;
        let mask = if restore_receipts {
            u8::try_from(wrap.relay_ok_mask).map_err(|_| LedgerError::Io)?
        } else {
            0
        };
        match wrap.purpose {
            crate::socket::outbox::PublicationPurpose::Original => {
                if let Some(txid) = wrap.txid {
                    courier.publish_proposal(
                        txid,
                        wrap.event_id,
                        wrap.event_json,
                        mask,
                    );
                } else {
                    courier.publish(wrap.event_id, wrap.event_json, mask);
                }
            }
            crate::socket::outbox::PublicationPurpose::Maintenance {
                logical_id,
                generation,
                expires_at,
            } => courier.publish_maintenance(
                wrap.event_id,
                wrap.event_json,
                mask,
                logical_id,
                generation,
                expires_at,
            ),
        }
        if courier.outbox().row(&wrap.event_id).is_some() {
            if let Some(txid) = wrap.txid {
                courier.observe_publication_txid(&wrap.event_id, txid);
            }
            crate::socket::observation::emit_queued(
                &wrap.event_id,
                || crate::socket::observation::ProtocolObservation {
                    event_id: Some(crate::socket::event::lower_hex(&wrap.event_id)),
                    txid: wrap.txid.map(|txid| txid.to_string()),
                    subject_id: match wrap.purpose {
                        crate::socket::outbox::PublicationPurpose::Original => None,
                        crate::socket::outbox::PublicationPurpose::Maintenance {
                            logical_id,
                            ..
                        } => Some(crate::socket::event::lower_hex(&logical_id)),
                    },
                    reason: Some("durable_outbox_replay".into()),
                    ..Default::default()
                },
            );
            count += 1;
            if restore_receipts {
                restore.push(wrap.event_id);
            }
        }
    }
    // A refill contains at most the available proposal slots. Payment and
    // no-payment queries select disjoint event IDs.
    if !restore.is_empty() {
        restore.sort_unstable();
        for update in ledger.publication_updates_for(&restore)? {
            courier
                .restore_publication(update)
                .map_err(|_| LedgerError::Io)?;
        }
    }
    for (relay, state) in ledger.maintenance_gates()? {
        courier
            .apply_maintenance_gate(relay, state)
            .map_err(|_| LedgerError::Io)?;
    }
    Ok(count)
}

/// Tell the courier its delivery progress and proposed cursor are durable.
/// This also releases dormant proposal cache entries after their retry/ACK
/// transitions commit, including turns that did not advance a cursor.
///
/// Separate from [`absorb`], and called only after it returns, because the
/// courier stops asking for ground the moment it is told. Folding this into
/// `absorb` would make it possible to tell the courier before the commit
/// returned, which is the one ordering that loses events.
pub fn confirm_cursor<A, L>(
    courier: &mut crate::socket::courier::Courier<A, L>,
    cursor: Option<u64>,
) where
    A: crate::Addressing,
    L: crate::socket::seams::RelayLink,
{
    courier.publication_progress_committed();
    if let Some(at) = cursor {
        courier.cursor_committed(at);
    }
}
